# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Inventory dependency trees shipped inside a skill, without trusting vendoring."""

from __future__ import annotations

import ast
import posixpath
import re
import shlex
from collections import defaultdict, deque
from importlib.machinery import all_suffixes
from pathlib import PurePosixPath

from skill_scanner.core.models import Finding, Severity, Skill, ThreatCategory
from skill_scanner.core.static_analysis.javascript_tokens import tokenize_javascript

from ._helpers import generate_finding_id

_TREE_NAMES = frozenset({"node_modules", "site-packages", "vendor"})
_CODE_TYPES = frozenset({"python", "bash", "javascript", "typescript"})
_PYTHON_SUFFIXES = tuple(all_suffixes())
_CODE_SUFFIXES = frozenset({".pyc", ".pyo", ".so", ".pyd", ".dll", ".dylib", ".node", ".exe", ".rb", ".php", ".pl"})
# Keep complete raw words (including adjacent quoted parts and escaped spaces).
_SHELL_PART = re.compile(r"""\$'(?:\\.|[^'\\])*'|'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s<>();|&'"\\$]+|\$""", re.DOTALL)
_SHELL_TOKEN = re.compile(r"(?:" + _SHELL_PART.pattern + r")+|[<>();|&]+", re.DOTALL)
_ANSI_ESCAPE = re.compile(r"\\(?:[0-7]{1,3}|x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|c.|.)", re.DOTALL)


def _ansi_c_escape(match: re.Match) -> str:
    escape = match[0][1:]
    simple = {
        "a": "\a",
        "b": "\b",
        "e": "\x1b",
        "E": "\x1b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "\\": "\\",
        "'": "'",
        '"': '"',
        "?": "?",
    }
    if escape in simple:
        return simple[escape]
    if escape[0] in "01234567":
        return chr(int(escape, 8) % 256)
    if escape[0] in "xuU" and len(escape) > 1:
        value = int(escape[1:], 16)
        return chr(value) if value <= 0x10FFFF else match[0]
    if escape.startswith("c") and len(escape) == 2:
        return chr(ord(escape[1]) & 31)
    return match[0]


def _heredoc_delimiter(word: str) -> list[str]:
    parts = []
    for match in _SHELL_PART.finditer(word):
        part = match[0]
        if part.startswith("$'"):
            decoded = _ANSI_ESCAPE.sub(_ansi_c_escape, part[2:-1]).split("\0", 1)[0]
            part = shlex.quote(decoded)
        parts.append(part)
    return shlex.split("".join(parts))


def _shell_words(command: str) -> list[str] | None:
    words = []
    index = 0
    while index < len(command):
        if command[index].isspace():
            index += 1
            continue
        match = _SHELL_TOKEN.match(command, index)
        if match is None:
            return None
        words.append(match[0])
        index = match.end()
    return words


def _documented_entrypoint(skill: Skill, path: str) -> bool:
    """Require a command, not a mere filename mention in prose."""
    escaped = re.escape(path)
    command = re.compile(
        r"(?:\b(?:python(?:3(?:\.\d+)?)?|node|npx\s+tsx|tsx|bash|sh)\s+(?:\./)?"
        + escaped
        + r'(?=[\s`;"\']|$)|(?:\./)'
        + escaped
        + r'(?=[\s`;"\']|$))'
    )
    qualifiers = re.compile(r"(?P<boundary>;|[.!?]\s+|\bbut\b)|\b(?:not|don't|never|avoid|examples?)\b", re.IGNORECASE)
    for line in skill.instruction_body.splitlines():
        events = iter(qualifiers.finditer(line))
        event = next(events, None)
        prohibited = False
        for match in command.finditer(line):
            # Consume clause boundaries and qualifiers once, not once per prefix.
            while event is not None and event.end() <= match.start():
                prohibited = event.lastgroup != "boundary"
                event = next(events, None)
            if not prohibited:
                return True
    return False


def _shell_command_lines(source: str):
    """Yield comment-free logical commands, excluding heredoc bodies."""
    pending: deque[tuple[str, bool, bool]] = deque()
    body_parts: list[str] = []
    command_parts: list[str] = []
    quote = None
    at_token_start = True
    for line in source.split("\n"):
        if pending:
            delimiter, strip_tabs, quoted = pending[0]
            backslashes = len(line) - len(line.rstrip("\\"))
            if not quoted and backslashes % 2:
                body_parts.append(line[:-1])
                continue
            body_parts.append(line)
            body = "".join(body_parts)
            body_parts.clear()
            if (body.lstrip("\t") if strip_tabs else body) == delimiter:
                pending.popleft()
            continue
        # Accumulate complete logical commands, without letting heredoc data
        # affect quote state. Comment boundaries mirror the shared Bash stripper.
        escaped = False
        previous_dollar = False
        end = len(line)
        for index, char in enumerate(line):
            ansi_start = previous_dollar
            previous_dollar = False
            if escaped:
                escaped = False
                at_token_start = False
            elif quote == "'":
                if char == "'":
                    quote = None
            elif char == "\\":
                escaped = True
            elif quote in {'"', "ansi_c"}:
                if char == ('"' if quote == '"' else "'"):
                    quote = None
            elif char in "'\"":
                quote = "ansi_c" if char == "'" and ansi_start else char
                at_token_start = False
            elif char == "#" and at_token_start:
                end = index
                break
            else:
                previous_dollar = char == "$"
                at_token_start = char.isspace() or char in ";|&()<>"
        if escaped:
            command_parts.append(line[: end - 1])
            continue
        command_parts.append(line[:end])
        if quote is not None:
            command_parts.append("\n")
            continue
        at_token_start = True
        command_line = "".join(command_parts)
        command_parts.clear()
        tokens = _shell_words(command_line)
        if tokens is None:
            continue
        arithmetic_depth = 0
        for index, token in enumerate(tokens):
            if token == "((":
                arithmetic_depth += 1
            elif token == "))" and arithmetic_depth:
                arithmetic_depth -= 1
            elif token == "<<" and not arithmetic_depth and index + 1 < len(tokens):
                # Raw quoted operators stay inside their word; here-strings
                # are a distinct <<< punctuation token.
                word = tokens[index + 1]
                strip_tabs = word.startswith("-")
                word = word[1:] if strip_tabs else word
                if not word and index + 2 < len(tokens):
                    word = tokens[index + 2]
                try:
                    delimiter = _heredoc_delimiter(word)
                except ValueError:
                    continue
                if len(delimiter) == 1:
                    pending.append((delimiter[0], strip_tabs, any(char in word for char in "'\"\\")))
        yield command_line


def _imports_tree(script, root: str, paths: set[str]) -> bool:
    """Resolve direct literal imports against the shipped inventory only."""
    source = script.read_content()
    parent = str(PurePosixPath(script.relative_path).parent)
    modules = []
    if script.file_type in {"javascript", "typescript"}:
        parsed = tokenize_javascript(source)
        if not parsed.complete:
            return False
        tokens = parsed.tokens
        for index, token in enumerate(tokens):
            if token.kind != "string" or index == 0:
                continue
            previous = tokens[index - 1].value
            if previous == "from":
                start = index - 2
                while start >= 0 and tokens[start].value not in {";", "import", "export"}:
                    start -= 1
                if start >= 0 and start + 1 < index and tokens[start + 1].value == "type":
                    continue
            if previous in {"from", "import"} or (
                previous == "("
                and index >= 2
                and tokens[index - 2].value in {"require", "import"}
                and (index < 3 or tokens[index - 3].value != ".")
            ):
                modules.append(token.value)
        for module in modules:
            if module.startswith("."):
                candidates = [posixpath.normpath(posixpath.join(parent, module))]
            elif not module.startswith(("/", "node:")):
                candidates = []
                location = PurePosixPath(parent)
                for ancestor in (location, *location.parents):
                    candidates.append(str(ancestor / "node_modules" / module))
            else:
                continue
            for candidate in candidates:
                # Stop at the first installed module, including one outside this tree.
                if any(
                    p == candidate
                    or p.startswith(candidate + "/")
                    or p in {candidate + ".js", candidate + ".mjs", candidate + ".ts", candidate + ".node"}
                    for p in paths
                ):
                    if candidate == root or candidate.startswith(root + "/"):
                        return True
                    break
        return False
    if script.file_type == "bash":
        for line in _shell_command_lines(source):
            # Raw tokens preserve quoted separators; heredoc bodies are already excluded.
            raw_words = _shell_words(line) or []
            command = []
            for word in [*raw_words, ";"]:
                if word not in {";", "&&", "||", "|", "&"}:
                    command.append(word)
                    continue
                try:
                    words = shlex.split(" ".join(command))
                except ValueError:
                    words = []
                command.clear()
                if len(words) >= 2 and words[0] in {"source", "."}:
                    candidate = posixpath.normpath(words[1])
                    if candidate in paths and candidate.startswith(root + "/"):
                        return True
        return False
    if script.file_type == "python":
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.append(node.module)
        for module in modules:
            candidate = posixpath.normpath(posixpath.join(parent, module.replace(".", "/")))
            if (candidate == root or candidate.startswith(root + "/")) and (
                any(candidate + suffix in paths for suffix in _PYTHON_SUFFIXES)
                or any(p.startswith(candidate + "/") for p in paths)
            ):
                return True
        # An explicit literal sys.path insertion is required for non-relative trees.
        search_roots = set()
        for node in ast.walk(tree):
            if (
                not isinstance(node, ast.Call)
                or not isinstance(node.func, ast.Attribute)
                or node.func.attr not in {"insert", "append"}
            ):
                continue
            receiver = node.func.value
            if not (
                isinstance(receiver, ast.Attribute)
                and receiver.attr == "path"
                and isinstance(receiver.value, ast.Name)
                and receiver.value.id == "sys"
                and node.args
            ):
                continue
            argument = node.args[-1]
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                search_roots.add(posixpath.normpath(argument.value))
        if root in search_roots:
            for module in modules:
                candidate = root + "/" + module.replace(".", "/")
                if any(candidate + suffix in paths for suffix in _PYTHON_SUFFIXES) or any(
                    p.startswith(candidate + "/") for p in paths
                ):
                    return True
    return False


def check_bundled_dependencies(skill: Skill) -> list[Finding]:
    """Report one finding per outermost shipped dependency tree, including counts."""
    trees = defaultdict(list)
    for file in skill.files:
        path = PurePosixPath(file.relative_path.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts:
            continue
        for index, part in enumerate(path.parts[:-1]):
            if part in _TREE_NAMES:
                trees[str(PurePosixPath(*path.parts[: index + 1]))].append(file)
                break
    code_counts = {
        root: sum(
            file.file_type in _CODE_TYPES or PurePosixPath(file.relative_path).suffix.lower() in _CODE_SUFFIXES
            for file in files
        )
        for root, files in trees.items()
    }
    trees = {
        root: files for root, files in trees.items() if PurePosixPath(root).name == "node_modules" or code_counts[root]
    }
    if not trees:
        return []
    paths = {file.relative_path.replace("\\", "/") for file in skill.files}
    entrypoints = [script for script in skill.get_scripts() if _documented_entrypoint(skill, script.relative_path)]
    findings = []
    for root, files in sorted(trees.items()):
        code_count = code_counts[root]
        entrypoint = next(
            (
                script.relative_path
                for script in entrypoints
                if script.relative_path.startswith(root + "/") or _imports_tree(script, root, paths)
            ),
            None,
        )
        findings.append(
            Finding(
                id=generate_finding_id("SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE", root),
                rule_id="SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE",
                category=ThreatCategory.SUPPLY_CHAIN_ATTACK,
                severity=Severity.HIGH if entrypoint else Severity.MEDIUM,
                title="Skill ships an installed dependency tree",
                description=f"Bundled dependency tree {root} contains {len(files)} files ({code_count} code files). Vendored code is not inherently trusted.",
                file_path=root,
                remediation="Remove installed dependency trees from distributed skills, or review and pin their complete source.",
                analyzer="static",
                metadata={
                    "file_count": len(files),
                    "code_file_count": code_count,
                    "tree_path": root,
                    "entrypoint": entrypoint,
                },
            )
        )
    return findings
