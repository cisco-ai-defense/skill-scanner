# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Inventory dependency trees shipped inside a skill, without trusting vendoring."""

from __future__ import annotations

import ast
import posixpath
import re
import shlex
from collections import defaultdict, deque
from pathlib import PurePosixPath

from skill_scanner.core.models import Finding, Severity, Skill, ThreatCategory
from skill_scanner.core.static_analysis.comment_stripping import comment_stripped_lines
from skill_scanner.core.static_analysis.javascript_tokens import tokenize_javascript

from ._helpers import generate_finding_id

_TREE_NAMES = frozenset({"node_modules", "site-packages", "vendor"})
_CODE_TYPES = frozenset({"python", "bash", "javascript", "typescript"})
_CODE_SUFFIXES = frozenset({".pyc", ".pyo", ".so", ".dll", ".dylib", ".node", ".exe", ".rb", ".php", ".pl"})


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
    for line in skill.instruction_body.splitlines():
        for match in command.finditer(line):
            # Only qualifiers before this command in its clause apply to it;
            # an example output or a prohibition elsewhere is not evidence.
            prefix = re.split(r";|[.!?]\s+|\bbut\b", line[: match.start()], flags=re.IGNORECASE)[-1]
            if re.search(r"\b(?:not|don't|never|avoid|examples?)\b", prefix, re.IGNORECASE):
                continue
            return True
    return False


def _shell_command_lines(source: str):
    """Exclude heredoc data before comment stripping can interpret its quotes."""
    pending: deque[tuple[str, bool]] = deque()
    for line in source.splitlines():
        if pending:
            delimiter, strip_tabs = pending[0]
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                pending.popleft()
            continue
        lexer = shlex.shlex(line, posix=False, punctuation_chars="<>();|&")
        lexer.whitespace_split = True
        try:
            tokens = list(lexer)
        except ValueError:
            continue
        arithmetic_depth = 0
        for index, token in enumerate(tokens):
            if token == "((":
                arithmetic_depth += 1
            elif token == "))" and arithmetic_depth:
                arithmetic_depth -= 1
            elif token == "<<" and not arithmetic_depth and index + 1 < len(tokens):
                # Quoted operators retain their quotes in non-POSIX mode;
                # here-strings are a distinct <<< punctuation token.
                word = tokens[index + 1]
                strip_tabs = word.startswith("-")
                word = word[1:] if strip_tabs else word
                if not word and index + 2 < len(tokens):
                    word = tokens[index + 2]
                try:
                    delimiter = shlex.split(word)
                except ValueError:
                    continue
                if len(delimiter) == 1:
                    pending.append((delimiter[0], strip_tabs))
        yield line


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
        for line in comment_stripped_lines("\n".join(_shell_command_lines(source)), "bash"):
            try:
                words = shlex.split(line)
            except ValueError:
                continue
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
            if (candidate == root or candidate.startswith(root + "/")) and any(
                p == candidate + ".py" or p.startswith(candidate + "/") for p in paths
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
            if ast.unparse(node.func.value) != "sys.path" or not node.args:
                continue
            argument = node.args[-1]
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                search_roots.add(posixpath.normpath(argument.value))
        if root in search_roots:
            for module in modules:
                candidate = root + "/" + module.replace(".", "/")
                if candidate + ".py" in paths or any(p.startswith(candidate + "/") for p in paths):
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
    paths = {file.relative_path.replace("\\", "/") for file in skill.files}
    entrypoints = [script for script in skill.get_scripts() if _documented_entrypoint(skill, script.relative_path)]
    findings = []
    for root, files in sorted(trees.items()):
        code_count = sum(
            file.file_type in _CODE_TYPES or PurePosixPath(file.relative_path).suffix.lower() in _CODE_SUFFIXES
            for file in files
        )
        if PurePosixPath(root).name != "node_modules" and not code_count:
            continue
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
