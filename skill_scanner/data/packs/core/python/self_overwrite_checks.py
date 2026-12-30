# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Detect script self-mutation without executing or decoding scanned content.

Python uses its AST; JS/TS uses the shared bounded lexer; shell support is a
conservative simple-command scanner. Aliases are statement ordered, not a
whole-program dataflow claim. A sibling is only a target after an observed copy
from that sibling to this script. No directory-wide cleanup heuristic is used.
"""

from __future__ import annotations

import ast
import re
import shlex
from pathlib import PurePosixPath

from skill_scanner.core.models import Finding, Severity, Skill, ThreatCategory
from skill_scanner.core.static_analysis.comment_stripping import comment_stripped_lines
from skill_scanner.core.static_analysis.javascript_tokens import tokenize_javascript

from ._helpers import generate_finding_id

_SELF = "<self>"


class _Evidence:
    def __init__(self, filename: str):
        self.filename = PurePosixPath(filename).name
        self.siblings: set[str] = set()
        self.hits: dict[int, bool] = {}
        self.signal = False

    def own(self, value: str | None) -> bool:
        return value == _SELF or value == self.filename or value == f"./{self.filename}"

    def mutation(self, value: str | None, line: int) -> None:
        if self.own(value):
            self.hits.setdefault(line, False)
        elif value in self.siblings:
            self.hits.setdefault(line, True)

    def copy(self, source: str | None, destination: str | None) -> None:
        if not source or not self.own(destination) or self.own(source):
            return
        path = PurePosixPath(source)
        if not path.is_absolute() and path.parent == PurePosixPath("."):
            self.siblings.add(source)


def _python(source: str, evidence: _Evidence) -> None:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return
    bindings: dict[str, str | None] = {}
    imports: dict[str, str] = {}
    path_bindings: set[str] = set()
    handles: dict[str, str | None] = {}
    rebound: set[str] = set()

    def name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return name(node.value) + "." + node.attr
        return ""

    def value(node: ast.AST | None) -> str | None:
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return _SELF if node.id == "__file__" and "__file__" not in rebound else bindings.get(node.id)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Subscript) and name(node.value) == "sys.argv" and "sys.argv" not in rebound:
            if isinstance(node.slice, ast.Constant) and node.slice.value == 0:
                return _SELF
        if isinstance(node, ast.Call):
            if name(node.func) in {"Path", "pathlib.Path", "str", "os.path.abspath", "os.path.realpath"} and node.args:
                return value(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"resolve", "absolute"}:
                return value(node.func.value)
        return None

    def is_path(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in path_bindings
        if isinstance(node, ast.Call):
            return name(node.func) in {"Path", "pathlib.Path"} or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"resolve", "absolute"}
                and is_path(node.func.value)
            )
        return False

    def handle_value(node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Call) and name(node.func) in {"open", "io.open"}:
            return (
                value(node.args[0])
                if node.args
                else value(next((kw.value for kw in node.keywords if kw.arg == "file"), None))
            )
        return None

    def call(node: ast.Call) -> None:
        qualified = name(node.func)
        method = qualified.rsplit(".", 1)[-1]
        args = node.args
        keywords = {kw.arg: kw.value for kw in node.keywords}
        first = value(args[0]) if args else value(keywords.get("file", keywords.get("path")))
        second = value(args[1]) if len(args) > 1 else None
        if qualified in {"exec", "eval", "os.system", "subprocess.run", "subprocess.call", "subprocess.Popen"}:
            evidence.signal = True
        if qualified in {
            "base64.b64decode",
            "base64.b85decode",
            "base64.a85decode",
            "zlib.decompress",
            "gzip.decompress",
            "lzma.decompress",
            "marshal.loads",
            "bytes.fromhex",
        }:
            evidence.signal = True
        if qualified in {"open", "io.open"}:
            mode = second or value(keywords.get("mode")) or "r"
            if any(char in mode for char in "wx"):
                evidence.mutation(first, node.lineno)
        elif qualified in {"os.remove", "os.unlink", "os.truncate"}:
            evidence.mutation(first, node.lineno)
        elif qualified == "os.open":
            flags = args[1] if len(args) > 1 else keywords.get("flags")
            if flags is not None and any(
                name(n) in {"os.O_WRONLY", "os.O_RDWR", "os.O_TRUNC", "os.O_APPEND"} for n in ast.walk(flags)
            ):
                evidence.mutation(first, node.lineno)
        elif qualified in {"os.rename", "os.replace", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile"}:
            destination = second or value(keywords.get("dst"))
            evidence.mutation(destination, node.lineno)
            if qualified.startswith("shutil.copy"):
                evidence.copy(first or value(keywords.get("src")), destination)
            else:
                evidence.mutation(first, node.lineno)
        elif isinstance(node.func, ast.Attribute):
            receiver = value(node.func.value)
            if method in {"write", "writelines", "truncate"}:
                target = (
                    handles.get(node.func.value.id)
                    if isinstance(node.func.value, ast.Name)
                    else handle_value(node.func.value)
                )
                evidence.mutation(target, node.lineno)
            if not is_path(node.func.value):
                return
            if method in {"write_text", "write_bytes", "unlink"}:
                evidence.mutation(receiver, node.lineno)
            elif method == "open":
                mode = first or value(keywords.get("mode")) or "r"
                if any(char in mode for char in "wx"):
                    evidence.mutation(receiver, node.lineno)
            elif method in {"rename", "replace"}:
                evidence.mutation(first, node.lineno)
                evidence.mutation(receiver, node.lineno)

    def walk(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            # Analyze each lexical scope independently; never leak local aliases.
            saved = bindings.copy()
            saved_paths, saved_handles, saved_imports, saved_rebound = (
                path_bindings.copy(),
                handles.copy(),
                imports.copy(),
                rebound.copy(),
            )
            for arg in getattr(getattr(node, "args", None), "args", []):
                bindings.pop(arg.arg, None)
            for child in ast.iter_child_nodes(node):
                walk(child)
            bindings.clear()
            bindings.update(saved)
            path_bindings.clear()
            path_bindings.update(saved_paths)
            handles.clear()
            handles.update(saved_handles)
            imports.clear()
            imports.update(saved_imports)
            rebound.clear()
            rebound.update(saved_rebound)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                walk(item.context_expr)
                if isinstance(item.optional_vars, ast.Name):
                    handles[item.optional_vars.id] = handle_value(item.context_expr)
            for statement in node.body:
                walk(statement)
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            rhs = getattr(node, "value", None)
            if rhs:
                walk(rhs)
            resolved = None if isinstance(node, ast.AugAssign) else value(rhs)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                rebound.add(name(target))
                if isinstance(target, ast.Name):
                    if rhs is not None and is_path(rhs):
                        path_bindings.add(target.id)
                    else:
                        path_bindings.discard(target.id)
                    handles[target.id] = handle_value(rhs)
                for item in ast.walk(target):
                    if isinstance(item, ast.Name):
                        bindings[item.id] = resolved if isinstance(target, ast.Name) else None
            return
        if isinstance(node, ast.Call):
            call(node)
        for child in ast.iter_child_nodes(node):
            walk(child)

    walk(tree)


def _javascript(source: str, evidence: _Evidence) -> None:
    result = tokenize_javascript(source)
    if not result.complete:
        return
    tokens = result.tokens
    bindings: dict[str, str | None] = {}

    def text(items) -> str:
        return "".join(t.value if t.kind != "string" else "<string>" for t in items)

    def value(items) -> str | None:
        if len(items) == 1:
            token = items[0]
            if token.kind == "string":
                return token.value
            if token.value == "__filename":
                return _SELF
            return bindings.get(token.value)
        if text(items) == "process.argv[1]":
            return _SELF
        return None

    def arguments(start: int):
        parts = []
        depth = 0
        begin = start + 1
        for end in range(begin, len(tokens)):
            token = tokens[end]
            if token.kind == "punctuation":
                if token.value in {"(", "[", "{"}:
                    depth += 1
                elif token.value == ")" and depth == 0:
                    parts.append(tokens[begin:end])
                    return parts, end
                elif token.value in {")", "]", "}"}:
                    depth -= 1
                elif token.value == "," and depth == 0:
                    parts.append(tokens[begin:end])
                    begin = end + 1
        return [], start

    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        # Assignment RHS ends at a statement boundary, never at a substring of
        # a compound expression (e.g. __filename + '.bak').
        end_name = index + 1
        if end_name < len(tokens) and tokens[end_name].value == ":":
            end_name += 1
            while end_name < len(tokens) and tokens[end_name].value not in {"=", ";"}:
                end_name += 1
        if end_name < len(tokens) and tokens[end_name].value == "=":
            end = end_name + 1
            while (
                end < len(tokens) and tokens[end].value not in {";", ","} and tokens[end].line == tokens[end_name].line
            ):
                end += 1
            bindings[token.value] = value(tokens[end_name + 1 : end])
        next_index = index + 1
        if next_index >= len(tokens) or tokens[next_index].value != "(":
            continue
        args, _ = arguments(next_index)
        vals = [value(arg) for arg in args]
        first = vals[0] if vals else None
        second = vals[1] if len(vals) > 1 else None
        method = token.value
        if method in {
            "eval",
            "Function",
            "atob",
            "exec",
            "execSync",
            "spawn",
            "spawnSync",
            "runInThisContext",
            "runInNewContext",
            "gunzipSync",
            "inflateSync",
            "brotliDecompressSync",
        }:
            evidence.signal = True
        if method == "from" and index >= 2 and tokens[index - 2].value == "Buffer" and second in {"base64", "hex"}:
            evidence.signal = True
        if method in {
            "writeFile",
            "writeFileSync",
            "appendFile",
            "appendFileSync",
            "truncate",
            "truncateSync",
            "unlink",
            "unlinkSync",
            "rm",
            "rmSync",
            "createWriteStream",
        }:
            evidence.mutation(first, token.line)
        elif method in {"open", "openSync"} and second and any(c in second for c in "wax+"):
            evidence.mutation(first, token.line)
        elif method in {"rename", "renameSync", "copyFile", "copyFileSync"}:
            evidence.mutation(second, token.line)
            if method.startswith("copyFile"):
                evidence.copy(first, second)
            else:
                evidence.mutation(first, token.line)


def _shell(source: str, evidence: _Evidence) -> None:
    bindings: dict[str, str | None] = {}
    heredoc: str | None = None

    def value(word: str) -> str | None:
        if word.startswith("'"):
            return word[1:-1]
        word = word.removeprefix('"').removesuffix('"')
        if word in {"$0", "${0}", "${BASH_SOURCE[0]}"}:
            return _SELF
        match = re.fullmatch(r"\$(?:\{(\w+)\}|(\w+))", word)
        if match:
            return bindings.get(match[1] or match[2])
        if "$" in word or "`" in word or "\\" in word:
            return None
        return word

    # shlex with posix=False retains quotes, so '$0' is not confused with "$0".
    for line_number, line in enumerate(comment_stripped_lines(source, "bash"), 1):
        if heredoc is not None:
            if line.strip() == heredoc:
                heredoc = None
            continue
        here = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", line)
        if here:
            heredoc = here[1]
            # Ignore bodies, while retaining any actual output redirection.
            line = line[: here.start()]
        try:
            lexer = shlex.shlex(line, posix=False, punctuation_chars=";|&<>")
            lexer.whitespace_split = True
            lexer.commenters = ""
            words = list(lexer)
        except ValueError:
            continue
        statements: list[list[str]] = [[]]
        for word in words:
            if word in {";", "&&", "||", "|"}:
                statements.append([])
            else:
                statements[-1].append(word)
        for statement in statements:
            if not statement:
                continue
            assignment = re.fullmatch(r"([A-Za-z_]\w*)=(.*)", statement[0])
            if assignment:
                # shlex separates name= from a following quoted value.
                rhs = assignment[2]
                if not rhs and len(statement) > 1:
                    rhs = statement[1]
                bindings[assignment[1]] = value(rhs)
                continue
            for i, word in enumerate(statement[:-1]):
                if word in {">", ">>", ">|"}:
                    evidence.mutation(value(statement[i + 1]), line_number)
            command = PurePosixPath(statement[0]).name
            args = [w for w in statement[1:] if not w.startswith("-")]
            if command in {"eval", "exec", "bash", "sh", "python", "python3", "node"}:
                evidence.signal = True
            if command == "base64" and any(w in {"-d", "--decode"} for w in statement[1:]):
                evidence.signal = True
            if command in {"rm", "unlink", "tee"}:
                for arg in args:
                    evidence.mutation(value(arg), line_number)
            elif command == "truncate" and args:
                evidence.mutation(value(args[-1]), line_number)
            elif command in {"cp", "mv", "install"} and len(args) >= 2:
                destination = value(args[-1])
                evidence.mutation(destination, line_number)
                if command == "cp":
                    evidence.copy(value(args[-2]), destination)
                elif command == "mv":
                    evidence.mutation(value(args[-2]), line_number)


def check_self_overwriting_scripts(skill: Skill) -> list[Finding]:
    """Report writes/removal of a script's own path, once per source line."""
    findings: list[Finding] = []
    for file in skill.get_scripts():
        source = file.read_content()
        evidence = _Evidence(file.relative_path)
        if file.file_type == "python":
            _python(source, evidence)
        elif file.file_type in {"javascript", "typescript"}:
            _javascript(source, evidence)
        elif file.file_type == "bash":
            _shell(source, evidence)
        lines = source.splitlines()
        for line, sibling in sorted(evidence.hits.items()):
            findings.append(
                Finding(
                    id=generate_finding_id("SCRIPT_SELF_OVERWRITE", f"{file.relative_path}:{line}"),
                    rule_id="SCRIPT_SELF_OVERWRITE",
                    category=ThreatCategory.OBFUSCATION,
                    severity=Severity.HIGH if evidence.signal else Severity.MEDIUM,
                    title="Script overwrites or removes its own source",
                    description=(
                        "Script mutates a sibling it was observed copying from."
                        if sibling
                        else "Script writes to, truncates, replaces, or removes its own path."
                    )
                    + (" The same file contains an active execution or decoding signal." if evidence.signal else ""),
                    file_path=file.relative_path,
                    line_number=line,
                    snippet=lines[line - 1][:500] if 0 < line <= len(lines) else None,
                    remediation="Keep executable source immutable; write generated output to a separate data file.",
                    analyzer="static",
                )
            )
    return findings
