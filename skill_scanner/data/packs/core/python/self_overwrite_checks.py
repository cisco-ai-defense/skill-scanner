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
        self.source_path = PurePosixPath(filename.replace("\\", "/"))
        self.filename = self.source_path.name
        self.siblings: set[str] = set()
        self.hits: dict[int, bool] = {}
        self.signal = False

    def own(self, value: str | None) -> bool:
        return value == _SELF or (
            value is not None and PurePosixPath(value) in {self.source_path, PurePosixPath(self.filename)}
        )

    def mutation(self, value: str | None, line: int) -> None:
        if self.own(value):
            self.hits.setdefault(line, False)
        elif value in self.siblings:
            self.hits.setdefault(line, True)

    def copy(self, source: str | None, destination: str | None) -> None:
        if not source or not self.own(destination) or self.own(source):
            return
        path = PurePosixPath(source)
        if not path.is_absolute() and path.parent in {self.source_path.parent, PurePosixPath(".")}:
            self.siblings.add(source)


def _python(source: str, evidence: _Evidence) -> None:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return
    # Bound recursive expression helpers locally, not the entire file. Compute
    # subtree heights iteratively so a deep unrelated expression cannot suppress
    # shallow mutations before or after it.
    heights: dict[ast.AST, int] = {}
    pending: list[tuple[ast.AST, bool]] = [(tree, False)]
    while pending:
        node, visited = pending.pop()
        if visited:
            heights[node] = 1 + max((heights[child] for child in ast.iter_child_nodes(node)), default=0)
        else:
            pending.append((node, True))
            pending.extend((child, False) for child in ast.iter_child_nodes(node))
    too_deep = {node for node, height in heights.items() if isinstance(node, ast.expr) and height > 100}
    bindings: dict[str, str | None] = {}
    imports: dict[str, str] = {}
    path_bindings: set[str] = set()
    handles: dict[str, str | None] = {}
    rebound: set[str] = set()

    def name(node: ast.AST) -> str:
        if node in too_deep:
            return ""
        if isinstance(node, ast.Name):
            return imports.get(node.id, "" if node.id in rebound else node.id)
        if isinstance(node, ast.Attribute):
            return name(node.value) + "." + node.attr
        return ""

    def value(node: ast.AST | None) -> str | None:
        if node is None or node in too_deep:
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
        if node in too_deep:
            return False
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
        if isinstance(node, ast.Call) and name(node.func) in {"open", "io.open", "os.open"}:
            return (
                value(node.args[0])
                if node.args
                else value(next((kw.value for kw in node.keywords if kw.arg == "file"), None))
            )
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "open"
            and is_path(node.func.value)
        ):
            return value(node.func.value)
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
            if flags is not None and any(name(n) == "os.O_TRUNC" for n in ast.walk(flags)):
                evidence.mutation(first, node.lineno)
        elif qualified in {"os.write", "os.ftruncate"}:
            descriptor = args[0] if args else keywords.get("fd")
            target = handles.get(descriptor.id) if isinstance(descriptor, ast.Name) else handle_value(descriptor)
            evidence.mutation(target, node.lineno)
        elif qualified == "os.close":
            descriptor = args[0] if args else keywords.get("fd")
            if isinstance(descriptor, ast.Name):
                handles.pop(descriptor.id, None)
        elif qualified in {"os.rename", "os.replace", "shutil.move", "shutil.copy", "shutil.copy2", "shutil.copyfile"}:
            source = value(args[0]) if args else value(keywords.get("src"))
            destination = second if len(args) > 1 else value(keywords.get("dst"))
            evidence.mutation(destination, node.lineno)
            if qualified.startswith("shutil.copy"):
                evidence.copy(source, destination)
            else:
                evidence.mutation(source, node.lineno)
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
                destination = value(args[0]) if args else value(keywords.get("target"))
                evidence.mutation(destination, node.lineno)
                evidence.mutation(receiver, node.lineno)

    def invalidate(target: ast.AST) -> None:
        """Clear every fact attached to a newly bound name or target."""
        if isinstance(target, (ast.Name, ast.arg)):
            identifier = target.id if isinstance(target, ast.Name) else target.arg
            bindings.pop(identifier, None)
            path_bindings.discard(identifier)
            handles.pop(identifier, None)
            imports.pop(identifier, None)
            rebound.add(identifier)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                invalidate(item)
        elif isinstance(target, ast.Starred):
            invalidate(target.value)
        else:
            rebound.add(name(target))

    def walk(node: ast.AST) -> None:
        if node in too_deep:
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            # Defaults, annotations, decorators and bases resolve in the
            # defining scope, before parameters shadow names in the body.
            body = [node.body] if isinstance(node, ast.Lambda) else node.body
            body_nodes = set(body)
            for child in ast.iter_child_nodes(node):
                if child not in body_nodes:
                    walk(child)
            # Analyze each lexical scope independently; never leak local aliases.
            saved = bindings.copy()
            saved_paths, saved_handles, saved_imports, saved_rebound = (
                path_bindings.copy(),
                handles.copy(),
                imports.copy(),
                rebound.copy(),
            )
            parameters = getattr(node, "args", None)
            if parameters is not None:
                for arg in [
                    *parameters.posonlyargs,
                    *parameters.args,
                    *parameters.kwonlyargs,
                    parameters.vararg,
                    parameters.kwarg,
                ]:
                    if arg is not None:
                        invalidate(arg)
            for statement in body:
                walk(statement)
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
                target_handle = handle_value(item.context_expr)
                if item.optional_vars is not None:
                    invalidate(item.optional_vars)
                    if isinstance(item.optional_vars, ast.Name):
                        handles[item.optional_vars.id] = target_handle
            for statement in node.body:
                walk(statement)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            walk(node.iter)
            invalidate(node.target)
            for statement in [*node.body, *node.orelse]:
                walk(statement)
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            rhs = getattr(node, "value", None)
            if rhs:
                walk(rhs)
            resolved = None if isinstance(node, ast.AugAssign) else value(rhs)
            resolved_path = rhs is not None and is_path(rhs) and not isinstance(node, ast.AugAssign)
            resolved_handle = handle_value(rhs) if not isinstance(node, ast.AugAssign) else None
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                invalidate(target)
                if isinstance(target, ast.Name):
                    bindings[target.id] = resolved
                    if resolved_path:
                        path_bindings.add(target.id)
                    handles[target.id] = resolved_handle
            return
        if isinstance(node, ast.Call):
            call(node)
        for child in ast.iter_child_nodes(node):
            walk(child)

    try:
        walk(tree)
    except RecursionError:
        # A reduced interpreter recursion limit must not abort the whole scan.
        evidence.hits.clear()
        evidence.siblings.clear()
        evidence.signal = False


def _javascript(source: str, evidence: _Evidence) -> None:
    result = tokenize_javascript(source)
    if not result.complete:
        return
    tokens = result.tokens
    # Cache balanced delimiters once; all subsequent syntax walks can skip
    # nested expressions without rescanning their token ranges.
    closing: dict[int, int] = {}
    opening: dict[int, int] = {}
    stack: list[int] = []
    for i, token in enumerate(tokens):
        if token.kind != "punctuation":
            continue
        if token.value in {"(", "[", "{"}:
            stack.append(i)
        elif token.value in {")", "]", "}"}:
            if not stack or tokens[stack[-1]].value != {")": "(", "]": "[", "}": "{"}[token.value]:
                return
            start = stack.pop()
            closing[start] = i
            opening[i] = start
    if stack:
        return

    parameter_bindings: set[int] = set()

    def parameter_names(start, end):
        # Defaults and type annotations reference names; only binding patterns
        # shadow them. Walk destructuring iteratively, never recurse in input.
        names = []
        pending = [(start, end, False)]
        while pending:
            position, bound, object_pattern = pending.pop()
            while position < bound:
                stop = position
                while stop < bound and tokens[stop].value != ",":
                    stop = closing.get(stop, stop) + 1
                begin = position
                while begin < stop and tokens[begin].value == ".":
                    begin += 1
                if object_pattern and begin + 1 < stop and tokens[begin + 1].value == ":":
                    begin += 2
                if begin < stop:
                    if tokens[begin].value in {"{", "["} and begin in closing:
                        pending.append((begin + 1, closing[begin], tokens[begin].value == "{"))
                    elif tokens[begin].kind == "identifier":
                        names.append(tokens[begin].value)
                        parameter_bindings.add(begin)
                position = stop + 1
        return names

    # Parameter scopes start at the parameter list, not the first call in the
    # body. Function scopes isolate even assignments to captured outer names:
    # merely visiting an uncalled function must not execute those assignments.
    functions: dict[int, tuple[int, list[str]]] = {}
    for i, token in enumerate(tokens):
        if token.value == "function" and token.kind == "identifier":
            start = i + 1
            if start < len(tokens) and tokens[start].value == "*":
                start += 1
            if start < len(tokens) and tokens[start].kind == "identifier":
                start += 1
            end = closing.get(start)
            body = end + 1 if end is not None else len(tokens)
            if body < len(tokens) and tokens[body].value == ":":
                while body < len(tokens) and tokens[body].value not in {"{", ";"}:
                    body += 1
            if end is not None and body < len(tokens) and tokens[body].value == "{":
                params = parameter_names(start + 1, end)
                functions[start] = (closing[body], params)
        elif token.value == "=" and i + 1 < len(tokens) and tokens[i + 1].value == ">":
            previous = i - 1
            start = opening.get(previous, previous)
            if start < 0:
                continue
            params = parameter_names(start + 1, previous) if start != previous else parameter_names(start, i)
            body = i + 2
            if body >= len(tokens):
                continue
            end = closing.get(body)
            if end is None:
                end = body
                while end < len(tokens) and tokens[end].value not in {";", ",", "}"}:
                    end = closing.get(end, end) + 1
            functions[start] = (end, params)

    scopes: list[dict[str, str | None]] = [{}]
    scope_ends: list[int] = [len(tokens)]
    function_scopes: list[int] = [0]

    def lookup(name):
        for scope in reversed(scopes):
            if name in scope:
                return scope[name]
        return None

    def text(items) -> str:
        return "".join(t.value if t.kind != "string" else "<string>" for t in items)

    process_module = "<child_process>"

    def value(items) -> str | None:
        if len(items) == 4 and text(items[:2]) == "require(" and items[2].kind == "string":
            if items[2].value in {"child_process", "node:child_process"} and items[3].value == ")":
                return process_module
        if len(items) == 1:
            token = items[0]
            if token.kind == "string":
                return token.value
            if token.value == "__filename" and not any(token.value in scope for scope in scopes):
                return _SELF
            return lookup(token.value)
        if text(items) == "process.argv[1]" and not any("process" in scope for scope in scopes):
            return _SELF
        return None

    # Supported values contain at most six tokens (process.argv[1]). Never
    # materialize an arbitrary nested argument range just to reject it.
    def range_value(start, end):
        return value(tokens[start:end]) if end - start <= 6 else None

    def statement_break(start, position):
        """Recognize ASI only after a complete expression/type prefix.

        Newlines after '=' or before operators/member access do not end an
        initializer. Balanced nested syntax is skipped by the callers.
        """
        if position <= start:
            return False
        previous, current = tokens[position - 1], tokens[position]
        # The shared lexer emits individual punctuation characters. Prefix
        # updates cannot continue an expression across a physical newline.
        prefix_statement = (
            current.value == "!" and (position + 1 == len(tokens) or tokens[position + 1].value != "=")
        ) or (
            current.value in {"+", "-"}
            and position + 1 < len(tokens)
            and tokens[position + 1].value == current.value
            and tokens[position + 1].line == current.line
        )
        return (
            current.line > previous.line
            and (previous.kind in {"identifier", "string"} or previous.value in {")", "]", "}"})
            and previous.value
            not in {
                "new",
                "await",
                "yield",
                "typeof",
                "void",
                "delete",
                "in",
                "instanceof",
                "as",
                "satisfies",
                "extends",
                "is",
                "keyof",
                "readonly",
                "infer",
            }
            and (
                prefix_statement
                or current.value
                not in {
                    ".",
                    "(",
                    "[",
                    "+",
                    "-",
                    "*",
                    "/",
                    "%",
                    "<",
                    ">",
                    "=",
                    "!",
                    "?",
                    "&",
                    "|",
                    "^",
                    ":",
                    "in",
                    "instanceof",
                    "as",
                    "satisfies",
                    "extends",
                    "is",
                }
            )
        )

    initializer_work = len(tokens) * 8
    argument_work = len(tokens) * 8

    def arguments(start: int):
        nonlocal argument_work
        end = closing.get(start, start)
        parts = []
        begin = position = start + 1
        while position < end:
            argument_work -= 1
            if argument_work < 0:
                return []
            token = tokens[position]
            if token.kind == "punctuation" and token.value == ",":
                parts.append(range_value(begin, position))
                if len(parts) == 2:
                    return parts
                begin = position + 1
            position = closing.get(position, position) + 1
        parts.append(range_value(begin, end))
        return parts

    signals = {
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
    }
    mutations = {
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
    }
    descriptor_writes = {"write", "writeSync", "writev", "writevSync", "ftruncate", "ftruncateSync"}
    relevant = (
        signals
        | mutations
        | descriptor_writes
        | {
            "from",
            "open",
            "openSync",
            "rename",
            "renameSync",
            "copyFile",
            "copyFileSync",
        }
    )

    declarations: dict[int, str] = {}
    for index, token in enumerate(tokens):
        while len(scopes) > 1 and index >= scope_ends[-1]:
            if function_scopes[-1] == len(scopes) - 1:
                function_scopes.pop()
            scopes.pop()
            scope_ends.pop()
        if index in functions:
            end, params = functions[index]
            scopes.append(dict.fromkeys(params))
            scope_ends.append(end)
            function_scopes.append(len(scopes) - 1)
        if token.kind == "punctuation" and token.value == "{":
            scopes.append({})
            scope_ends.append(closing[index])
        if token.kind != "identifier":
            continue
        if token.value == "import":
            # Only default/namespace module bindings have a process receiver;
            # named exec imports remain ordinary direct calls.
            end = index + 1
            receivers = []
            if end < len(tokens) and tokens[end].kind == "identifier":
                receivers.append(tokens[end].value)
                end += 1
                if end < len(tokens) and tokens[end].value == ",":
                    end += 1
            if end + 2 < len(tokens) and tokens[end].value == "*" and tokens[end + 1].value == "as":
                receivers.append(tokens[end + 2].value)
                end += 3
            elif end in closing and tokens[end].value == "{":
                end = closing[end] + 1
            if (
                end + 1 < len(tokens)
                and tokens[end].value == "from"
                and tokens[end + 1].kind == "string"
                and tokens[end + 1].value in {"child_process", "node:child_process"}
            ):
                for receiver in receivers:
                    scopes[-1][receiver] = process_module
        # Assignment RHS ends at a statement boundary, never at a substring of
        # a compound expression (e.g. __filename + '.bak').
        end_name = index + 1
        declaration = declarations.get(index, tokens[index - 1].value if index else "")
        if (
            end_name < len(tokens)
            and tokens[end_name].value == ":"
            and (declaration in {"let", "const", "var"} or index in parameter_bindings)
        ):
            end_name += 1
            # Skip nested type syntax once, and never consume another binding
            # or statement. Object keys and labels are not binding annotations.
            angle_depth = 0
            boundaries = {
                "=",
                ";",
                ",",
                ")",
                "]",
                "}",
                "let",
                "const",
                "var",
                "function",
                "import",
            }
            while end_name < len(tokens):
                part = tokens[end_name].value
                if part in boundaries and not (part == "," and angle_depth):
                    break
                if statement_break(index + 2, end_name):
                    break
                if part == "<":
                    angle_depth += 1
                elif part == ">":
                    angle_depth = max(0, angle_depth - 1)
                end_name = closing.get(end_name, end_name) + 1
        binding_end = end_name
        if declaration in {"let", "const", "var"} and (end_name >= len(tokens) or tokens[end_name].value != "="):
            target = function_scopes[-1] if declaration == "var" else len(scopes) - 1
            scopes[target][token.value] = None
        if (
            end_name < len(tokens)
            and tokens[end_name].value == "="
            and (end_name + 1 >= len(tokens) or tokens[end_name + 1].value != "=")
        ):
            end = end_name + 1
            while end < len(tokens):
                initializer_work -= 1
                if initializer_work < 0:
                    break
                if tokens[end].kind == "punctuation" and tokens[end].value in {";", ",", "}", ")", "]"}:
                    break
                if statement_break(end_name + 1, end):
                    break
                end = closing.get(end, end) + 1
            binding_end = end
            target = len(scopes) - 1
            if declaration == "var":
                target = function_scopes[-1]
            elif declaration not in {"let", "const"}:
                for candidate in range(len(scopes) - 1, function_scopes[-1] - 1, -1):
                    if token.value in scopes[candidate]:
                        target = candidate
                        break
            assigned = range_value(end_name + 1, end) if initializer_work >= 0 else None
            rhs = end_name + 1
            # A synchronous open returns a descriptor, not the path itself.
            # Preserve writable provenance but require a later write/truncate.
            call = rhs + 3
            if (
                initializer_work >= 0
                and call < end
                and tokens[rhs + 1].value == "."
                and tokens[rhs + 2].value == "openSync"
                and tokens[call].value == "("
                and closing.get(call) == end - 1
            ):
                vals = arguments(call)
                if len(vals) > 1 and vals[0] and vals[1] and any(c in vals[1] for c in "wa+"):
                    assigned = "<descriptor>" + vals[0]
            scopes[target][token.value] = assigned
        # Commas in a declaration introduce another binding; commas in nested
        # object/argument expressions were skipped by the syntax walks above.
        if (
            declaration in {"let", "const", "var"}
            and binding_end + 1 < len(tokens)
            and tokens[binding_end].value == ","
            and tokens[binding_end + 1].kind == "identifier"
        ):
            declarations[binding_end + 1] = declaration
        next_index = index + 1
        if token.value not in relevant or next_index >= len(tokens) or tokens[next_index].value != "(":
            continue
        # Named functions introduce parameters here; they are not calls.
        if next_index in functions:
            continue
        method = token.value
        vals = arguments(next_index) if method not in signals else []
        first = vals[0] if vals else None
        second = vals[1] if len(vals) > 1 else None
        if method in signals:
            is_process_exec = True
            if method == "exec" and index >= 2 and tokens[index - 1].value == ".":
                receiver = index - 2
                if tokens[receiver].value == ")":
                    receiver = opening.get(receiver, receiver) - 1
                is_process_exec = range_value(max(receiver, 0), index - 1) == process_module
            if is_process_exec:
                evidence.signal = True
        if method == "from" and index >= 2 and tokens[index - 2].value == "Buffer" and second in {"base64", "hex"}:
            evidence.signal = True
        if method in descriptor_writes and first and first.startswith("<descriptor>"):
            evidence.mutation(first.removeprefix("<descriptor>"), token.line)
        elif method in mutations:
            evidence.mutation(first.removeprefix("<descriptor>") if first else first, token.line)
        elif method in {"open", "openSync"} and second and second.startswith("w"):
            evidence.mutation(first, token.line)
        elif method in {"rename", "renameSync", "copyFile", "copyFileSync"}:
            evidence.mutation(second, token.line)
            if method.startswith("copyFile"):
                evidence.copy(first, second)
            else:
                evidence.mutation(first, token.line)


def _shell(source: str, evidence: _Evidence) -> None:
    bindings: dict[str, str | None] = {}
    heredocs: list[tuple[str, bool]] = []
    quote: str | None = None
    logical_lines: list[str] = []
    logical_start = 1
    at_token_start = True
    continued = False

    def remove_heredocs(line: str) -> str:
        nonlocal quote, at_token_start, continued
        continued = False
        # Inspect operators only outside quotes and arithmetic expressions. Keep
        # every other token, including output redirects after the delimiter.
        result: list[str] = []
        start = i = 0
        arithmetic = 0
        while i < len(line):
            char = line[i]
            if char == "\\" and quote != "'":
                continued = i + 1 == len(line) and quote in {None, '"'}
                at_token_start = False
                i += 2
                continue
            if quote:
                if char == ("'" if quote == "ansi_c" else quote):
                    quote = None
                i += 1
                continue
            if line.startswith("$'", i):
                at_token_start = False
                quote = "ansi_c"
                i += 2
                continue
            if char in {"'", '"', "`"}:
                at_token_start = False
                quote = char
                i += 1
                continue
            if char == "#" and at_token_start:
                line = line[:i]
                break
            at_token_start = char.isspace() or char in ";|&()<>"
            if arithmetic:
                if char == "(":
                    arithmetic += 1
                elif char == ")":
                    arithmetic -= 1
                i += 1
                continue
            if line.startswith("((", i):
                arithmetic = 2
                i += 2
                continue
            if line.startswith("<<<", i):
                i += 3
                continue
            if not line.startswith("<<", i):
                i += 1
                continue
            here = re.match(r"<<(-?)[ \t]*((?:[^\s;|&<>()'\"\\]+|'[^']*'|\"[^\"]*\"|\\.)+)", line[i:])
            if not here:
                i += 2
                continue
            try:
                delimiter = shlex.split(here[2])[0]
            except (ValueError, IndexError):
                i += len(here[0])
                continue
            heredocs.append((delimiter, bool(here[1])))
            result.append(line[start:i])
            result.append(" ")
            i += len(here[0])
            start = i
        result.append(line[start:])
        if quote is None and not line.endswith("\\"):
            at_token_start = True
        return "".join(result)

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

    def without_redirections(words: list[str]) -> list[str]:
        operands: list[str] = []
        redirects = {"<", ">", ">>", ">|", "<>", "<&", ">&", "&>", "&>>", "<<<"}
        i = 0
        while i < len(words):
            word = words[i]
            if i + 1 < len(words) and words[i + 1] in redirects and re.fullmatch(r"(?:\d+|\{[A-Za-z_]\w*\})", word):
                i += 1
                word = words[i]
            if word in redirects:
                i += 2  # operator and its target (including fd duplication)
            else:
                operands.append(word)
                i += 1
        return operands

    # shlex with posix=False retains quotes, so '$0' is not confused with "$0".
    raw_lines = source.split("\n")
    # Strip comments in the same lexical pass as heredocs, so body text never
    # reaches a second, independent quote-state machine.
    for line_number, line in enumerate(raw_lines, 1):
        if heredocs:
            delimiter, strip_tabs = heredocs[0]
            body_line = raw_lines[line_number - 1]
            if (body_line.lstrip("\t") if strip_tabs else body_line) == delimiter:
                heredocs.pop(0)
            continue
        if not logical_lines:
            logical_start = line_number
        cleaned = remove_heredocs(line)
        logical_lines.append(cleaned[:-1] if continued else cleaned)
        if continued:
            continue
        if quote is not None:
            logical_lines.append("\n")
            continue
        line = "".join(logical_lines)
        logical_lines.clear()
        try:
            lexer = shlex.shlex(line, posix=False, punctuation_chars=";|&<>")
            lexer.whitespace_split = True
            lexer.commenters = ""
            words = list(lexer)
        except ValueError:
            continue
        statements: list[list[str]] = [[]]
        statement_lines = [logical_start]
        token_line = logical_start
        for word in words:
            if word in {";", "&", "&&", "||", "|"}:
                statements.append([])
                statement_lines.append(token_line)
            else:
                statements[-1].append(word)
            # Buffered physical newlines occur inside quoted tokens only.
            token_line += word.count("\n")
        for statement, line_number in zip(statements, statement_lines, strict=True):
            while statement and statement[0] in {"then", "else", "do", "if", "elif", "while", "until", "!", "{"}:
                statement = statement[1:]
            if not statement:
                continue
            assignments = []
            while statement:
                assignment = re.fullmatch(r"([A-Za-z_]\w*)=(.*)", statement[0])
                if not assignment:
                    break
                assignments.append((assignment[1], assignment[2]))
                statement = statement[1:]
            for i, word in enumerate(statement[:-1]):
                if word in {">", ">>", ">|"}:
                    evidence.mutation(value(statement[i + 1]), line_number)
            # Arguments and redirects expand before a command's temporary
            # environment is applied. Assignment-only statements persist in order.
            statement = without_redirections(statement)
            if not statement:
                for identifier, rhs in assignments:
                    bindings[identifier] = value(rhs)
                continue
            if statement[0] in {"local", "declare", "export", "readonly"}:
                declared = {operand.split("=", 1)[0] for operand in statement[1:]}
                for identifier, rhs in assignments:
                    if identifier in declared:
                        bindings[identifier] = value(rhs)
                for operand in statement[1:]:
                    declaration = re.fullmatch(r"([A-Za-z_]\w*)=(.*)", operand)
                    if declaration:
                        bindings[declaration[1]] = value(declaration[2])
            command = PurePosixPath(statement[0]).name
            args = [w for w in statement[1:] if not w.startswith("-")]
            if command in {"eval", "bash", "sh", "python", "python3", "node"} or (command == "exec" and args):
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
        lines = source.split("\n")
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
