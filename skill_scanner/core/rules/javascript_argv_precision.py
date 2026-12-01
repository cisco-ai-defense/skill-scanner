# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Prove that a JavaScript file's ``child_process`` use never reaches a shell.

Used to downgrade the import-line match of ``COMMAND_INJECTION_JS_CHILD_PROCESS``.
The proof is deliberately narrow: it accepts an unused import, or direct
argv-based ``execFile`` and ``spawn`` calls (including their synchronous forms). Anything
it does not recognize returns ``False`` so the severity is left unchanged.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ..static_analysis.javascript_tokens import JavascriptToken, tokenize_javascript

_MODULES = frozenset({"child_process", "node:child_process"})
_ARGV_METHODS = frozenset({"execFile", "execFileSync", "spawn", "spawnSync"})
_DECLARATORS = frozenset({"const", "let", "var"})
# Executables that run their arguments as code or as another command.
_INDIRECT_EXECUTABLES = frozenset(
    "ash awk bash bun busybox cmd csh dash deno env find fish ksh lua nice node nohup npm npx osascript "
    "perl php pnpm powershell pwsh python ruby sh ssh sudo tcsh timeout wsl xargs yarn zsh".split()
)
_SCRIPT_SUFFIXES = (".bat", ".cmd", ".ps1", ".sh", ".js", ".py")
_OPENERS = {"(": ")", "[": "]", "{": "}"}


def _arguments(tokens: list[JavascriptToken], opening: int) -> list[list[JavascriptToken]] | None:
    """Split the bracketed group at ``opening`` on its top-level commas."""

    stack: list[str] = []
    groups: list[list[JavascriptToken]] = [[]]
    for index in range(opening, len(tokens)):
        token = tokens[index]
        punctuation = token.value if token.kind == "punctuation" else ""
        if punctuation in _OPENERS:
            stack.append(_OPENERS[punctuation])
            if len(stack) == 1:
                continue
        elif stack and punctuation == stack[-1]:
            stack.pop()
            if not stack:
                return [group for group in groups if group]
        elif punctuation == "," and len(stack) == 1:
            groups.append([])
            continue
        groups[-1].append(token)
    return None


def _is_plain_object(argument: list[JavascriptToken]) -> bool:
    """Accept an object literal whose keys are all visible (no spread/computed)."""

    if argument[0].value != "{" or _closing_bracket(argument, 0) != len(argument) - 1:
        return False
    entries = _arguments(argument, 0)
    return entries is not None and all(
        entry[0].value not in {".", "[", "__proto__"} and "\\" not in entry[0].value for entry in entries
    )


def _is_direct_executable(name: str) -> bool:
    base = re.split(r"[/\\]", name.lower())[-1].removesuffix(".exe")
    if not base or base.endswith(_SCRIPT_SUFFIXES):
        return False
    return base.rstrip("0123456789.") not in _INDIRECT_EXECUTABLES


def _closing_bracket(tokens: list[JavascriptToken], opening: int) -> int | None:
    stack: list[str] = []
    for index in range(opening, len(tokens)):
        token = tokens[index]
        if token.kind != "punctuation":
            continue
        if token.value in _OPENERS:
            stack.append(_OPENERS[token.value])
        elif stack and token.value == stack[-1]:
            stack.pop()
            if not stack:
                return index
    return None


def _constant_literals(tokens: list[JavascriptToken]) -> dict[str, tuple[int, JavascriptToken]]:
    """Index complete, simple constant initializers by binding."""
    constants: dict[str, tuple[int, JavascriptToken]] = {}
    seen: set[str] = set()
    for index in range(1, len(tokens) - 2):
        name = tokens[index]
        if name.kind != "identifier" or tokens[index - 1].value != "const" or tokens[index + 1].value != "=":
            continue
        if name.value in seen:
            constants.pop(name.value, None)
            continue
        seen.add(name.value)
        first = index + 2
        literal = tokens[first]
        if literal.kind == "string":
            end = first
        elif literal.kind == "punctuation" and literal.value == "[":
            end = _closing_bracket(tokens, first)
        else:
            continue
        if end is None:
            continue
        if end + 1 < len(tokens):
            following = tokens[end + 1]
            statement_boundary = following.kind == "punctuation" and following.value in {";", ",", "}"}
            automatic_semicolon = (
                following.kind == "identifier"
                and following.line > tokens[end].line
                and following.value not in {"in", "instanceof", "as", "satisfies"}
            )
            if not statement_boundary and not automatic_semicolon:
                continue
        constants[name.value] = (index, literal)
    return constants


def _is_callback(argument: list[JavascriptToken]) -> bool:
    start = int(argument[0].value == "async")
    if start == len(argument):
        return False
    token = argument[start]
    if token.value == "function":
        parameters = start + 1
        if parameters < len(argument) and argument[parameters].kind == "identifier":
            parameters += 1
        if parameters >= len(argument) or argument[parameters].value != "(":
            return False
        end = _closing_bracket(argument, parameters)
        body = end + 1 if end is not None else len(argument)
        return (
            body < len(argument)
            and argument[body].value == "{"
            and _closing_bracket(argument, body) == len(argument) - 1
        )
    end = _closing_bracket(argument, start) if token.value == "(" else start
    return (
        (token.kind == "identifier" or token.value == "(")
        and end is not None
        and [item.value for item in argument[end + 1 : end + 3]] == ["=", ">"]
    )


def _is_argv_call(
    tokens: list[JavascriptToken],
    opening: int,
    method: str,
    constants: dict[str, tuple[int, JavascriptToken]],
    token_positions: dict[int, int],
    constant_uses: dict[str, set[int]],
) -> bool:
    arguments = _arguments(tokens, opening)
    if not arguments:
        return False
    executable, rest = arguments[0], arguments[1:]
    if len(executable) != 1:
        return False
    literal = executable[0]
    if literal.kind == "identifier":
        name = literal.value
        if name not in constants:
            return False
        declaration, literal = constants[name]
        constant_uses[name].update((declaration, opening + 1))
    if literal.kind != "string" or not _is_direct_executable(literal.value):
        return False
    if not rest:
        return method.startswith("execFile")

    argv, options = rest[0], rest[1:]
    if argv[0].value == "{":
        if not method.startswith("execFile") or not _is_plain_object(argv):
            return False
    elif argv[0].value != "[":
        name = argv[0].value
        if len(argv) != 1 or argv[0].kind != "identifier" or name not in constants:
            return False
        declaration, value = constants[name]
        if value.kind != "punctuation" or value.value != "[":
            return False
        constant_uses[name].update((declaration, token_positions[id(argv[0])]))
    elif _closing_bracket(argv, 0) != len(argv) - 1:
        return False
    for argument in options:
        if not _is_callback(argument) and not _is_plain_object(argument):
            return False
    return True


def child_process_use_is_shell_free(source: str) -> bool:
    """Return ``True`` only when every ``child_process`` use is proven shell-free."""

    tokenization = tokenize_javascript(source)
    if not tokenization.complete:
        return False
    tokens = list(tokenization.tokens)
    if any(token.value in {"shell", "eval"} for token in tokens):
        return False

    # Local name -> original API, including APIs that cannot be downgraded.
    bindings: dict[str, str] = {}
    namespaces: set[str] = set()
    declarations: set[int] = set()

    for index, token in enumerate(tokens):
        if "child_process" not in token.value:
            continue
        if token.kind != "string" or token.value not in _MODULES:
            return False
        # Locate the binding clause that precedes the module specifier.
        if index >= 1 and tokens[index - 1].value == "from":
            end, keywords, rename = index - 2, frozenset({"import"}), "as"
        elif (
            index >= 3
            and [item.value for item in tokens[index - 3 : index]] == ["=", "require", "("]
            and index + 1 < len(tokens)
            and tokens[index + 1].value == ")"
            and (index + 2 >= len(tokens) or tokens[index + 2].value not in {".", "[", "(", "?"})
        ):
            end, keywords, rename = index - 4, _DECLARATORS, ":"
        else:
            return False

        if end >= 0 and tokens[end].value == "}":
            start = end
            while start >= 0 and tokens[start].value != "{":
                start -= 1
            if start < 1 or tokens[start - 1].value not in keywords:
                return False
            for entry in _arguments(tokens, start) or []:
                values = [item.value for item in entry]
                if len(values) == 1:
                    imported = local = values[0]
                elif len(values) == 3 and values[1] == rename:
                    imported, _, local = values
                else:
                    return False
                bindings[local] = imported
            declarations.update(range(start, end + 1))
        elif rename == "as" and end >= 3 and [t.value for t in tokens[end - 3 : end]] == ["import", "*", "as"]:
            namespaces.add(tokens[end].value)
            declarations.add(end)
        elif rename == ":" and end >= 1 and tokens[end - 1].value in _DECLARATORS:
            namespaces.add(tokens[end].value)
            declarations.add(end)
        else:
            return False

    # ``const run = promisify(execFile)`` keeps the argv calling convention.
    if any(token.kind == "string" and token.value in {"util", "node:util"} for token in tokens):
        for index in range(len(tokens) - 5):
            window = [item.value for item in tokens[index : index + 6]]
            if (
                window[0] == "const"
                and window[2:4] == ["=", "promisify"]
                and window[4] == "("
                and bindings.get(window[5]) == "execFile"
                and index + 6 < len(tokens)
                and tokens[index + 6].value == ")"
            ):
                bindings[window[1]] = "execFile"
                declarations.update({index + 1, index + 5})

    constants = _constant_literals(tokens)
    token_positions = {id(token): index for index, token in enumerate(tokens)}
    constant_uses: dict[str, set[int]] = defaultdict(set)
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or index in declarations:
            continue
        if token.value not in bindings and token.value not in namespaces:
            continue
        is_property = index >= 1 and tokens[index - 1].value == "."
        is_spread = index >= 2 and tokens[index - 2].value == "."
        if is_property and not is_spread:
            continue
        opening = index + 1
        method = bindings.get(token.value)
        if token.value in namespaces:
            if (
                index + 2 >= len(tokens)
                or tokens[index + 1].value != "."
                or tokens[index + 2].value not in _ARGV_METHODS
            ):
                return False
            method = tokens[index + 2].value
            opening = index + 3
        if method not in _ARGV_METHODS:
            return False
        if (
            opening >= len(tokens)
            or tokens[opening].value != "("
            or not _is_argv_call(tokens, opening, method, constants, token_positions, constant_uses)
        ):
            return False
    # Any other mention, such as a parameter, reassignment, or shadow, voids the proof.
    for index, token in enumerate(tokens):
        if token.kind == "identifier" and token.value in constant_uses and index not in constant_uses[token.value]:
            return False
    return True


__all__ = ["child_process_use_is_shell_free"]
