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
from collections.abc import Callable

from ..static_analysis.javascript_tokens import (
    MAX_JAVASCRIPT_STRING_CHARS,
    JavascriptToken,
    tokenize_javascript,
)

_MODULES = frozenset({"child_process", "node:child_process"})
_ARGV_METHODS = frozenset({"execFile", "execFileSync", "spawn", "spawnSync"})
_DECLARATORS = frozenset({"const", "let", "var"})
# A binary not on this list may be a script or another command interpreter.
_DIRECT_EXECUTABLES = frozenset({"curl", "git", "ls", "unzip"})
_GIT_READ_ONLY_COMMANDS = frozenset({"status", "version"})
# curl has over 250 options. Many send, read or write a file, and any unique prefix of a long
# option works (``--upload``), so only options known to be harmless are accepted.
_CURL_PLAIN_FLAGS = frozenset(
    """--compressed --disable --fail --fail-with-body --globoff --head --http1.1 --http2 --include --ipv4 --ipv6
    --location --no-buffer --no-progress-meter --progress-bar --show-error --silent --tlsv1.2 --tlsv1.3 --verbose
    --version""".split()
)
_CURL_PLAIN_SHORT_FLAGS = frozenset("#46ILNSVfgiqsv")
_CURL_VALUE_FLAGS = frozenset(
    """-A -e -m -r --connect-timeout --max-filesize --max-redirs --max-time --range --referer --retry --retry-delay
    --retry-max-time --user-agent""".split()
)
# These values can name a file to read (``@file``) or write (``%output{file}``).
_CURL_TEXT_FLAGS = frozenset({"-H", "--header", "-w", "--write-out"})
_CURL_OUTPUT_FLAGS = frozenset({"-o", "--output"})
_CURL_DISCARDED_OUTPUTS = frozenset({"-", "/dev/null"})
_SAFE_OPTION_KEYS = frozenset({"windowsHide", "timeout", "maxBuffer", "encoding", "shell"})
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
    """Accept only explicit options that cannot select a shell or executable."""

    if argument[0].value != "{" or _closing_bracket(argument, 0) != len(argument) - 1:
        return False
    entries = _arguments(argument, 0)
    if entries is None:
        return False
    seen_keys: set[str] = set()
    for entry in entries:
        if (
            len(entry) < 3
            or entry[0].kind not in {"identifier", "string"}
            or entry[0].value not in _SAFE_OPTION_KEYS
            or entry[1].value != ":"
        ):
            return False
        key, value = entry[0].value, entry[2:]
        if key in seen_keys:
            return False
        seen_keys.add(key)
        if key in {"windowsHide", "shell"}:
            allowed = {"false"} if key == "shell" else {"true", "false"}
            if len(value) != 1 or value[0].kind != "identifier" or value[0].value not in allowed:
                return False
        elif key == "encoding":
            if len(value) != 1 or value[0].kind != "string":
                return False
        elif not value or any(token.kind != "punctuation" or token.value not in "0123456789" for token in value):
            return False
    return True


def _is_direct_executable(name: str) -> bool:
    return name in _DIRECT_EXECUTABLES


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


def _constant_literals(tokens: list[JavascriptToken]) -> dict[str, tuple[int, list[JavascriptToken]]]:
    """Index complete, simple constant initializers by binding."""
    constants: dict[str, tuple[int, list[JavascriptToken]]] = {}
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
        end: int | None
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
        constants[name.value] = (index, tokens[first : end + 1])
    return constants


def _names_used_elsewhere(tokens: list[JavascriptToken]) -> set[str]:
    """Names that stand in another place than their ``const`` and behind an output option of curl."""
    return {
        token.value
        for index, token in enumerate(tokens)
        if token.kind == "identifier"
        and (index == 0 or tokens[index - 1].value != "const")
        and not (index > 1 and tokens[index - 1].value == "," and tokens[index - 2].value in _CURL_OUTPUT_FLAGS)
    }


def _option_names(tokens: list[JavascriptToken]) -> set[str]:
    """Names that are given a text with a leading dash anywhere in the file, such as ``let flag = "-T"``."""
    return {
        name.value
        for name, equals, value in zip(tokens, tokens[1:], tokens[2:], strict=False)
        if name.kind == "identifier" and equals.value == "=" and value.kind == "string" and value.value.startswith("-")
    }


def _is_safe_argv(
    executable: str,
    argument: list[JavascriptToken],
    named_outputs: Callable[[str], bool],
    option_names: set[str],
) -> bool:
    """Accept visible argv elements, a bounded set of Git operations and plain curl requests."""

    if not argument or argument[0].value != "[" or _closing_bracket(argument, 0) != len(argument) - 1:
        return False
    elements = _arguments(argument, 0)
    if elements is None or any(
        len(element) != 1 or element[0].kind not in {"identifier", "string"} for element in elements
    ):
        return False
    if executable == "git":
        if len(elements) == 2 and all(len(element) == 1 and element[0].kind == "string" for element in elements):
            if [element[0].value for element in elements] == ["rev-parse", "HEAD"]:
                return True
        return bool(elements and elements[0][0].kind == "string" and elements[0][0].value in _GIT_READ_ONLY_COMMANDS)
    if executable == "curl":
        if any(element[0].kind == "identifier" and element[0].value in option_names for element in elements):
            return False  # An option, which the names below are not expected to hold
        return _is_plain_curl_request([element[0] for element in elements], named_outputs)
    return True


def _is_plain_curl_request(arguments: list[JavascriptToken], named_outputs: Callable[[str], bool]) -> bool:
    """Accept a request that sends nothing and writes to no visible path.

    Names may stand for the URL, and for the output file where ``named_outputs`` allows it.
    """

    index = 0
    while index < len(arguments):
        argument = arguments[index]
        value = argument.value if argument.kind == "string" else None
        index += 1
        if value is None or re.match(r"(?i)https?://", value):
            continue
        if value in _CURL_PLAIN_FLAGS or (
            re.fullmatch(r"-[^-]+", value) and _CURL_PLAIN_SHORT_FLAGS.issuperset(value[1:])
        ):
            continue
        operand = arguments[index] if index < len(arguments) else None
        index += 1
        if operand is None:
            return False
        text = operand.value if operand.kind == "string" else None
        if value in _CURL_VALUE_FLAGS:
            continue
        if value in _CURL_TEXT_FLAGS and text is not None and "@" not in text and "%output" not in text:
            continue
        if value in _CURL_OUTPUT_FLAGS and (
            named_outputs(operand.value) if text is None else text in _CURL_DISCARDED_OUTPUTS
        ):
            continue
        return False
    return True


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
    constants: dict[str, tuple[int, list[JavascriptToken]]],
    token_positions: dict[int, int],
    constant_uses: dict[str, set[int]],
    option_names: set[str],
) -> bool:
    arguments = _arguments(tokens, opening)
    if not arguments:
        return False
    executable, rest = arguments[0], arguments[1:]

    def named_outputs(name: str) -> bool:
        # A path that the file spells out elsewhere is not unknown. spawnSync calls are also
        # reported one by one, so there an unknown path stays unproven.
        if method == "spawnSync":
            return False
        _, value = constants.get(name, (0, None))
        return value is None or (len(value) == 1 and value[0].value in _CURL_DISCARDED_OUTPUTS)

    if len(executable) != 1:
        return False
    literal = executable[0]
    if literal.kind == "identifier":
        name = literal.value
        if name not in constants:
            return False
        declaration, value = constants[name]
        if len(value) != 1:
            return False
        literal = value[0]
        constant_uses[name].update((declaration, opening + 1))
    if literal.kind != "string" or not _is_direct_executable(literal.value):
        return False
    executable_name = literal.value
    if not rest:
        return method.startswith("execFile") and executable_name != "git"

    argv, options = rest[0], rest[1:]
    if argv[0].value == "{":
        if not method.startswith("execFile") or executable_name == "git" or not _is_plain_object(argv):
            return False
    elif argv[0].value != "[":
        name = argv[0].value
        if len(argv) != 1 or argv[0].kind != "identifier" or name not in constants:
            return False
        declaration, value = constants[name]
        if not _is_safe_argv(executable_name, value, named_outputs, option_names):
            return False
        constant_uses[name].update((declaration, token_positions[id(argv[0])]))
    elif not _is_safe_argv(executable_name, argv, named_outputs, option_names):
        return False
    for argument in options:
        if not _is_callback(argument) and not _is_plain_object(argument):
            return False
    return True


def _bind_promisified_exec_file(
    tokens: list[JavascriptToken], bindings: dict[str, str], namespaces: set[str], declarations: set[int]
) -> bool:
    """Trust ``promisify`` only when its own binding is an explicit util import."""

    uses = [index for index, token in enumerate(tokens) if token.kind == "identifier" and token.value == "promisify"]
    if not uses:
        return True
    imports = [
        index
        for index in uses
        if index >= 2
        and index + 3 < len(tokens)
        and [token.value for token in tokens[index - 2 : index + 3]] == ["import", "{", "promisify", "}", "from"]
        and tokens[index + 3].kind == "string"
        and tokens[index + 3].value in {"util", "node:util"}
    ]
    if len(imports) != 1 or "promisify" in bindings or "promisify" in namespaces:
        return False

    direct_exec_file = {name for name, method in bindings.items() if method == "execFile"}
    for index in uses:
        if index == imports[0]:
            continue
        start = index - 3
        end = index + 3
        if (
            start < 0
            or end >= len(tokens)
            or tokens[start].value != "const"
            or tokens[start + 1].kind != "identifier"
            or tokens[start + 2].value != "="
            or tokens[index + 1].value != "("
            or tokens[index + 2].kind != "identifier"
            or tokens[index + 2].value not in direct_exec_file
            or tokens[end].value != ")"
        ):
            return False
        if end + 1 < len(tokens):
            following = tokens[end + 1]
            if following.value not in {";", "}"} and not (
                following.kind == "identifier"
                and following.line > tokens[end].line
                and following.value not in {"in", "instanceof", "as", "satisfies"}
            ):
                return False
        alias = tokens[start + 1].value
        if alias in bindings or alias in namespaces or alias == "promisify":
            return False
        bindings[alias] = "execFile"
        declarations.update({start + 1, index + 2})
    return True


def _uses_unshadowed_require(tokens: list[JavascriptToken]) -> bool:
    """Decline CommonJS proof if ``require`` is used as a local binding or value."""

    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value != "require":
            continue
        if (
            index + 1 >= len(tokens)
            or tokens[index + 1].value != "("
            or (index > 0 and tokens[index - 1].value in {".", "function"})
            or (index > 1 and [item.value for item in tokens[index - 2 : index]] == ["function", "*"])
        ):
            return False
    return True


def child_process_use_is_shell_free(source: str) -> bool:
    """Return ``True`` only when every ``child_process`` use is proven shell-free."""

    tokenization = tokenize_javascript(source)
    # The shared lexer decodes escapes only approximately and truncates long
    # literals. Neither representation can prove a shell option or executable.
    if not tokenization.complete or "\\" in source:
        return False
    tokens = list(tokenization.tokens)
    if any(
        token.value == "eval"
        or (
            token.value == "shell"
            and not (
                token.kind == "identifier"
                and index + 2 < len(tokens)
                and tokens[index + 1].kind == "punctuation"
                and tokens[index + 1].value == ":"
                and tokens[index + 2].kind == "identifier"
                and tokens[index + 2].value == "false"
            )
        )
        or token.value in {"/template/", "/regex/"}
        or (token.kind == "string" and len(token.value) >= MAX_JAVASCRIPT_STRING_CHARS)
        or (token.kind == "identifier" and token.value in {"process", "with"})
        or (token.kind == "string" and token.value in {"process", "node:process"})
        for index, token in enumerate(tokens)
    ) or not _uses_unshadowed_require(tokens):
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
            entries = _arguments(tokens, start)
            if entries is None:
                return False
            for entry in entries:
                values = [item.value for item in entry]
                if len(values) == 1:
                    imported = local = values[0]
                elif len(values) == 3 and values[1] == rename:
                    imported, _, local = values
                else:
                    return False
                if (
                    entry[0].kind != "identifier"
                    or entry[-1].kind != "identifier"
                    or local in bindings
                    or local in namespaces
                ):
                    return False
                bindings[local] = imported
            declarations.update(range(start, end + 1))
        elif rename == "as" and end >= 3 and [t.value for t in tokens[end - 3 : end]] == ["import", "*", "as"]:
            ns_token = tokens[end]
            if ns_token.kind != "identifier" or ns_token.value in bindings or ns_token.value in namespaces:
                return False
            namespaces.add(ns_token.value)
            declarations.add(end)
        elif rename == ":" and end >= 1 and tokens[end - 1].value in _DECLARATORS:
            ns_token = tokens[end]
            if ns_token.kind != "identifier" or ns_token.value in bindings or ns_token.value in namespaces:
                return False
            namespaces.add(ns_token.value)
            declarations.add(end)
        else:
            return False

    # ``const run = promisify(execFile)`` keeps the argv calling convention.
    if not _bind_promisified_exec_file(tokens, bindings, namespaces, declarations):
        return False

    # Require an explicit child_process / node:child_process declaration; never
    # trust an unimported bare ``spawnSync(...)`` whose binding is unknown.
    if not declarations:
        return False

    checked_spawn_sync: set[int] = set()
    checked_receivers: set[int] = set()
    constants = _constant_literals(tokens)
    for name in _names_used_elsewhere(tokens).intersection(constants):
        declaration, value = constants[name]
        if len(value) == 1 and value[0].value in _CURL_DISCARDED_OUTPUTS:
            constants[name] = declaration, []  # Some use of the name may hold another path
    option_names = _option_names(tokens)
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
            or not _is_argv_call(tokens, opening, method, constants, token_positions, constant_uses, option_names)
        ):
            return False
        if token.value in namespaces:
            checked_receivers.add(index)
        if method == "spawnSync":
            checked_spawn_sync.add(opening - 1)
    # Any other mention, such as a parameter, reassignment, or shadow, voids the proof.
    for index, token in enumerate(tokens):
        if token.kind != "identifier":
            continue
        # A property on an unknown receiver is not a verified namespace call.
        if (
            token.value == "spawnSync"
            and index not in declarations
            and index not in checked_spawn_sync
            and index not in checked_receivers
        ):
            return False
        if token.value in constant_uses and index not in constant_uses[token.value]:
            return False
    return True


__all__ = ["child_process_use_is_shell_free"]
