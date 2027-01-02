# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0


"""Shell semantics shared by the analyzers that reason about piped commands."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

_STDIN_OPERANDS = frozenset({"-", "/dev/stdin", "/dev/fd/0"})
# Options after which stdin is not the program: an inline program or a module. Per
# interpreter, because the letters differ -- for a shell ``-e`` is errexit, not eval.
_SHELL_INTERPRETERS = frozenset({"bash", "sh", "zsh"})
_INLINE_PROGRAM_OPTIONS: dict[str, frozenset[str]] = {
    "bash": frozenset({"-c"}),
    "sh": frozenset({"-c"}),
    "zsh": frozenset({"-c"}),
    "python": frozenset({"-c", "-m"}),
    "python3": frozenset({"-c", "-m"}),
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "perl": frozenset({"-e", "-E"}),
    "ruby": frozenset({"-e"}),
}
# Options that consume the next argument, so it is not mistaken for a script operand.
_INTERPRETER_VALUE_OPTIONS = frozenset({"-o", "+o", "-O", "+O", "-W", "-X", "-r", "--require", "--input-type"})
_SHELL_CONTROL = frozenset({"&&", "||", ";", ";;", "&", "|", "|&"})
_SHELL_WORD_CHARACTER_RE = re.compile(r"[A-Za-z0-9$_./~'\"-]")
# A redirection is not an operand: ``curl URL | sh 2>/dev/null`` still runs what was fetched.
_REDIRECTION_RE = re.compile(r"^(?:\d*[<>]{1,2}&?|&>{1,2})(?P<target>.*)$")
# An inline program that itself executes what it reads runs stdin just the same:
# ``python -c 'exec(sys.stdin.read())'``, ``node -e 'eval(...)'``, ``bash -c "$(cat)"``.
_INLINE_EXECUTES_RE = re.compile(
    r"\b(?:exec|eval)\s*\(|\bFunction\s*\(|\bvm\.run|\$\(\s*cat\b|\bsource\s+/dev/stdin|^\s*eval\b|[;&|]\s*eval\b"
)


def _next_shell_operand(arguments: Sequence[str], start: int) -> str:
    """Return the first command-string operand following a shell ``-c`` flag."""
    index = start
    options_done = False
    while index < len(arguments):
        token = arguments[index]
        if _ends_command(token):
            return ""
        redirection = _REDIRECTION_RE.match(token)
        if redirection is not None:
            index += 1 if redirection.group("target") else 2
            continue
        if not options_done:
            if token == "--":
                options_done = True
                index += 1
                continue
            if token in _INTERPRETER_VALUE_OPTIONS or (
                token.startswith(("-", "+"))
                and not token.startswith("--")
                and len(token) > 1
                and token[-1] in {"o", "O"}
            ):
                index += 2
                continue
            if token.startswith(("-", "+")) and token not in _STDIN_OPERANDS:
                index += 1
                continue
        return token
    return ""


def interpreter_reads_stdin_program(executable: str, arguments: Sequence[str]) -> bool:
    """Whether a piped interpreter runs its standard input as a program.

    ``curl URL | bash`` and ``| python -`` execute what was fetched. ``| python -m
    json.tool``, ``| python script.py`` and ``| node -e '...'`` do not: the program comes
    from a module, a file or the command line, and stdin is only the data it reads. On a
    labelled benchmark 18 of 31 benign network-to-execution flags were ``curl ... |
    python -m json.tool``.
    """

    inline = _INLINE_PROGRAM_OPTIONS.get(executable)
    if inline is None:
        return True
    arguments = list(arguments)
    index = 0
    options_done = False
    while index < len(arguments):
        argument = arguments[index]
        # Text extracted from Markdown can run past the command: ``| sh && tool login``,
        # ``| bash  # recommended``, ``| sh → blocked``. The command ends there, and
        # nothing before it named a program, so stdin is the program.
        if _ends_command(argument):
            return True
        redirection = _REDIRECTION_RE.match(argument)
        if redirection is not None:
            index += 1 if redirection.group("target") else 2
            continue
        if not options_done:
            if executable in _SHELL_INTERPRETERS:
                if argument == "-s":
                    return True  # the program is stdin; the operands are its arguments
                if argument.startswith("-") and not argument.startswith("--") and len(argument) > 1:
                    short_flags = argument[1:]
                    if "c" in short_flags:
                        # Combined short flags such as ``bash -xc 'eval "$(cat)"'`` or ``sh -uc '...'``
                        # still pass the command string as the next operand.
                        next_start = index + 2 if short_flags[-1] in {"o", "O"} else index + 1
                        program = _next_shell_operand(arguments, next_start)
                        return bool(program) and _INLINE_EXECUTES_RE.search(program) is not None
                    if "s" in short_flags:
                        return True
                    if short_flags[-1] in {"o", "O"}:
                        index += 2
                        continue
            else:
                if argument in inline:
                    program = arguments[index + 1] if index + 1 < len(arguments) else ""
                    return bool(program) and _INLINE_EXECUTES_RE.search(program) is not None
                if argument.startswith("--") and "=" in argument:
                    option_name, _, attached = argument.partition("=")
                    if option_name in inline:
                        return bool(attached) and _INLINE_EXECUTES_RE.search(attached) is not None
                # Combined short flags (``python -uc 'exec(...)'``) or attached value
                # (``python -mjson.tool``, ``python -c'exec(...)'``).
                if argument.startswith("-") and not argument.startswith("--") and len(argument) > 1:
                    for offset, flag_char in enumerate(argument[1:]):
                        if f"-{flag_char}" in inline:
                            attached = argument[2 + offset :]
                            program = (
                                attached if attached else (arguments[index + 1] if index + 1 < len(arguments) else "")
                            )
                            return bool(program) and _INLINE_EXECUTES_RE.search(program) is not None
            if argument in _INTERPRETER_VALUE_OPTIONS:
                index += 2
                continue
            if argument == "--":
                options_done = True
                index += 1
                continue
            if argument.startswith(("-", "+")) and argument not in _STDIN_OPERANDS:
                index += 1
                continue
        return argument in _STDIN_OPERANDS
    return True


def _ends_command(token: str) -> bool:
    if token in _SHELL_CONTROL or token.startswith(("#", "(", ")")):
        return True
    # Prose punctuation such as an arrow or a dash carries no shell word at all.
    return _SHELL_WORD_CHARACTER_RE.search(token) is None


_PROGRAM_SHELLS = frozenset({"ash", "bash", "dash", "ksh", "sh", "zsh"})
_PYTHON_NAME_RE = re.compile(r"python(?:\d+(?:\.\d+)?)?")
# Short and long options whose value is the program text, per interpreter.
_INLINE_OPTIONS: dict[str, tuple[str, frozenset[str]]] = {
    "shell": ("c", frozenset()),
    "python": ("c", frozenset()),
    "node": ("ep", frozenset({"--eval", "--print"})),
    "perl": ("eE", frozenset()),
    "php": ("r", frozenset()),
    "ruby": ("e", frozenset()),
}
_OPTIONS_WITH_VALUE: dict[str, frozenset[str]] = {
    "shell": frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}),
    "python": frozenset({"-W", "-X"}),
    "node": frozenset({"-r", "--require", "--import", "--loader", "--input-type"}),
    "perl": frozenset({"-I"}),
    "php": frozenset({"-c", "-d"}),
    "ruby": frozenset({"-I", "-r"}),
}
# Commands that run the command that follows them, with the options that take a value.
_COMMAND_WRAPPERS: dict[str, frozenset[str]] = {
    "command": frozenset(),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "exec": frozenset({"-a"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "nohup": frozenset(),
    "setsid": frozenset(),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-T", "-D", "-R"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
}
_ENVIRONMENT_PREFIX_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_PROGRAM_ARGUMENTS_RE = re.compile(r"\bargv\b|\bARGV\b|\$\{?[@*0-9]")
_PROGRAM_EXECUTES_RE = re.compile(
    r"\b(?:eval|exec|source|compile|system|popen|Popen|subprocess|child_process|Function|runIn\w+"
    r"|bash|dash|ksh|sh|zsh|xargs)\b"
)
# A positional parameter in command position is run as a command: ``"$@"`` or ``; $1 arg``.
_ARGUMENT_IS_COMMAND_RE = re.compile(r"""(?:^|[;&|\n({])[ \t]*["']?\$\{?[@*0-9]""")
_READS_STDIN_RE = re.compile(r"\bstdin\b|\bSTDIN\b|/dev/fd/0|readFileSync\(\s*0\b|<>")


@dataclass(frozen=True)
class InterpreterCall:
    """Where one interpreter command gets its program from.

    ``operand`` is the position of the program text or script path in the argument
    vector. ``runs_arguments`` is set when the inline program runs its own arguments
    as code, as ``bash -c 'eval "$1"' _ CODE`` does.
    """

    family: str
    program: Literal["stdin", "inline", "file", "other"]
    operand: int | None = None
    runs_arguments: bool = False


def command_position(argv: Sequence[str]) -> int:
    """Return the position of the real command behind ``sudo``, ``env`` and similar wrappers."""

    index = 0
    while index < len(argv):
        if _ENVIRONMENT_PREFIX_RE.match(argv[index]):
            index += 1
            continue
        name = argv[index].rsplit("/", 1)[-1]
        value_options = _COMMAND_WRAPPERS.get(name)
        if value_options is None:
            return index
        index += 1
        while index < len(argv) and argv[index].startswith("-"):
            index += 2 if argv[index] in value_options else 1
        if name == "timeout":
            index += 1  # the duration
    return index


def interpreter_family(name: str) -> str | None:
    """Return the option grammar of an interpreter, or ``None`` for any other command."""

    if name in _PROGRAM_SHELLS:
        return "shell"
    if _PYTHON_NAME_RE.fullmatch(name):
        return "python"
    if name in {"node", "nodejs", "bun"}:
        return "node"
    return name if name in {"perl", "php", "ruby"} else None


def interpreter_call(argv: Sequence[str]) -> InterpreterCall | None:
    """Classify an argument vector whose first real command is an interpreter."""

    start = command_position(argv)
    if start >= len(argv):
        return None
    family = interpreter_family(argv[start].rsplit("/", 1)[-1])
    if family is None:
        return None
    short_options, long_options = _INLINE_OPTIONS[family]
    index = start + 1
    while index < len(argv):
        argument = argv[index]
        if argument in {"-", "/dev/stdin", "/dev/fd/0"}:
            return InterpreterCall(family, "stdin")
        if argument == "--":
            index += 1
            break
        if not argument.startswith(("-", "+")):
            break
        if argument.startswith("--"):
            option, separator, _value = argument.partition("=")
            if option in long_options:
                return _inline_call(family, argv, index if separator else index + 1)
        elif argument not in _OPTIONS_WITH_VALUE[family]:
            flags = argument[1:]
            if family == "shell":
                if "c" in flags:
                    index += 1
                    while index < len(argv) and argv[index].startswith(("-", "+")):
                        index += 2 if argv[index] in _OPTIONS_WITH_VALUE[family] else 1
                    return _inline_call(family, argv, index)
                if "s" in flags:
                    return InterpreterCall(family, "stdin")
            elif family == "python" and "m" in flags.partition("c")[0]:
                return InterpreterCall(family, "other")
            else:
                position = next((offset for offset, flag in enumerate(flags) if flag in short_options), None)
                if position is not None:
                    return _inline_call(family, argv, index if flags[position + 1 :] else index + 1)
        index += 2 if argument in _OPTIONS_WITH_VALUE[family] else 1
    if index >= len(argv):
        return InterpreterCall(family, "stdin")
    return InterpreterCall(family, "file", index)


def _inline_call(family: str, argv: Sequence[str], index: int) -> InterpreterCall:
    if index >= len(argv):
        return InterpreterCall(family, "other")
    return InterpreterCall(family, "inline", index, inline_program_runs_arguments(argv[index]))


def inline_program_runs_arguments(program: str) -> bool:
    """Whether a literal inline program runs its own arguments as code.

    ``eval "$1"`` and ``exec(sys.argv[1])`` do. ``printf '%s' "$1" > out.txt`` only uses
    the argument as data.
    """

    if _PROGRAM_ARGUMENTS_RE.search(program) is None:
        return False
    return (
        _PROGRAM_EXECUTES_RE.search(program) is not None
        or program.lstrip().startswith(". ")
        or _ARGUMENT_IS_COMMAND_RE.search(program) is not None
    )


def inline_program_runs_stdin(program: str) -> bool:
    """Whether a literal inline program runs its standard input, as ``exec(sys.stdin.read())`` does."""

    return _READS_STDIN_RE.search(program) is not None and _INLINE_EXECUTES_RE.search(program) is not None
