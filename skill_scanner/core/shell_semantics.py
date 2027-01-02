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
from collections.abc import Container, Sequence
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
    r"\b(?:exec|eval)\s*\(|\bFunction\s*\(|\bvm\.run|\$\(\s*cat\b|\bsource\s+/dev/stdin|^[^\S\n]*eval\b|[;&|({]\s*eval\b",
    re.MULTILINE,
)


def _next_shell_operand(arguments: Sequence[str], start: int) -> str:
    """Return the first command-string operand following a shell ``-c`` flag."""
    index = start
    options_done = False
    while index < len(arguments):
        token = arguments[index]
        # The program itself can start with ``(`` or ``#``. It was quoted, so no command ends there.
        if token in _SHELL_CONTROL:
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
# A cluster of plain flags that ends in an option whose value can follow directly.
_ATTACHED_VALUE_RE = {
    "python": re.compile(r"[bBdEhiIOPqsSuvVx]*[WX]"),
    "perl": re.compile(r"[acfnpsStTuUvwW]*[IMm]"),
    "php": re.compile(r"[d]"),
    "ruby": re.compile(r"[acdlnpsSvwy]*[Ir]"),
}


@dataclass(frozen=True)
class _Wrapper:
    """How to find the command that a wrapper such as ``nice`` or ``flock`` runs.

    ``values`` are options with a value of their own, and ``operands`` counts the words
    before the command, such as the lock file of ``flock``. ``text`` are options whose
    value is the command as shell text. With ``joins`` the remaining words form that text.
    """

    values: frozenset[str] = frozenset()
    operands: int = 0
    text: frozenset[str] = frozenset()
    joins: bool = False


def _wrapper(values: str = "", operands: int = 0, text: str = "", joins: bool = False) -> _Wrapper:
    return _Wrapper(frozenset(values.split()), operands, frozenset(text.split()), joins)


_SUDO = _wrapper(
    "-u --user -g --group -h --host -p --prompt -C --close-from -T --command-timeout -D --chdir -R --chroot -U -r -t"
)
_SWITCH_USER = _wrapper("-s --shell -g --group -G --supp-group -w --whitelist-environment", 1, "-c --command")
_PLAIN = _wrapper()
_ONE_OPERAND = _wrapper(operands=1)
# Commands that run another command. An option that is not listed takes no value.
_COMMAND_WRAPPERS: dict[str, _Wrapper] = {
    **dict.fromkeys(
        """builtin busybox chronic command dbus-run-session eatmydata fakeroot firejail linux32 linux64 nohup
        prlimit setsid torify torsocks toybox tsocks unbuffer valgrind winpty""".split(),
        _PLAIN,
    ),
    **dict.fromkeys("gosu retry setarch setuidgid su-exec".split(), _ONE_OPERAND),
    "arch": _wrapper("-arch"),
    "caffeinate": _wrapper("-t -w"),
    "chpst": _wrapper("-u -U -b -e -/ -n -l -L -m -d -o -p -f -c -r -t"),
    "chroot": _wrapper("--userspec --groups", 1),
    "chrt": _wrapper("-T --sched-runtime -P --sched-period -D --sched-deadline", 1),
    "cpulimit": _wrapper("-l --limit -p --pid -P --path"),
    "doas": _wrapper("-u -C -g -h -p -T"),
    "env": _wrapper("-u --unset -C --chdir", text="-S --split-string"),
    "exec": _wrapper("-a"),
    "flock": _wrapper("-w --wait --timeout -E --conflict-exit-code", 1, "-c --command"),
    "ionice": _wrapper("-c --class -n --classdata -p --pid -P --pgid -u --uid"),
    "ltrace": _wrapper("-a -A -D -e -F -l -n -o --output -p -s -u -w -x"),
    "nice": _wrapper("-n --adjustment"),
    "nsenter": _wrapper("-t --target -S --setuid -G --setgid"),
    "numactl": _wrapper("-i --interleave -p --preferred -C --physcpubind -N --cpunodebind -m --membind"),
    "parallel": _wrapper(
        "-j --jobs -a --arg-file -I -n --max-args -N -L -P --max-procs -S --sshlogin -C --colsep -d --delimiter"
        " -s --max-chars --delay --timeout --joblog --results --tmpdir --workdir --retries --load",
        joins=True,
    ),
    "pkexec": _wrapper("--user"),
    "proxychains": _wrapper("-f"),
    "proxychains4": _wrapper("-f"),
    "rlwrap": _wrapper("-f -H -s -b -q -P -S -l -C -D"),
    "runuser": _wrapper("-u --user -g --group -G --supp-group -s --shell", 1, "-c --command"),
    "script": _wrapper(
        "-E --echo -I --log-in -O --log-out -B --log-io -m --logging-format -o --output-limit -T", 1, "-c --command"
    ),
    "setpriv": _wrapper("--reuid --regid --groups --inh-caps --ambient-caps --bounding-set --securebits --pdeathsig"),
    "sg": _wrapper("", 1, "-c"),
    "softlimit": _wrapper("-a -c -d -f -l -m -o -p -r -s -t"),
    "stdbuf": _wrapper("-i --input -o --output -e --error"),
    "strace": _wrapper("-a -b -e -E -I -o --output -O -p -P -s -S -u -U -X"),
    "su": _SWITCH_USER,
    "sudo": _SUDO,
    "systemd-run": _wrapper(
        "-u --unit -p --property -E --setenv -H --host -M --machine --slice --uid --gid --description"
    ),
    "taskset": _ONE_OPERAND,
    "time": _wrapper("-f --format -o --output"),
    "timeout": _wrapper("-k --kill-after -s --signal", 1),
    "unshare": _wrapper("-S --setuid -G --setgid -R --root -w --wd --map-user --map-group --propagation"),
    "watch": _wrapper("-n --interval -q --equexit", joins=True),
    "xargs": _wrapper(
        "-a --arg-file -d --delimiter -E -I -J -L --max-lines -n --max-args -P --max-procs -R -S -s --max-chars"
    ),
}
_COMMAND_WRAPPERS |= {f"g{name}": _COMMAND_WRAPPERS[name] for name in ("nice", "nohup", "stdbuf", "timeout", "xargs")}
# The value of an option that is missing in the table, such as ``5`` in ``nice --level 5 curl``.
_QUANTITY_RE = re.compile(r"[-+]?\d[\d.,:%]*[a-zA-Z]{0,2}")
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


def is_wrapper(name: str) -> bool:
    """Whether a command runs the command that follows it, as ``sudo`` and ``timeout`` do."""
    return name in _COMMAND_WRAPPERS


def read_wrapper(argv: Sequence[str], index: int) -> tuple[int, str | None]:
    """Read the wrapper at ``index`` and return where the command behind it starts.

    The second value is the command when the wrapper takes it as shell text, as
    ``script -qc "curl ..."`` and ``flock lock -c "..."`` do; words after the position then
    follow that text. A wrapper that only looks its command up returns its own position.
    """
    name = argv[index].rsplit("/", 1)[-1]
    wrapper = _COMMAND_WRAPPERS[name]
    start = index
    index += 1
    operands = wrapper.operands
    options_done = False
    while index < len(argv):
        word = argv[index]
        if options_done or not word.startswith("-"):
            if name in _SETS_VARIABLES and _ENVIRONMENT_PREFIX_RE.match(word):
                index += 1
                continue
            if operands == 0:
                break
            operands -= 1
            index += 1
            continue
        index += 1
        if word in {"-", "--"}:
            options_done = word == "--"
            if name == "runuser" and options_done:
                operands = 0
            continue
        option, separator, value = word.partition("=")
        if not word.startswith("--"):
            if name == "command" and not {"v", "V"}.isdisjoint(word):
                return start, None  # ``command -v curl`` only tells where curl is
            # ``-qc "..."`` and ``-c3``: the first letter with a value ends the cluster.
            option, value = word, ""
            if word not in wrapper.values and word not in wrapper.text:
                for position, letter in enumerate(word[1:], 2):
                    if f"-{letter}" in wrapper.values or f"-{letter}" in wrapper.text:
                        option, value = f"-{letter}", word[position:]
                        break
            separator = value
        if option in wrapper.text:
            if not separator:
                value = argv[index] if index < len(argv) else ""
                index += 1
            return min(index, len(argv)), value
        if option in wrapper.values and not separator:
            index += 1
        if name == "runuser" and option in {"-u", "--user"}:
            operands = 0
    if index < len(argv) - 1 and _QUANTITY_RE.fullmatch(argv[index]):
        index += 1
    if wrapper.joins and index < len(argv):
        return len(argv), " ".join(argv[index:])
    return min(index, len(argv)), None


_SETS_VARIABLES = frozenset({"doas", "env", "sudo"})


def command_position(argv: Sequence[str], keep: Container[str] = ()) -> int:
    """Return the position of the real command behind ``sudo``, ``env`` and similar wrappers.

    A wrapper that gets its command as text stays the command, see :func:`command_text`,
    and so does one named in ``keep``.
    """

    index = 0
    while index < len(argv):
        if _ENVIRONMENT_PREFIX_RE.match(argv[index]):
            index += 1
            continue
        name = argv[index].rsplit("/", 1)[-1]
        if name not in _COMMAND_WRAPPERS or name in keep:
            return index
        following, text = read_wrapper(argv, index)
        if text is not None or following == index:
            return index
        index = following
    return index


def command_text(argv: Sequence[str]) -> str | None:
    """Return the shell text that the command at the start of ``argv`` runs, if it takes its command as text."""
    if not argv or argv[0].rsplit("/", 1)[-1] not in _COMMAND_WRAPPERS:
        return None
    following, text = read_wrapper(argv, 0)
    if text is None:
        return None
    return " ".join([text, *argv[following:]]) if argv[0].rsplit("/", 1)[-1] == "env" else text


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
            attached = _ATTACHED_VALUE_RE[family].match(flags) if family in _ATTACHED_VALUE_RE else None
            if attached is not None:
                # ``-Wignore`` and ``-uXutf8``: the letters behind the option are its value.
                index += 1 if attached.end() < len(flags) else 2
                continue
            if family == "shell":
                # Each ``o`` in ``-eo pipefail`` and ``-co errexit`` takes one of the next words.
                values = flags.count("o") + flags.count("O")
                if "c" in flags:
                    index += 1 + values
                    while index < len(argv) and argv[index].startswith(("-", "+")):
                        index += 2 if argv[index] in _OPTIONS_WITH_VALUE[family] else 1
                    return _inline_call(family, argv, index)
                if "s" in flags:
                    return InterpreterCall(family, "stdin")
                index += values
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
