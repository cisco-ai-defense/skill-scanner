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
"""Find out whether a command runs code that the scanner never sees as a file.

``perl -e '...'`` carries its program along and ``python /tmp/x.py`` runs a file from
outside the skill. Neither is ordinary use of an interpreter, so both keep a finding
that ``python scripts/x.py`` or ``python --version`` may drop.
"""

from __future__ import annotations

import re
import shlex
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from .shell_semantics import command_position

HiddenProgram = Literal["inline", "outside"]


@dataclass(frozen=True)
class _Interpreter:
    """Options of one family. Letters are compared without case, as the input may be lowered."""

    inline: str = ""  # letters whose value is program text
    inline_words: frozenset[str] = frozenset()  # longer options and subcommands that take program text
    values: str = ""  # letters with a value of their own
    value_words: frozenset[str] = frozenset()
    files: frozenset[str] = frozenset()  # options whose value is a program file
    runs_file: bool = True  # whether the first operand is a program file
    subcommands: frozenset[str] = frozenset()  # words before that operand


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


_PYTHON = _Interpreter("c", values="wx", value_words=_words("--check-hash-based-pycs"))
_NODE = _Interpreter(
    "ep",
    _words("--eval --print"),
    "r",
    _words("--require --import --loader --experimental-loader --input-type --env-file --conditions --cwd"),
    subcommands=_words("run watch"),
)
_RUBY = _Interpreter("e", values="irckt")
_PERL = _Interpreter("e", values="mf")
_PHP = _Interpreter(
    "rbe",
    _words("--run --process-begin --process-code --process-end"),
    "cdzst",
    files=_words("-f --file"),
)
_LUA = _Interpreter("e", values="l")
_EVALUATES = _Interpreter("e", _words("--eval -eval --print --execute -execute --expression"), "i")
_POWERSHELL = _Interpreter(
    inline_words=_words("-c -command /c -e -ec -enc -encodedcommand -encodedarguments --command"),
    value_words=_words("-executionpolicy -ep -ex -exec -windowstyle -w -version -configurationname"),
    files=_words("-file -f"),
)
_INTERPRETERS: tuple[tuple[re.Pattern[str], _Interpreter], ...] = tuple(
    (re.compile(pattern), interpreter)
    for pattern, interpreter in (
        (r"[bcij]?python[\d.]*|pythonw?[\d.]*|pypy[\d.]*|micropython|xonsh", _PYTHON),
        (r"node(?:js)?[\d.]*|bun|tsx|ts-node|electron|qjs", _NODE),
        (r"deno", _Interpreter("", _words("eval --eval"), subcommands=_words("run repl serve test"))),
        (r"j?ruby[\d.]*|truffleruby|irb", _RUBY),
        (r"perl[\d.]*", _PERL),
        (r"php[\d.]*", _PHP),
        (r"lua(?:jit|u|tex)?[\d.]*|texlua", _LUA),
        (r"osascript", _Interpreter("e", values="ls")),
        (r"rscript|r|littler", _Interpreter("e", _words("--expression"), files=_words("-f --file"))),
        (r"julia|elixir|iex|scala|groovy|swift|ghc|runghc|clojure|clj|kotlin|racket|crystal|nim|raku", _EVALUATES),
        (r"erl|sbcl|emacs|octave|maxima", _Interpreter(inline_words=_words("--eval -eval -e --execute"))),
        (r"guile|tclsh|expect|nu|fish", _Interpreter("ce", _words("--eval --commands"))),
        (r"(?:ba|z|k|da|a|c|tc)?sh", _Interpreter("c", values="o", value_words=_words("--rcfile --init-file"))),
        (r"(?:pwsh|powershell)(?:\.exe)?", _POWERSHELL),
        (r"cmd(?:\.exe)?", _Interpreter(inline_words=_words("/c /k /r"), runs_file=False)),
        (
            r"java",
            _Interpreter(value_words=_words("-cp -classpath --class-path -p"), files=_words("-jar"), runs_file=False),
        ),
        (
            r"vim?|nvim|ex|gdb|lldb",
            _Interpreter("c", _words("-ex --eval-command --command --cmd -o --one-line"), runs_file=False),
        ),
    )
)
_AWK_RE = re.compile(r"[gmn]?awk")
_AWK_RUNS_RE = re.compile(r"\bsystem\s*\(|\|\s*&?\s*(?:getline|[\"'])|[\"']\s*\|\s*getline|@load")
_SED_RE = re.compile(r"g?sed")
_SED_COMMAND_E_RE = re.compile(r"(?:^\s*+|[;{}\d$]\s*+|\n[ \t]*+)e(?:\s+\S|\s*$)")  # ``1e command``
_MAX_SED_SEPARATORS = 8
_SED_SUBSTITUTION_RE = re.compile(r"s([^\w\s\\])")
# ``s/x/y/e``. A backslash always takes the next character with it, so there is one way to read the text.
_SED_SUBSTITUTION_E_RE = re.compile(
    r"s([^\w\s\\])(?:(?!\1)[^\\]|\\.)*+\1(?:(?!\1)[^\\]|\\.)*+\1[gpim0-9]*+e", re.DOTALL | re.IGNORECASE
)


def _sed_runs(program: str) -> bool:
    if _SED_COMMAND_E_RE.search(program):
        return True
    counts = Counter(program)
    # Three separators make a substitution. Trying one takes time in step with the program, so many
    # different ones would take long. No ordinary script has them, and what is unclear counts as running.
    starts = [start for start in _SED_SUBSTITUTION_RE.finditer(program) if counts[start[1]] >= 3]
    return len({start[1] for start in starts}) > _MAX_SED_SEPARATORS or any(
        _SED_SUBSTITUTION_E_RE.match(program, start.start()) for start in starts
    )


_INFORMATION = frozenset({"--help", "--version", "-h", "-v", "-version", "version", "help"})
_STANDARD_INPUT = frozenset({"-", "/dev/stdin", "/dev/fd/0"})
# The folder of the skill itself, in the names agents give it.
_SKILL_FOLDER_RE = re.compile(r"\$\{?(?:claude_plugin_root|claude_skill_dir|skill_dir|skill_root)\}?/", re.IGNORECASE)
_SYSTEM_ROOT_RE = re.compile(r"/(?:bin|sbin|usr|opt|nix|snap|system|library)/", re.IGNORECASE)


def hidden_program(command: str) -> HiddenProgram | None:
    """Return ``inline`` or ``outside`` when one simple command runs code from there.

    ``command`` must not contain shell operators. Words of a command that is not an
    interpreter itself are searched too, since it may run them, as ``xargs`` does.
    """
    try:
        words = shlex.split(command, posix=True)
    except ValueError:
        words = [word.strip("\"'") for word in command.split()]
    start = command_position(words)
    if start >= len(words):
        return None
    outside = False
    for index in range(start, len(words)):
        name = words[index].replace("\\", "/").rsplit("/", 1)[-1].lower()
        interpreter = next((known for pattern, known in _INTERPRETERS if pattern.fullmatch(name)), None)
        if interpreter is not None:
            found = _program_of(interpreter, words[index + 1 :])
        elif _AWK_RE.fullmatch(name):
            found = _filter_program(words[index + 1 :], lambda program: _AWK_RUNS_RE.search(program) is not None)
        elif _SED_RE.fullmatch(name):
            found = _filter_program(words[index + 1 :], _sed_runs)
        else:
            found = None
            if index == start and not _in_place(words[index]):
                outside = True
            if index == start and name in _ONLY_READS:
                break
            continue
        if index == start and not _in_place(words[index]):
            outside = True  # ``/tmp/python`` is not the Python anybody knows
        if found == "inline":
            return "inline"
        outside = outside or found == "outside"
        break
    return "outside" if outside else None


_ONLY_READS = frozenset(
    """[ ack ag basename cat cd cut diff dirname echo fd file grep head less locate ls man more mkdir printf pwd rg
    sort stat tail test touch tr type wc whereis which""".split()
)


def _in_place(path: str) -> bool:
    """Whether a command word is a plain name, a file of the skill, or a program of the system."""
    if "/" not in path and "\\" not in path:
        return True
    return _SYSTEM_ROOT_RE.match(path) is not None and ".." not in path or is_skill_file(path)


def is_skill_file(path: str) -> bool:
    """Whether a path certainly names a file inside the skill."""
    path = _SKILL_FOLDER_RE.sub("", path.strip("\"'"), count=1)
    return (
        bool(path)
        and not path.startswith(("/", "~", "\\", "-"))
        and not re.match(r"[A-Za-z]:|[\w+.-]+://", path)
        and not any(character in path for character in "$`*?%<>|")
        and ".." not in re.split(r"[\\/]", path)
    )


def _program_of(interpreter: _Interpreter, arguments: Sequence[str]) -> HiddenProgram | None:
    if not arguments or (len(arguments) == 1 and arguments[0].lower() in _INFORMATION):
        return None
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        index += 1
        lowered = argument.lower()
        option, separator, value = lowered.partition("=")
        if lowered in _STANDARD_INPUT or lowered.startswith("<"):
            return "outside"
        if option in interpreter.inline_words:
            return "inline"
        if option in interpreter.files:
            file = argument.partition("=")[2] if separator else arguments[index] if index < len(arguments) else ""
            return None if is_skill_file(file) else "outside"
        if option in interpreter.value_words:
            if option in {"-cp", "-classpath", "--class-path"} and index < len(arguments):
                if not all(map(is_skill_file, arguments[index].split(":"))):
                    return "outside"
            index += not separator
            continue
        if argument.startswith("--") or (argument.startswith("/") and not interpreter.runs_file):
            continue
        if argument.startswith(("-", "+")) and len(argument) > 1:
            for position, letter in enumerate(lowered[1:], 2):
                if letter in interpreter.inline:
                    return "inline"
                if letter == "m" and interpreter is _PYTHON:
                    return None  # An installed module
                if letter in interpreter.values:
                    index += position == len(argument)
                    break
            continue
        if not interpreter.runs_file:
            continue
        if lowered in interpreter.subcommands:
            continue
        return None if is_skill_file(argument) else "outside"
    return None


def _filter_program(arguments: Sequence[str], runs: Callable[[str], bool]) -> HiddenProgram | None:
    """Check ``awk`` and ``sed``, whose first operand is a program that can start commands."""
    for index, argument in enumerate(arguments):
        if argument in {"-f", "--file"}:
            if index + 1 < len(arguments) and not is_skill_file(arguments[index + 1]):
                return "outside"
        elif runs(argument):
            return "inline"
    return None
