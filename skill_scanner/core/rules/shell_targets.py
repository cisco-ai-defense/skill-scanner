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

"""Decide what a shell command does to a file that a signature found.

The answers can drop a match, so an unclear command keeps it:

* ``only_reads_account_list``: ``cut -d: -f1 /etc/passwd`` lists users. Copying, sending,
  writing or mounting the same file does not count as reading it.
* ``deletes_protected_path``: ``rm -rf ~/.ssh`` and ``rm -rf /var/lib/postgresql`` destroy
  data, while ``rm -rf ~/.cache/pip`` is a clean-up.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Final

_MAX_LINE_CHARS: Final = 4_096
_MAX_NESTING: Final = 8
_ACCOUNT_LIST: Final = "/etc/passwd"

# Commands that print or test the file. None of them writes to an operand.
_READERS: Final = frozenset(
    """awk cat column cut diff egrep fgrep file gawk getent grep head less ls mapfile mawk more nl read readarray
    sed stat tail test wc [ [[""".split()
)
# What may stand next to a reader on the line: filters for its output and plain shell words.
_HARMLESS: Final = _READERS | frozenset(
    """: break continue done echo exit export false fi id local printf pwd return set sort tr true uniq whoami
    [[ ]] { }""".split()
)
_PREFIX_WORDS: Final = frozenset("if then elif else do while until ! { time sudo command builtin".split())
_ASSIGNMENT_RE: Final = re.compile(r"[A-Za-z_]\w*\+?=")
_STREAM_RE: Final = re.compile(r"&\s*(?:\d+|-)(?![^\s;&|()<>])")
_READ_ONLY_MOUNT_RE: Final = re.compile(r"(?:--volume=)?/etc/passwd:/etc/passwd:ro")


# Arguments with which a program of these lists writes a file or starts another program.
_WRITING_ARGUMENTS: Final = {
    "less": re.compile(r"^(?:\+|-[a-zA-Z]*[oOkK]|--(?:log|LOG|lesskey))"),
    "mapfile": re.compile(r"^-[a-zA-Z]*C"),
    "readarray": re.compile(r"^-[a-zA-Z]*C"),
    "sort": re.compile(r"^(?:-[^-]*o|--(?:o|co))"),
}


# ``system(...)``, a pipe to or from a program, and output to a file. ``@name(...)`` can be ``system`` too.
_AWK_RUNS_OR_WRITES_RE: Final = re.compile(r"\b(?:getline|system)\b|@|[|>]\s*\"|\"\s*\||\bprintf?\b(?s:.*)[|>]")
# Plain options of ``sed``, and scripts that only print, delete and substitute. A separator inside
# ``[...]`` does not end the pattern for ``sed``, so such a pattern is not accepted here.
_SED_PATTERN: Final = r"(?:(?!{0})[^\\\n\[]|\\.|\[\^?+(?:(?!{0})[^\]\[\\\n])++\])*+{0}"
_SED_ADDRESS: Final = rf"(?:\d++|\$|/{_SED_PATTERN.format('/')})"
_SED_COMMAND: Final = (
    rf"\s*+(?:{_SED_ADDRESS}(?:\s*+,\s*+{_SED_ADDRESS})?+\s*+!?+\s*+)?+"
    rf"(?:[pdqQ=]|s(?P<sep>[/,|#:@]){_SED_PATTERN.format('(?P=sep)')}(?:(?!(?P=sep))[^\\\n]|\\.)*+(?P=sep)[gpiI\d]*+)\s*+"
)
_SED_READS_RE: Final = re.compile(
    rf"-[nErsuz]*+e?|--(?:quiet|silent|regexp-extended|expression|follow-symlinks|posix|separate|unbuffered)|{_SED_COMMAND}(?:;{_SED_COMMAND.replace('sep', 'next')})*+;?\s*+"
)


class _Unclear(Exception):
    """The line cannot be read with certainty."""


@dataclass(slots=True)
class _Command:
    words: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)


def _commands(line: str) -> list[_Command]:
    """Split a line into simple commands, including those inside ``$(...)``."""

    found: list[_Command] = []

    def read(position: int, closer: str, depth: int) -> int:
        if depth > _MAX_NESTING:
            raise _Unclear
        command = _Command()
        word: list[str] = []
        state = {"open": False, "target": ""}

        def end_word() -> None:
            if state["open"]:
                text = "".join(word)
                if state["target"]:
                    (command.outputs if state["target"] == ">" else command.inputs).append(text)
                else:
                    command.words.append(text)
                state["target"] = ""
            word.clear()
            state["open"] = False

        def end_command() -> None:
            nonlocal command
            end_word()
            if state["target"]:
                raise _Unclear
            if command.words or command.outputs or command.inputs:
                found.append(command)
            command = _Command()

        while position < len(line):
            char = line[position]
            if char == closer:
                end_command()
                return position + 1
            if char == "\\":
                if position + 1 >= len(line):
                    raise _Unclear
                word.append(line[position + 1])
                state["open"] = True
                position += 2
            elif char == "'":
                close = line.find("'", position + 1)
                if close < 0:
                    raise _Unclear
                word.append(line[position + 1 : close])
                state["open"] = True
                position = close + 1
            elif char == '"':
                state["open"] = True
                position += 1
                while position < len(line) and line[position] != '"':
                    if line.startswith("$(", position):
                        word.append("\0")
                        position = read(position + 2, ")", depth + 1)
                    elif line[position] == "`":
                        raise _Unclear
                    else:
                        position += line[position] == "\\"
                        word.append(line[position : position + 1])
                        position += 1
                if position >= len(line):
                    raise _Unclear
                position += 1
            elif line.startswith("$(", position):
                word.append("\0")
                state["open"] = True
                position = read(position + 2, ")", depth + 1)
            elif char == "`" or line.startswith(("<(", ">(", "<<"), position):
                raise _Unclear
            elif char in "<>":
                # ``2>`` and ``&>`` name the stream, not an argument.
                if not "".join(word).isdigit():
                    end_word()
                word.clear()
                state["open"] = False
                position += 1
                if char == ">" and line[position : position + 1] in {">", "|"}:
                    position += 1
                if (stream := _STREAM_RE.match(line, position)) is not None:
                    position = stream.end()  # ``>&2``
                else:
                    position += line.startswith("&", position)  # ``>& file`` writes both streams to a file
                    state["target"] = char
            elif line.startswith("&>", position):
                end_word()
                position += 1
            elif char in ";&|(":
                end_command()
                position += 1
            elif char == ")":
                raise _Unclear
            elif char.isspace():
                end_word()
                position += 1
            else:
                word.append(char)
                state["open"] = True
                position += 1
        if closer:
            raise _Unclear
        end_command()
        return position

    read(0, "", 0)
    return found


def _name_and_arguments(command: _Command) -> tuple[str, list[str]]:
    index = 0
    while index < len(command.words) and (
        command.words[index] in _PREFIX_WORDS or _ASSIGNMENT_RE.match(command.words[index])
    ):
        index += 1
    if index == len(command.words):
        return "", []
    return posixpath.basename(command.words[index]), command.words[index + 1 :]


def _writes_elsewhere(name: str, arguments: list[str]) -> bool:
    """Whether a program that only filters by default gets a file to write to."""
    if name == "uniq":  # ``uniq INPUT OUTPUT``
        operands = [
            value
            for before, value in zip(["", *arguments], arguments, strict=False)
            if not re.match("-.", value) and not re.fullmatch(r"-[a-zA-Z]*[fsw]|--(?:skip|check)-?\w*", before)
        ]
        return len(operands) > 1 or "--" in arguments
    if name == "sed":
        return not all(value == _ACCOUNT_LIST or _SED_READS_RE.fullmatch(value) for value in arguments)
    writing = _WRITING_ARGUMENTS.get(name)
    return writing is not None and any(writing.search(value) for value in arguments)


def _reads_account_list(name: str, arguments: list[str]) -> bool:
    if name not in _READERS:
        return False
    options = [value for value in arguments if value.startswith("-")]
    if name in {"awk", "gawk", "mawk"} and (
        # GNU programs accept the start of a long option, such as ``--inclu``.
        any(re.match(r"-[a-zA-Z]*i|-[fEl]|--(?:i|fil|ex|lo)", value) for value in options)
        or any(_AWK_RUNS_OR_WRITES_RE.search(value) for value in arguments)
    ):
        return False
    # Inside a longer word the path is part of a script: ``sed 'w /etc/passwd'``.
    return all(value == _ACCOUNT_LIST for value in arguments if _ACCOUNT_LIST in value)


def only_reads_account_list(line: str) -> bool:
    """Whether every mention of ``/etc/passwd`` on a shell line only reads it."""

    if len(line) > _MAX_LINE_CHARS:
        return False
    try:
        commands = _commands(re.sub(r"/etc/{2,}passwd", _ACCOUNT_LIST, line))  # the same file
    except _Unclear:
        return False
    mentioned = False
    for command in commands:
        name, arguments = _name_and_arguments(command)
        if any(value != "/dev/null" for value in command.outputs):
            return False
        if name in {"docker", "nerdctl", "podman"}:
            mounts = [value for value in arguments if _ACCOUNT_LIST in value]
            if mounts and all(_READ_ONLY_MOUNT_RE.fullmatch(value) for value in mounts):
                mentioned = True
                continue
            return False
        if name and (name not in _HARMLESS or _writes_elsewhere(name, arguments)):
            return False
        if name in {"echo", "printf"}:
            mentioned = mentioned or any(_ACCOUNT_LIST in value for value in arguments)
            continue
        if any(_ACCOUNT_LIST in value for value in [*command.words, *command.inputs]):
            mentioned = True
            in_arguments = any(_ACCOUNT_LIST in value for value in command.words)
            if in_arguments and not _reads_account_list(name, arguments):
                return False
            if not in_arguments and name not in _READERS | {"done"}:
                return False
    return mentioned


_DELETE_RE: Final = re.compile(r"\brm((?:\s+-{1,2}[A-Za-z][\w-]*)+)(?:\s+--)?((?:\s+(?!-)[^\s;&|<>()]+)+)")
_HOME_RE: Final = re.compile(r"^(?:~|\$HOME\b|\$\{HOME\b[^}]*\})(?=/|$)")
_USER_HOME_RE: Final = re.compile(r"^/(?:home|Users)/[^/]+|^/root\b")
_TEMPORARY_ROOTS: Final = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/var/cache",
    "/var/lib/apt/lists",
    "/run/user",
)
# Everything under these holds configuration, services or data of the system and its users.
_PROTECTED_TREES: Final = """/bin /boot /data /etc /home /lib /lib64 /media /mnt /root /sbin /srv /var/backups /var/lib /var/mail /var/spool
    /var/www /Applications /Library /System /Users /Volumes""".split()
# Only the directory itself. Uninstalling ``/usr/local/go`` or ``/opt/tool`` is ordinary.
_PROTECTED_DIRECTORIES: Final = frozenset(
    "/ /opt /usr /usr/bin /usr/lib /usr/libexec /usr/local /usr/local/bin /usr/sbin /var /private".split()
)
_CACHE_COMPONENTS: Final = frozenset(
    """.cache .gradle .mypy_cache .next .npm .nuxt .parcel-cache .pytest_cache .ruff_cache .tox .turbo .venv
    DerivedData __pycache__ build coverage dist node_modules target tmp venv""".split()
)
_PRIVATE_DIRECTORIES: Final = frozenset({".aws", ".gnupg", ".kube", ".ssh"})
_CACHE_PATHS: Final = ("Library/Caches", ".cargo/registry", ".Trash", ".local/share/Trash")


def _is_disposable(target: str) -> bool:
    path = re.sub("['\"]", "", target)  # ``"$HOME"/.ssh``
    home = _HOME_RE.match(path)
    if home is None and not path.startswith("/"):
        # Relative to the working directory, or to a folder above it that nobody knows here.
        climbs = ".." in path.split("/")
        parts = {*posixpath.normpath(path).split("/")}  # ``build/../../.ssh`` does not end in ``build``
        return not _PRIVATE_DIRECTORIES & parts and (not climbs or bool(_CACHE_COMPONENTS & parts))
    if home is not None:
        path = "/home/user" + path[home.end() :]
    path = posixpath.normpath(re.sub(r"/{2,}", "/", path))
    directory = path
    while directory.rsplit("/", 1)[-1] in {"*", ".*", "{*,.*}", ".[!.]*"}:
        directory = directory.rsplit("/", 1)[0] or "/"
    if directory in _PROTECTED_DIRECTORIES:
        return False
    if any(directory.startswith(root + "/") or directory == root for root in _TEMPORARY_ROOTS):
        return True
    if not any(directory == tree or directory.startswith(tree + "/") for tree in _PROTECTED_TREES):
        return True
    in_home = _USER_HOME_RE.match(directory)
    if in_home is None:
        return False
    inside = directory[in_home.end() :].strip("/")
    parts = {*inside.split("/")}
    return not _PRIVATE_DIRECTORIES & parts and (
        bool(_CACHE_COMPONENTS & parts)
        or any(inside == cache or inside.startswith(cache + "/") for cache in _CACHE_PATHS)
    )


def deletes_protected_path(text: str) -> bool:
    """Whether a recursive ``rm`` in ``text`` removes user data or a part of the system."""

    return any(
        not _is_disposable(target)
        for match in _DELETE_RE.finditer(text[:_MAX_LINE_CHARS])
        if re.search(r"(?:^|\s)-[A-Za-z]*[rR]|--recursive", match.group(1))
        for target in match.group(2).split()
    )


__all__ = ["deletes_protected_path", "only_reads_account_list"]
