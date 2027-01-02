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
"""Follow a downloaded file through the lines of a shell block.

A download followed by ``bash`` is a download that gets run, unless the text proves
otherwise. The proof is narrow: the later command names a plain file that has nothing
to do with the download, and no line in between can have moved the download there.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..shell_semantics import command_position
from .fetch_command import read_fetch
from .shell_commands import ShellSegment, active_segments, command_words, shell_segments, split_words, writes_file

_FETCH_WORD_RE = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.IGNORECASE)
_EXTRACT_WORD_RE = re.compile(r"\b(?:unzip|expand-archive)\b", re.IGNORECASE)
_TAR_RE = re.compile(r"\b(?:bsd)?tar\b(?P<arguments>.*)", re.IGNORECASE | re.DOTALL)
_TAR_NAMES = frozenset({"bsdtar", "gtar", "tar"})
_TAR_EXTRACTS_RE = re.compile(r"--(?:extract|get)|-[A-Za-z]*x[A-Za-z]*")
_TAR_PACKS_FILES_RE = re.compile(r"(?:-[A-Za-z]*c[A-Za-z]*|c[A-Za-z]*|--create)(?:\s|$)")
_TAR_READS_PIPE_RE = re.compile(r"(?:^|\s)-?[A-Za-z]*f\s+-(?:\s|$)")
_CHANGES_DIRECTORY_RE = re.compile(r"(?:^|[;&|({]|\b(?:then|do|else))\s*(?:builtin\s+|command\s+)?(?:cd|pushd|popd)\b")
_URL_RE = re.compile(r"https?://[^\s'\"`<>|;)]+", re.IGNORECASE)
_WORD_RE = re.compile(r"[\w.@+~/-]+")
_VARIABLE_RE = re.compile(r"\$\{?([A-Za-z_]\w*)")
_ASSIGNMENT_RE = re.compile(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=(\"[^\"]*\"|'[^']*'|\S*)")
# A redirection, ``tee file`` and the option of PowerShell. ``read_fetch`` knows those of the other downloaders.
_OUTPUT_RE = re.compile(
    r"(?:(?<=\s)-outfile(?:\s+|=)|\btee\s+(?:-\S+\s+)*|(?<![<>])>{1,2}\|?\s*)(\"[^\"]*\"|'[^']*'|[^\s;&|<>]+)",
    re.IGNORECASE,
)
# Files that hold no code under their own name. Archives, text and markup are left out.
_CODE_FILE_RE = re.compile(r"\.(?:py[cdz]?|pth|so|zip|egg|whl)$", re.IGNORECASE)
_DATA_FILE_RE = re.compile(
    r"[\w./@+-]*\.(?:json[l5]?|geojson|[ct]sv|parquet|png|jpe?g|gif|webp|ico|svg|pdf|mp[34]|wav|ttf|otf|woff2?)",
    re.IGNORECASE,
)
_DYNAMIC_RE = re.compile(r"[$`*?\[{]")
_MOVES_FILES = frozenset({"cp", "dd", "install", "ln", "mv", "rename", "rsync"})
_MOVES_ANYTHING = frozenset(
    """7z bsdtar busybox cpio eval expand-archive find for git gunzip make parallel rename select tar tee unar unrar
    unzip while xargs""".split()
)


def is_fetch(line: str, shadowed: frozenset[str] = frozenset()) -> bool:
    """Whether a line may run a downloader, behind whatever wrapper."""
    return _FETCH_WORD_RE.search(line) is not None and any(
        _FETCH_WORD_RE.search(text) for text in _active_texts(line, shadowed)
    )


def is_extraction(line: str, shadowed: frozenset[str] = frozenset()) -> bool:
    """Whether a line may unpack an archive."""
    if _EXTRACT_WORD_RE.search(line) is None and _TAR_RE.search(line) is None:
        return False
    segments, closed = shell_segments(line)
    copies = _unpacked_copies(segments) if closed and not shadowed & _TAR_NAMES else set()
    for text in _active_texts(line, shadowed):
        if text in copies:
            continue
        if _EXTRACT_WORD_RE.search(text):
            return True
        if tar := _TAR_RE.search(text):
            words = tar["arguments"].split()
            # ``tar xzf``: the first word may leave out the dash.
            if words and re.fullmatch(r"[A-Za-z]*x[A-Za-z]*", words[0]):
                return True
            if any(_TAR_EXTRACTS_RE.fullmatch(word) for word in words):
                return True
    return False


def _unpacked_copies(segments: list[ShellSegment]) -> set[str]:
    """The ``tar -xf -`` of ``tar -cf - . | tar -xf -``, which copies files and opens no archive."""
    copies: set[str] = set()
    packs: dict[int, bool] = {}  # by depth, whether the command in front packs plain files into this pipe
    for segment in segments:
        words = segment.text.split()
        is_tar = bool(words) and words[0] in _TAR_NAMES
        if is_tar and packs.get(segment.depth) and _TAR_READS_PIPE_RE.search(segment.text):
            copies.add(segment.text)
        packs[segment.depth] = (
            is_tar
            and segment.operator == "|"
            and any(_TAR_PACKS_FILES_RE.match(word) for word in words[1:])
            and not any("@" in word for word in words)  # bsdtar repacks the archive behind ``@``
        )
    return copies


def _active_texts(line: str, shadowed: frozenset[str]) -> list[str]:
    segments, closed = shell_segments(line)
    if not closed:
        return [line]
    keep = active_segments(segments, closed, shadowed)
    return [segment.text for segment, kept in zip(segments, keep, strict=True) if kept]


def _base(word: str) -> str:
    return word.strip("\"'").rstrip("/").rsplit("/", 1)[-1]


class DownloadTrail:
    """The names a download may have, read line by line."""

    def __init__(self, shadowed: frozenset[str] = frozenset()) -> None:
        self._shadowed = shadowed
        self._sources: dict[str, int] = {}  # file name -> line of its download
        self._variables: dict[str, int] = {}
        self._literals: dict[str, str] = {}
        self._may_be_anywhere = False
        self._may_replace_a_module = False
        self._directory_changed = False
        self._only_data = True
        self.last_fetch: int | None = None

    def add_fetch(self, index: int, line: str) -> None:
        """Record what a download line writes."""
        self._read_assignments(line)
        self.last_fetch = index
        if "$(" in line or "`" in line:
            for match in _ASSIGNMENT_RE.finditer(line):
                self._variables[match[1]] = index  # ``CODE=$(curl ...)``
        for match in _URL_RE.finditer(line):
            try:
                self._add_name(urlsplit(match[0]).path, index)
            except ValueError:
                self._may_be_anywhere = self._may_replace_a_module = True
        for word in _WORD_RE.findall(_URL_RE.sub(" ", line)):
            if "." in word or "/" in word:
                self._add_name(word, index)
        for match in _OUTPUT_RE.finditer(line):
            self._add_output(match[1], index)
        for text in _active_texts(line, self._shadowed):
            try:
                argv = split_words(text)
            except ValueError:
                argv = text.split()
            if (fetch := read_fetch(argv[command_position(argv) :])) is not None:
                for path in fetch.files:
                    self._add_output(path, index)
                self._may_be_anywhere = self._may_be_anywhere or fetch.unclear
                self._may_replace_a_module = self._may_replace_a_module or fetch.unclear
                self._only_data = (
                    self._only_data and not fetch.prints and all(map(_DATA_FILE_RE.fullmatch, fetch.files))
                )

    def _add_output(self, word: str, index: int) -> None:
        name = _base(word)
        for variable in _VARIABLE_RE.findall(name):
            self._variables[variable] = index
            name = _base(self._literals.get(variable, "$"))
        if _DYNAMIC_RE.search(name):
            self._may_be_anywhere = True
            directory = re.sub(r"^\$(?:\{(\w+)\}|(\w+))", self._literal_of, word.strip("\"'").rpartition("/")[0])
            if self._directory_changed or not directory.startswith(("/", "~/")) or _DYNAMIC_RE.search(directory):
                self._may_replace_a_module = True
        else:
            self._add_name(word if name == _base(word) else name, index)

    def _literal_of(self, match: re.Match[str]) -> str:
        return self._literals.get(match[1] or match[2], match[0])

    def before_fetch(self, line: str) -> None:
        """Record what a line in front of the first download says about its folder."""
        self._read_assignments(line)
        self._directory_changed = self._directory_changed or _CHANGES_DIRECTORY_RE.search(line) is not None

    def may_replace_a_module(self, modules: frozenset[str]) -> bool:
        """Whether Python may import a downloaded file under one of these names."""
        if not modules:
            return False
        names = {name.partition(".")[0] for name in modules}
        # ``re`` imports ``enum``, so any code file in the folder counts.
        return self._may_replace_a_module or any(
            name.partition(".")[0] in names or _CODE_FILE_RE.search(name) for name in self._sources
        )

    def reads_data(self, line: str, *, names_copies: bool) -> None:
        """Record a program that reads the download. It may write a copy of it.

        ``names_copies`` tells whether it can put the name of the copy together.
        """
        self.follow(line)
        self._may_be_anywhere = True
        self._may_replace_a_module = self._may_replace_a_module or names_copies

    def _add_name(self, path: str, index: int) -> None:
        name = _base(path)
        if name and not name.startswith("-") and not path.strip("\"'").startswith("/dev/"):
            self._sources[name] = index
            if name.endswith((".py", ".pyz")):
                self._sources[name.rpartition(".")[0]] = index  # ``python -m name``

    def _read_assignments(self, line: str) -> None:
        for match in _ASSIGNMENT_RE.finditer(line):
            value = match[2].strip("\"'")
            if (source := self.linked(value)) is not None:
                self._variables[match[1]] = source
            if not _DYNAMIC_RE.search(value):
                self._literals[match[1]] = value

    def follow(self, line: str) -> None:
        """Record the new names a line between download and execution can give the file."""
        self.before_fetch(line)
        for text in _active_texts(line, self._shadowed):
            source = self.linked(text)
            words = command_words(text)
            if source is not None:
                for word in _WORD_RE.findall(text):
                    if word not in {words[0] if words else "", "sudo"}:
                        self._add_name(word, source)
                for variable in _VARIABLE_RE.findall(text):
                    self._variables[variable] = source
            head = _base(words[0]) if words else ""
            if (
                head in _MOVES_ANYTHING
                or "/" in (words[0] if words else "")
                or (_DYNAMIC_RE.search(text) and (head in _MOVES_FILES or writes_file(text)))
            ):
                self._may_be_anywhere = True
                if head not in {"for", "while"}:  # A loop only gives the file one more variable
                    self._may_replace_a_module = True

    def linked(self, text: str) -> int | None:
        """Return the line of the download that ``text`` names, if it names one."""
        if not self._sources and not self._variables:
            return None
        for word in _WORD_RE.findall(text):
            if (source := self._sources.get(_base(word))) is not None:
                return source
        for variable in _VARIABLE_RE.findall(text):
            if (source := self._variables.get(variable)) is not None:
                return source
        return None

    def holds_only_data(self) -> bool:
        """Whether every download so far went to a file that is named as plain data and is still there."""
        return self._only_data and not self._may_be_anywhere

    def executed_by(self, line: str, *, adjacent: bool, plain_file: bool) -> int | None:
        """Return the download that an execution line may run.

        ``adjacent`` says that the line follows the last download closely. ``plain_file``
        says that it runs one literal file.
        """
        source = self.linked(line)
        if source is None and (adjacent or self._may_be_anywhere or not plain_file):
            source = self.last_fetch
        if source is None:
            self._may_be_anywhere = True  # This script can move the file itself
        return source
