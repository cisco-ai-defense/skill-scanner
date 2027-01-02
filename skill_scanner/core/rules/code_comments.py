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

"""Find source comments for the signature rules, and only when they are certain.

Text in a comment does not run, so code rules skip it. An author who can make live
code look like a comment hides it from those rules, so every doubt is resolved the
other way: the text stays code and is scanned.

* Python comments come from the tokenizer. What follows a syntax error is code.
* Bash comments need an unquoted ``#`` at the start of a word. Quotes, expansions and
  heredocs are followed across lines, and the reader stops at syntax it cannot place.
* A JavaScript ``//`` counts only when it starts the line. Inside a line it can be part
  of a regular expression (``/^https?:\\/\\//``), which takes a full parser to rule out.
"""

from __future__ import annotations

import io
import re
import tokenize
from collections.abc import Sequence
from pathlib import Path
from typing import Final, Literal

CommentLanguage = Literal["python", "bash", "javascript"]

# Tokenizers report columns per token, so one very long line is slow. It stays code.
_MAX_LINE_CHARS: Final = 20_000
_MAX_BASH_NESTING: Final = 64

_LANGUAGE_BY_SUFFIX: Final[dict[str, CommentLanguage]] = {
    ".py": "python",
    ".pyw": "python",
    ".sh": "bash",
    ".bash": "bash",
    ".zsh": "bash",
    ".ksh": "bash",
    ".command": "bash",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}
_LANGUAGE_BY_FILE_TYPE: Final[dict[str, CommentLanguage]] = {
    "python": "python",
    "bash": "bash",
    "javascript": "javascript",
    "typescript": "javascript",
}

# ``# coding: utf-7`` can hide a line break inside what looks like a comment.
_PYTHON_CODING_RE: Final = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_PLAIN_PYTHON_CODINGS: Final = frozenset({"ascii", "latin-1", "iso-8859-1", "us-ascii", "utf-8", "utf8", "utf-8-sig"})

_HEREDOC_RE: Final = re.compile(r"<<(-?)[ \t]*((?:\\\w|'[^'\"\\\n]*'|\"[^'\"\\$`\n]*\"|[\w.!@%+:,/=^~-])++)")
_BASH_PLAIN_RE: Final = re.compile(r"[^\s\\'\"`$#()<>;&|{}]+")
_BASH_SINGLE_END_RE: Final = re.compile(r"'")
_BASH_ANSI_C_RE: Final = re.compile(r"(?:[^'\\]|\\.)*+(')?", re.DOTALL)
_BASH_DOUBLE_RUN_RE: Final = re.compile(r"(?:[^\"\\$`]|\\.|\$(?![({]))++", re.DOTALL)
_BASH_BACKTICK_RE: Final = re.compile(r"(?:[^`\\]|\\.)*+(`)?", re.DOTALL)

# These can end an enclosing literal or hold live code after a leading ``//``.
_JS_NOT_A_COMMENT_RE: Final = re.compile(r"\*/|`|\$\{|[\u2028\u2029]")
_JSX_RE: Final = re.compile(r"</|/>")


def comment_language(file_path: str | None, file_types: Sequence[str]) -> CommentLanguage | None:
    """Return the comment syntax for a file, or for a rule when the file is unknown."""

    if file_path:
        return _LANGUAGE_BY_SUFFIX.get(Path(file_path.replace("\\", "/")).suffix.lower())
    languages = {_LANGUAGE_BY_FILE_TYPE.get(file_type) for file_type in file_types}
    return languages.pop() if len(languages) == 1 else None


def find_comment_starts(lines: Sequence[str], language: CommentLanguage) -> dict[int, int]:
    """Map zero-based line numbers to the column where a certain comment begins."""

    if language == "python":
        return _python_comment_starts(lines)
    if language == "bash":
        return _bash_comment_starts(lines)
    return _javascript_comment_starts(lines)


def strip_possible_comment(line: str, language: CommentLanguage) -> str:
    """Cut a line at anything that may be a comment.

    Only for text that could *suppress* a finding, where the shorter reading is the
    strict one. It must not decide what is scanned.
    """

    marker = "//" if language == "javascript" else "#"
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"" or (char == "`" and language == "javascript"):
            quote = char
        elif line.startswith(marker, index) and (
            language != "bash" or index == 0 or line[index - 1].isspace() or line[index - 1] in ";&|()"
        ):
            return line[:index]
        index += 1
    return line


def _python_comment_starts(lines: Sequence[str]) -> dict[int, int]:
    for line in lines[:2]:
        coding = _PYTHON_CODING_RE.match(line)
        if coding is not None and coding.group(1).lower().replace("_", "-") not in _PLAIN_PYTHON_CODINGS:
            return {}
    if any(len(line) > _MAX_LINE_CHARS for line in lines):
        return {}
    starts: dict[int, int] = {}
    try:
        for token in tokenize.generate_tokens(io.StringIO("\n".join(lines)).readline):
            if token.type == tokenize.COMMENT:
                starts[token.start[0] - 1] = token.start[1]
    except (SyntaxError, tokenize.TokenError, ValueError, MemoryError, RecursionError):
        pass  # comments before the error are still comments
    return starts


def _javascript_comment_starts(lines: Sequence[str]) -> dict[int, int]:
    starts: dict[int, int] = {}
    uses_jsx: bool | None = None
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped.startswith("//") or _JS_NOT_A_COMMENT_RE.search(stripped):
            continue
        if index and lines[index - 1].endswith("\\"):
            continue  # inside a string that continues on this line
        if "{" in stripped:
            # In JSX, ``// {run()}`` between two tags is text with a live expression.
            if uses_jsx is None:
                uses_jsx = any(_JSX_RE.search(other) for other in lines)
            if uses_jsx:
                continue
        starts[index] = len(line) - len(stripped)
    return starts


def _bash_comment_starts(lines: Sequence[str]) -> dict[int, int]:
    """Read Bash quoting well enough to know which ``#`` starts a comment.

    The stack holds what the reader is inside of: ``(`` a list of commands, ``"`` a
    string, ``{`` a parameter expansion, and ``g`` a glob or an arithmetic expression.
    """

    starts: dict[int, int] = {}
    stack: list[str] = []
    heredocs: list[tuple[str, bool]] = []
    multiline_end: re.Pattern[str] | None = None
    in_word = False
    number = 0
    while number < len(lines):
        line = lines[number]
        end = len(line)
        position = 0
        continued = False
        if multiline_end is not None:
            # An open '...' , $'...' or `...` from an earlier line.
            closing = multiline_end.search(line) if multiline_end is _BASH_SINGLE_END_RE else multiline_end.match(line)
            if closing is None or (closing.lastindex is None and multiline_end is not _BASH_SINGLE_END_RE):
                number += 1
                continue
            multiline_end = None
            position = closing.end()
            in_word = True
        while position < end:
            inside = stack[-1] if stack else ""
            if inside == '"':
                run = _BASH_DOUBLE_RUN_RE.match(line, position)
                if run is not None:
                    position = run.end()
                    continue
            char = line[position]
            if char == "\\":
                continued = position + 1 >= end
                in_word = in_word or not continued
                position += 2
                continue
            if char == "`":
                closing = _BASH_BACKTICK_RE.match(line, position + 1)
                if closing is None or closing.group(1) is None:
                    multiline_end = _BASH_BACKTICK_RE
                    break
                position, in_word = closing.end(), True
                continue
            if char == '"':
                if inside == '"':
                    stack.pop()
                else:
                    stack.append('"')
                position, in_word = position + 1, True
                continue
            if char == "$" and position + 1 < end:
                following = line[position + 1]
                if following == "'" and inside != '"':
                    if inside == "{" and '"' in stack:
                        return starts
                    closing = _BASH_ANSI_C_RE.match(line, position + 2)
                    if closing is None or closing.group(1) is None:
                        multiline_end = _BASH_ANSI_C_RE
                        break
                    position, in_word = closing.end(), True
                    continue
                if following in "({":
                    arithmetic = line.startswith("$((", position)
                    stack.append("g" if arithmetic else following)
                    if arithmetic:
                        stack.append("g")
                    if len(stack) > _MAX_BASH_NESTING:
                        return starts
                    position += 3 if arithmetic else 2
                    in_word = arithmetic or following == "{"
                    continue
                position, in_word = position + (2 if following == "#" else 1), True
                continue
            if inside == "{":
                if char == "'":
                    if '"' in stack:
                        return starts  # a quote or a plain character, depending on the operator
                    close = line.find("'", position + 1)
                    if close < 0:
                        return starts
                    position = close + 1
                    continue
                if char == "}":
                    stack.pop()
                    in_word = True
                position += 1
                continue
            if char == "'":
                close = line.find("'", position + 1)
                in_word = True
                if close < 0:
                    multiline_end = _BASH_SINGLE_END_RE
                    break
                position = close + 1
                continue
            if inside == "g":
                if char == "(":
                    stack.append("g")
                elif char == ")":
                    stack.pop()
                    in_word = True
                if len(stack) > _MAX_BASH_NESTING:
                    return starts
                position += 1
                continue
            if char == "#":
                if in_word:
                    position += 1
                    continue
                if position and not (line[position - 1].isspace() or line[position - 1] == ";"):
                    return starts  # ``(#i)`` and ``|#`` are glob syntax in some shells
                starts[number] = position
                break
            if char.isspace() or char in ";&|":
                in_word = False
                position += 1
                continue
            if char == "(":
                previous = line[position - 1] if position else ""
                if line.startswith("((", position) or (
                    in_word and previous != "=" and not line.startswith("()", position)
                ):
                    stack.append("g")
                else:
                    stack.append("(")
                    in_word = False
                if len(stack) > _MAX_BASH_NESTING:
                    return starts
                position += 1
                continue
            if char == ")":
                # Without an opening one this is a ``case`` label.
                if stack:
                    stack.pop()
                    in_word = True
                else:
                    in_word = False
                position += 1
                continue
            if char == "<" and line.startswith("<<", position):
                if line.startswith("<<<", position):
                    position, in_word = position + 3, False
                    continue
                heredoc = _HEREDOC_RE.match(line, position)
                if heredoc is None or (heredoc.end() < end and line[heredoc.end()] not in " \t;&|)<>"):
                    return starts
                heredocs.append((re.sub(r"['\"\\]", "", heredoc.group(2)), bool(heredoc.group(1))))
                position, in_word = heredoc.end(), True
                continue
            if char in "<>":
                in_word = False
                position += 1
                continue
            plain = _BASH_PLAIN_RE.match(line, position)
            word_end = plain.end() if plain is not None else position + 1
            if stack and not in_word and line[position:word_end] == "case":
                return starts  # the ``)`` of its labels would close the wrong list
            position, in_word = word_end, True
        number += 1
        if stack and stack[-1] in {"g", "{"}:
            return starts
        if multiline_end is None and not continued and not (stack and stack[-1] == '"'):
            in_word = False
        if heredocs and multiline_end is None and not continued:
            if stack and stack[-1] == '"':
                return starts
            for delimiter, strip_tabs in heredocs:
                while number < len(lines):
                    body = lines[number].lstrip("\t") if strip_tabs else lines[number]
                    number += 1
                    if body == delimiter:
                        break
            heredocs = []
        elif heredocs:
            return starts
    return starts


__all__ = ["CommentLanguage", "comment_language", "find_comment_starts", "strip_possible_comment"]
