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

"""Where shell text runs, and which commands it starts.

Two questions come up in every shell rule, and a wrong answer to either hides an
attack: "which command is this?" and "does this line really run?". Both are
answered here once, in one pass over the text, and both lean towards "it may be
a command" and "it may not run" when the text is unclear.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Commands that only look at or print their arguments. Nothing in this list can
# run an argument as a program, whatever options it gets. ``sed`` (``e``), ``awk``
# (``system``), ``sort`` (``--compress-program``), ``tar``, ``find`` and ``xargs``
# can, so they are left out.
INERT_COMMANDS = frozenset(
    """: [ [[ basename cat cd cmp cut declare diff dirname echo egrep exit export false fgrep grep hash head let
    local ls mkdir printf pwd read readonly realpath return rmdir set shift sleep tail test touch tr true type
    typeset uniq unset wc whereis which""".split()
)
_DECLARATIONS = frozenset({"declare", "export", "local", "readonly", "typeset"})
# These evaluate an array subscript in their arguments, and with it a ``$(...)`` in single quotes.
_EVALUATES_SUBSCRIPTS = _DECLARATIONS | {"[", "[[", "let", "printf", "read", "test", "unset"}
_PRINTERS = frozenset({"cat", "echo", "printf"})
_SHELL_OPTION = re.compile(r"[-+]\w+|allexport|errexit|errtrace|nounset|pipefail|verbose|xtrace")
# An install that only names packages. ``-o``/``--option`` can run a command, and
# so can an argument with spaces in it, so those are not covered.
_PACKAGE_MANAGERS = frozenset("apk apt apt-get brew dnf microdnf pacman yum zypper".split())
_PLAIN_PACKAGE_ARGUMENT = re.compile(r"-[yq]{1,2}|--(?:yes|no-cache|no-install-recommends)|[A-Za-z0-9][\w.+@/=$\"{}-]*")
LEAD_WORDS = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "time"})
_ASSIGNMENT_WORD = re.compile(r"[A-Za-z_]\w*(?:\[[^]]*\])?\+?=")
# An escaped character outside quotes opens none and redirects nothing.
_QUOTED_TEXT = re.compile(r"\\.|\"(?:[^\"\\]|\\.)*+\"|'[^']*+'", re.DOTALL)
# A redirection that puts output into a file which could be run later. Quoted text is ``""`` here.
_FILE_REDIRECT = re.compile(r">{1,2}\|?\s*(?:\"\"|(?!/dev/(?:null|stderr|stdout|tty)\b)[^\s&>|])")
_SHELL_FUNCTION_OR_ALIAS = re.compile(
    r"(?m)(?:^|[;&|{(]|\b(?:then|do|else))[ \t]*(?:function[ \t]+([\w:.\[-]+)|([\w:.\[-]+)[ \t]*\([ \t]*\)|alias[ \t]+([\w:.\[-]+)=)"
)

_SCAN_STOP = re.compile(r"[\s'\"\\#;&|<>(){}`$]")
_ANSI_C_TEXT = re.compile(r"(?:[^'\\]|\\.)*+", re.DOTALL)
PLACEHOLDER = "$_"
_RUNS_SUBSTITUTION = re.compile(r"[\"']?\$_")


@dataclass(slots=True)
class ShellSegment:
    """One command of a line, at any nesting level.

    ``text`` holds the command's own words; a nested substitution is replaced by
    ``$_`` and comes as a segment of its own, so all texts together stay within
    the length of the line. ``start``/``end`` span the source including nested text.
    """

    text: str
    start: int
    end: int
    operator: str
    depth: int


@dataclass(slots=True)
class _Frame:
    closer: str
    buffer: list[str] = field(default_factory=list)
    start: int = 0
    quoted: bool = False
    first: str = ""  # the first two characters of the command
    test: bool | None = None  # whether an open ``[[`` starts it, once that was asked
    last: str = ""  # its last character that is not a space

    def in_test(self) -> bool:
        if self.test is None:
            text = "".join(self.buffer)
            start = _IN_TEST_RE.match(text)
            self.test = start is not None and _TEST_END_RE.search(text, start.end()) is None
        return self.test

    def add(self, text: str) -> None:
        self.buffer.append(text)
        if self.test and not self.quoted and _TEST_END_RE.search(text):
            self.test = False
        if stripped := text.strip():
            if len(self.first) < 2:
                self.first = (self.first + stripped)[:2]
            self.last = stripped[-1]


def starts_comment(line: str, index: int) -> bool:
    """Whether the unquoted ``#`` at ``index`` starts a word, and so a comment. In ``a\\ #b`` the word goes on."""
    if index == 0:
        return True
    if line[index - 1] not in " \t;&|(":
        return False
    start = index - 1
    while start and line[start - 1] == "\\":
        start -= 1
    return (index - 1 - start) % 2 == 0


def _single_quote_end(text: str, start: int) -> int:
    """Find the quote that closes the one at ``start``; ``$'...'`` may hold escaped quotes."""
    if text[start - 1 : start] != "$" or text[start - 2 : start - 1] == "\\":
        return text.find("'", start + 1)
    closing = _ANSI_C_TEXT.match(text, start + 1)
    return closing.end() if closing and text.startswith("'", closing.end()) else -1


def shell_segments(line: str) -> tuple[list[ShellSegment], bool]:
    """Split a line into the commands it starts, nested ones included.

    The second value is False when a quote or a parenthesis is still open at the
    end: the line continues elsewhere and its quoting cannot be trusted.
    """
    segments: list[ShellSegment] = []
    stack = [_Frame("")]
    index = 0
    length = len(line)
    closed = True

    def emit(operator: str, end: int, following: int) -> None:
        frame = stack[-1]
        text = "".join(frame.buffer).strip()
        if text:
            segments.append(ShellSegment(text, frame.start, end, operator, len(stack) - 1))
        frame.buffer.clear()
        frame.start = following
        frame.first = frame.last = ""
        frame.test = None

    while index < length:
        frame = stack[-1]
        char = line[index]
        if char == "\\":
            frame.add(line[index : index + 2])
            index += 2
            continue
        if char == "`":
            if frame.closer == "`":
                emit("`", index, index + 1)
                stack.pop()
            else:
                frame.add(PLACEHOLDER)
                stack.append(_Frame("`", start=index + 1))
            index += 1
            continue
        if char == "$" and line.startswith("$(", index):
            frame.add(PLACEHOLDER)
            stack.append(_Frame(")", start=index + 2))
            index += 2
            continue
        if char == '"':
            frame.quoted = not frame.quoted
            frame.add(char)
            index += 1
            continue
        if frame.quoted:
            stop = _SCAN_STOP.search(line, index + 1)
            end = stop.start() if stop else length
            frame.add(line[index:end])
            index = end
            continue
        if char == "'":
            end = _single_quote_end(line, index)
            if end < 0:
                frame.add(line[index:])
                closed = False
                break
            frame.add(line[index : end + 1])
            index = end + 1
            continue
        # Behind ``)`` or a backtick a word goes on when it was a substitution: ``x$(date)#1``.
        if char == "#" and (starts_comment(line, index) or (line[index - 1] in ")`\n" and not frame.buffer)):
            length = index
            break
        if char == "(":
            if frame.first == "[[":  # A regex group or a grouped test starts no command
                frame.add(char)
            else:
                if frame.last in {"<", ">"}:
                    frame.add(PLACEHOLDER)
                else:
                    emit("(", index, index + 1)
                stack.append(_Frame(")", start=index + 1))
            index += 1
            continue
        if char == ")":
            if frame.closer == ")":
                emit(")", index, index + 1)
                stack.pop()
            elif frame.first == "[[":
                frame.add(char)
            else:  # The end of a ``case`` pattern, or of a subshell opened on an earlier line
                emit(")", index, index + 1)
            index += 1
            continue
        if char in ";\n":
            emit(";", index, index + 1)
            index += 1
            continue
        if char in "&|":
            previous = line[index - 1] if index else ""
            following = line[index + 1] if index + 1 < length else ""
            if (char == "&" and (previous in {">", "<"} or following == ">")) or (char == "|" and previous == ">"):
                frame.add(char)
                index += 1
                continue
            width = 2 if following == char or (char == "|" and following == "&") else 1
            if width == 2 and _NEXT_COMPARISON_RE.match(line, index) and frame.in_test():
                frame.add(line[index : index + width])
                index += width
                continue
            emit("|" if line.startswith("|&", index) else line[index : index + width], index, index + width)
            index += width
            continue
        stop = _SCAN_STOP.search(line, index + 1)
        end = stop.start() if stop else length
        frame.add(line[index:end])
        index = end

    closed = closed and len(stack) == 1 and not stack[0].quoted
    while stack:
        emit("", length, length)
        stack.pop()
    return segments, closed


_PLAIN_TEXT_RE = re.compile(r"[^ \t\r\n'\"\\]+")
_PLAIN_TOKEN_RE = re.compile(r"[^\s'\"\\;&|()<>]+")
_DOUBLE_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*+)"', re.DOTALL)
_ESCAPED_IN_QUOTES_RE = re.compile(r'\\(["\\])')
_REDIRECTION_RE = re.compile(r"&>>?|[<>]&|>\||<<<|[<>]{1,2}")
_OPERATOR_RE = re.compile(r";;&?|;&|&&|\|\||\|&|[;&|()]")
# Unquoted words in front of a command, the ``[[`` that starts a test and the ``]]`` that ends it.
_LEAD_WORD_RE = re.compile(r"(?:if|then|elif|else|while|until|do|time|[!{])(?=\s)")
_TEST_START_RE = re.compile(r"\[\[(?=\s)")
_TEST_END_RE = re.compile(r"(?<!\S)\]\](?![^\s;&|()<>])")
_IN_TEST_RE = re.compile(rf"\s*(?:{_LEAD_WORD_RE.pattern}\s+)*+{_TEST_START_RE.pattern}")
# The next part of a test: ``-n "$A"`` or ``"$A" == ...``. Plain ``sh`` has no ``[[`` and
# runs what follows ``||``, so ``[[ x || eval "$CODE" ]]`` is read as a command.
_NEXT_COMPARISON_RE = re.compile(
    r"""(?:&&|\|\|)\s*+(?:!\s++)?(?:-[A-Za-z]\s|(?="?[$\x00])(?:"(?:[^"\\]|\\.)*+"|[^\s;&|()<>"'`\\])++\s++"""
    r"""(?:[=!]=|=~?|-(?:eq|ne|lt|gt|le|ge|nt|ot|ef)|[<>])\s)""",
    re.DOTALL,
)


def starts_comparison(text: str) -> bool:
    """Whether ``&&`` or ``||`` inside ``[[ ... ]]`` joins another comparison and starts no command."""
    return _NEXT_COMPARISON_RE.match(text) is not None


def split_words(text: str) -> list[str]:
    """Split text as ``shlex.split`` does, in linear time; ``shlex`` slows down on long words.

    Raises ``ValueError`` for an open quote or a trailing backslash.
    """
    return [word for word, _ in _read_words(text, operators=False)]


def shell_tokens(line: str) -> list[tuple[str, bool]]:
    """Split a line into words without their quotes and operators, which come with True.

    A redirection stays with its words, so ``2>&1`` is no background operator. Only a
    ``#`` at the start of a word begins a comment: ``$#`` and ``a#b`` do not. The
    ``&&`` and ``||`` inside ``[[ ... ]]`` start no command and come as words.
    """
    return _read_words(line, operators=True)


def _read_words(text: str, *, operators: bool) -> list[tuple[str, bool]]:
    words: list[tuple[str, bool]] = []
    parts: list[str] = []
    in_word = False
    plain = _PLAIN_TOKEN_RE if operators else _PLAIN_TEXT_RE
    command_start = operators  # only keywords have come since the last operator
    test_ends = -1  # where the last ``]]`` of the text stands, while inside ``[[ ... ]]``
    last_test_end: int | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if char in " \t\r\n" or (operators and char.isspace()):
            if in_word:
                words.append(("".join(parts), False))
                parts.clear()
                in_word = False
            index += 1
            continue
        if operators and not in_word and char == "#":
            end = text.find("\n", index)
            index = len(text) if end < 0 else end
            continue
        if operators and (redirection := _REDIRECTION_RE.match(text, index)):
            parts.append(redirection[0])
            in_word = True
            index = redirection.end()
            continue
        if operators and (operator := _OPERATOR_RE.match(text, index)):
            if in_word:
                words.append(("".join(parts), False))
                parts.clear()
                in_word = False
            index = operator.end()
            if index <= test_ends and _NEXT_COMPARISON_RE.match(text, operator.start()):
                words.append((operator[0], False))
                continue
            words.append((operator[0], True))
            command_start, test_ends = True, -1
            continue
        if operators and not in_word:
            if command_start and _TEST_START_RE.match(text, index):
                if last_test_end is None:
                    last_test_end = max((match.start() for match in _TEST_END_RE.finditer(text)), default=-1)
                test_ends = last_test_end
            elif test_ends >= 0 and _TEST_END_RE.match(text, index):
                test_ends = -1
            command_start = command_start and _LEAD_WORD_RE.match(text, index) is not None
        in_word = True
        if char == "\\":
            if index + 1 >= len(text):
                raise ValueError("No escaped character")
            parts.append(text[index + 1])
            index += 2
        elif char == "'":
            end = text.find("'", index + 1)
            if end < 0:
                raise ValueError("No closing quotation")
            parts.append(text[index + 1 : end])
            index = end + 1
        elif char == '"':
            quoted = _DOUBLE_QUOTED_RE.match(text, index)
            if quoted is None:
                raise ValueError("No closing quotation")
            parts.append(_ESCAPED_IN_QUOTES_RE.sub(r"\1", quoted[1]))
            index = quoted.end()
        else:
            match = plain.match(text, index)
            end = match.end() if match else index + 1
            parts.append(text[index:end])
            index = end
    if in_word:
        words.append(("".join(parts), False))
    return words


def shadowed_commands(content: str) -> frozenset[str]:
    """Names the script redefines as a function or an alias."""
    return frozenset(name for match in _SHELL_FUNCTION_OR_ALIAS.finditer(content) for name in match.groups() if name)


def command_words(text: str) -> list[str]:
    """The words of a segment from its command name on, without leading keywords and assignments."""
    words = text.split()
    index = 0
    while index < len(words) and (words[index] in LEAD_WORDS or _ASSIGNMENT_WORD.match(words[index])):
        index += 1
    return words[index:]


def writes_file(text: str) -> bool:
    """Whether a command of :func:`shell_segments` sends output to a file."""
    return _FILE_REDIRECT.search(_QUOTED_TEXT.sub('""', text)) is not None


def _is_inert(segment: ShellSegment, shadowed: frozenset[str]) -> bool:
    """Whether a command can only print, test or store its arguments."""
    words = command_words(segment.text)
    if not words:
        return True  # Only keywords and assignments of one word each
    head = words[0]
    if head in shadowed or writes_file(segment.text):
        return False
    if head == "command":
        return len(words) > 1 and re.fullmatch(r"-[vV]+", words[1]) is not None
    if head in INERT_COMMANDS:
        if segment.depth and head in _PRINTERS:
            return False  # Its output is part of another command
        if head in _EVALUATES_SUBSCRIPTS and ("$(" in segment.text or "`" in segment.text):
            return False
        arguments = words[1:]
        if head in _DECLARATIONS:
            # ``export CMD="curl ..."`` stores a command. Each plain name or value is one word.
            return all(re.match(r"[-+]|[A-Za-z_]\w*(?:\+?=|$)", word) for word in arguments) and not any(
                word.startswith("-") for word in arguments[1:] if not word.startswith("--") and len(word) != 2
            )
        if head == "set":
            return all(_SHELL_OPTION.fullmatch(word) for word in arguments)
        if head == "printf":
            return "-v" not in arguments
        return head != "read" or "<<<" not in segment.text
    if head == "sudo" and len(words) > 1:
        words = words[1:]
    return words[0] in _PACKAGE_MANAGERS and all(_PLAIN_PACKAGE_ARGUMENT.fullmatch(word) for word in words[1:])


def active_segments(segments: list[ShellSegment], closed: bool, shadowed: frozenset[str] = frozenset()) -> list[bool]:
    """Tell for each segment whether a word in it may be run.

    Only commands that print, test or store their arguments are left out. Any other
    command may be a wrapper nobody has listed, a function, or a shell that is handed
    a command in quotes. A printing command counts when its output goes to a file or
    to a command that itself counts, and every segment does on a line with open quoting.
    """
    if not closed:
        return [True] * len(segments)
    keep = [not _is_inert(segment, shadowed) for segment in segments]
    if any(_RUNS_SUBSTITUTION.match(segment.text) for segment in segments):
        # ``$(command -v curl) ...`` runs what the nested command prints
        keep = [kept or segment.depth > 0 for segment, kept in zip(segments, keep, strict=True)]
    reader: dict[int, int] = {}
    # Segments come in the order they end, so the next one of the same depth reads this one's pipe.
    for position in range(len(segments) - 1, -1, -1):
        segment = segments[position]
        if segment.operator == "|" and keep[reader.get(segment.depth, position)]:
            keep[position] = True
        reader[segment.depth] = position
    return keep


def active_text(line: str, segments: list[ShellSegment], closed: bool, shadowed: frozenset[str] = frozenset()) -> str:
    """Return ``line`` with everything blanked that :func:`active_segments` leaves out."""
    if not closed:
        return line
    keep = active_segments(segments, closed, shadowed)
    text: list[str] = []
    done = 0
    for start, end in sorted((s.start, s.end) for s, kept in zip(segments, keep, strict=True) if kept):
        if end <= done:
            continue
        start = max(start, done)
        text.append(" " * (start - done))
        text.append(line[start:end])
        done = end
    return "".join(text)


# ---------------------------------------------------------------------------
# Lines that always run
# ---------------------------------------------------------------------------

_OPENERS = {"if": "fi", "while": "done", "until": "done", "for": "done", "select": "done", "case": "esac"}
_STAYS_COMMAND = frozenset({"if", "while", "until", "then", "do", "else", "elif", "!", "{", "time"})
_LEAVES_FUNCTION = frozenset({"return", "exit", "exec", "break", "continue"})


@dataclass(slots=True)
class _Scope:
    """Parser state of one parenthesis or quote level."""

    kind: str  # "top", "(", "((", "`", '"' or "${"
    compounds: list[str] = field(default_factory=list)
    command_start: bool = True
    case_header: bool = False
    case_pattern: bool = False
    word: list[str] = field(default_factory=list)
    word_quoted: bool = False


def lines_that_always_run(content: str) -> list[bool]:
    """Tell for each physical line whether its commands certainly run in the script's own shell.

    True only for a line that starts a fresh command outside every quote, heredoc,
    subshell, loop, test and function, and not behind ``&&``, ``||`` or ``|``. The
    body of a function counts when the very next command of the script calls it. Once
    the text cannot be followed, no later line counts.
    """
    line_count = content.count("\n") + 1
    runs = [False] * line_count
    if "expand_aliases" in content:
        return runs
    scopes = [_Scope("top")]
    line = 0
    joined = poisoned = leaving = False
    heredocs: list[tuple[str, bool]] = []
    function_name = ""
    reading_function = False
    in_test = False
    # An open top-level function: its name and its direct body lines so far.
    body: tuple[str, list[int]] | None = None
    waiting: tuple[str, list[int]] | None = None
    called: list[int] = []  # Body lines that count unless the call turns out to be piped or in the background
    index = 0
    length = len(content)

    def fresh_line() -> None:
        top = scopes[0]
        if poisoned or joined or len(scopes) != 1:
            return
        if not top.compounds and not function_name:
            runs[line] = True
        elif body is not None and top.compounds == ["}function"]:
            body[1].append(line)

    def finish_word() -> None:
        nonlocal poisoned, joined, leaving, function_name, reading_function, in_test, body, waiting, called
        scope = scopes[-1]
        if not scope.word and not scope.word_quoted:
            return
        text, quoted = "".join(scope.word), scope.word_quoted
        scope.word.clear()
        scope.word_quoted = False
        if scope.kind not in {"top", "(", "`"}:
            return
        behind_list, joined = joined, False
        if in_test:
            in_test = text != "]]" or quoted
            return
        if scope.case_header:
            if text == "in" and not quoted:
                scope.case_header, scope.case_pattern = False, True
            return
        if scope.case_pattern:
            if text == "esac" and not quoted:
                scope.case_pattern = False
                scope.compounds.pop()
                scope.command_start = False
            return
        if reading_function:
            function_name, reading_function = text, False
            scope.command_start = True
            return
        if not scope.command_start:
            return
        if len(scopes) == 1 and not scope.compounds and waiting is not None:
            # The first command after a function: it runs the body only if it is a call to it.
            if text == waiting[0] and not quoted and not behind_list:
                called = waiting[1]
            waiting = None
        if _ASSIGNMENT_WORD.match(text):
            return
        scope.command_start = False
        if quoted:
            return
        if text == "coproc":
            poisoned = True  # Its command runs in another shell, and its syntax has no end marker
        elif text == "function":
            reading_function = True
        elif text == "[[":
            in_test = True
        elif text == "{":
            is_function = bool(function_name) and len(scopes) == 1 and not scope.compounds and not behind_list
            scope.compounds.append("}function" if is_function else "}")
            if is_function:
                body = (function_name, [])
            function_name = ""
            scope.command_start = True
        elif text in _OPENERS:
            function_name = ""
            scope.compounds.append(_OPENERS[text])
            scope.case_header = text == "case"
            scope.command_start = text in _STAYS_COMMAND
        elif text in {"fi", "done", "esac", "}"}:
            if not scope.compounds or scope.compounds[-1].removesuffix("function") != text:
                poisoned = True
                return
            if scope.compounds.pop() == "}function" and body is not None:
                waiting, body = body, None
        elif text in _STAYS_COMMAND:
            scope.command_start = True
        elif text in _LEAVES_FUNCTION and body is not None:
            # What follows in this body may be skipped.
            body = ("", [])
        elif text in {"exit", "return"} and len(scopes) == 1 and not scope.compounds and not behind_list:
            leaving = True  # The script ends here, unless this runs in the background or in a pipe

    def next_line() -> None:
        nonlocal line
        line += 1

    def finish_call(in_own_shell: bool) -> None:
        nonlocal called
        if called and len(scopes) == 1:
            for body_line in called if in_own_shell else ():
                runs[body_line] = True
            called = []

    fresh_line()
    while index < length:
        scope = scopes[-1]
        char = content[index]
        if char == "\\":
            if content.startswith("\n", index + 1):
                next_line()  # A continued line starts nothing of its own
            else:
                scope.word.append(content[index + 1 : index + 2])
                scope.word_quoted = True
            index += 2
            continue
        if scope.kind == '"':
            if char == '"':
                scopes.pop()
            elif char == "`" or content.startswith("$(", index):
                arithmetic = content.startswith("$((", index)
                scopes.append(_Scope("`" if char == "`" else "((" if arithmetic else "("))
                index += 2 if arithmetic else char == "$"
                if arithmetic:
                    scopes.append(_Scope("(("))
            elif char == "\n":
                next_line()
            index += 1
            continue
        if scope.kind == "${":
            if char == "}":
                scopes.pop()
            elif char == "'":
                end = _single_quote_end(content, index)
                if end < 0 or any(outer.kind == '"' for outer in scopes):
                    return runs  # Whether it quotes inside ``"${...}"`` depends on the operator
                line += content.count("\n", index, end)
                index = end
            elif char == '"':
                scopes.append(_Scope('"'))
            elif char == "`" or content.startswith("$(", index):
                scopes.append(_Scope("`" if char == "`" else "("))
                index += char == "$"
            elif content.startswith("${", index):
                scopes.append(_Scope("${"))
                index += 1
            elif char == "\n":
                next_line()
            index += 1
            continue
        if char == "'":
            end = _single_quote_end(content, index)
            if end < 0:
                return runs
            line += content.count("\n", index, end)
            scope.word_quoted = True
            index = end + 1
            continue
        if char == '"':
            scope.word_quoted = True
            scopes.append(_Scope('"'))
            index += 1
            continue
        if content.startswith("${", index):
            scope.word.append("$")
            scope.word_quoted = True
            scopes.append(_Scope("${"))
            index += 2
            continue
        if char == "`":
            if scope.kind == "`":
                finish_word()
                scopes.pop()
                scope.word_quoted = True
            else:
                scope.word_quoted = True
                scopes.append(_Scope("`"))
                # The word this belongs to goes on after the substitution.
            index += 1
            continue
        if char == "$" and content.startswith("$(", index):
            scope.word_quoted = True
            if content.startswith("$((", index):
                scopes.extend((_Scope("(("), _Scope("((")))
                index += 3
            else:
                scopes.append(_Scope("("))
                index += 2
            continue
        if scope.kind == "((":
            if char == "(":
                scopes.append(_Scope("(("))
            elif char == ")":
                scopes.pop()
            elif char == "\n":
                next_line()
            index += 1
            continue
        if char in " \t\r":
            finish_word()
            index += 1
            continue
        if char == "#" and not scope.word and not scope.word_quoted:
            end = content.find("\n", index)
            index = length if end < 0 else end
            continue
        if char == "\n":
            finish_word()
            poisoned = poisoned or leaving
            finish_call(True)
            next_line()
            index += 1
            scope = scopes[-1]
            while heredocs:
                delimiter, strip_tabs = heredocs[0]
                end = content.find("\n", index)
                raw = content[index:] if end < 0 else content[index:end]
                if (raw.lstrip("\t") if strip_tabs else raw) == delimiter:
                    heredocs.pop(0)
                if end < 0:
                    return runs
                next_line()
                index = end + 1
            if not in_test and not scope.case_header and not scope.case_pattern:
                scope.command_start = True
            fresh_line()
            continue
        if char in ";&|":
            previous = content[index - 1] if index else ""
            following = content[index + 1] if index + 1 < length else ""
            if (char == "&" and (previous in "<>" or following == ">")) or (char == "|" and previous == ">"):
                index += 1
                continue
            finish_word()
            if in_test:
                index += 1
                continue
            doubled = following == char
            poisoned = poisoned or (leaving and (doubled or char == ";"))
            leaving = False
            finish_call(doubled or char == ";")
            if scope.case_pattern and char == "|":
                index += 1
                continue
            if char == ";" and (doubled or following == "&"):
                if scope.compounds and scope.compounds[-1] == "esac":
                    scope.case_pattern = True
                index += 2
                continue
            joined = char == "|" or (char == "&" and doubled)
            scope.command_start = True
            index += 2 if doubled or (char == "|" and following == "&") else 1
            continue
        if char == "<" and content.startswith("<<", index) and not content.startswith("<<<", index) and not in_test:
            finish_word()
            index += 2
            strip_tabs = content.startswith("-", index)
            index += strip_tabs
            opener = _HEREDOC_WORD.match(content, index)
            if opener is None:
                return runs
            heredocs.append((re.sub(r"[\"'\\]", "", opener[1]), strip_tabs))
            index = opener.end()
            continue
        if char in "<>":
            if char == "<" and content.startswith("<<<", index):
                index += 3
                continue
            finish_word()
            if content.startswith("(", index + 1):
                scopes.append(_Scope("("))
                index += 2
                continue
            # The file name is not a command, wherever the redirection stands.
            target = _REDIRECT_TARGET.match(content, index)
            index = target.end() if target else index + 1
            continue
        if char == "(":
            if in_test:
                index += 1
                continue
            empty = _EMPTY_PARENTHESES.match(content, index)
            if empty and scope.word and scope.command_start and not scope.word_quoted:
                function_name = "".join(scope.word)
                scope.word.clear()
                index = empty.end()
                continue
            if empty and function_name:  # ``function name ()``
                index = empty.end()
                continue
            pattern = scope.case_pattern
            finish_word()
            if pattern and not scope.word:
                index += 1
                continue
            if content.startswith("((", index) and scope.command_start:
                scope.command_start = False
                scopes.extend((_Scope("(("), _Scope("((")))
                index += 2
                continue
            function_name = ""
            scope.command_start = False
            scopes.append(_Scope("("))
            index += 1
            continue
        if char == ")":
            finish_word()
            if in_test:
                index += 1
                continue
            if scope.case_pattern:
                scope.case_pattern = False
                scope.command_start = True
            elif scope.kind == "(" and not scope.compounds:
                scopes.pop()
            else:
                return runs  # It closes nothing that is open
            index += 1
            continue
        if char in "{}$" or not scope.word:
            scope.word.append(char)
            index += 1
            continue
        stop = _SCAN_STOP.search(content, index)
        end = stop.start() if stop else length
        if end == index:
            scope.word.append(char)
            end = index + 1
        else:
            scope.word.append(content[index:end])
        index = end
    finish_word()
    finish_call(True)
    return runs


_HEREDOC_WORD = re.compile(r"[ \t]*((?:\\.|'[^'\n]*'|\"[^\"\n]*\"|[^\s;&|()<>'\"\\`$])+)")
_REDIRECT_TARGET = re.compile(r"[<>]{1,2}[|&]?[ \t]*(?:[\w./~@%+=:,-]+)?")
_EMPTY_PARENTHESES = re.compile(r"\([ \t]*\)")
