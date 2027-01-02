# Copyright 2026 Cisco Systems, Inc.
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

"""Bounded JavaScript/TypeScript tokenization shared by static analyzers.

This deliberately small lexer recognizes only the token classes needed by the
repository's syntax-aware detectors.  It never executes code and deliberately
skips comments, template literal text, and regular-expression contents.  The
executable expressions inside template substitutions are tokenized recursively
after the complete template structure has been validated.  Callers that need
fail-open behavior can inspect ``complete`` and ``error_codes``; the
compatibility helper returns the same bounded token prefix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

MAX_JAVASCRIPT_TOKENS = 16_384
MAX_JAVASCRIPT_STRING_CHARS = 256
MAX_JAVASCRIPT_TEMPLATE_DEPTH = 64
_TEMPLATE_BOUNDARY = "/template/"
_REGEX_PRECEDING_PUNCTUATION = frozenset({"(", "=", "[", "{", ",", ";", ":", "!", "?", "&", "|", "^", "~"})
# ``of`` is left out: it is an ordinary name, and no one iterates over a regex literal.
_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "await",
        "case",
        "delete",
        "do",
        "else",
        "in",
        "instanceof",
        "new",
        "return",
        "throw",
        "typeof",
        "void",
        "yield",
    }
)
# Scripts may use these two as names: ``await / 2``.
_CONTEXTUAL_KEYWORD_AS_NAME_RE = re.compile(r"(?<![\w$])(await|yield)\s*+(?:[=,;:)\]+*%.]|&&|\|\||/\s*+\d)")
_MAX_OPEN_LITERALS_PER_LINE = 8


class JavascriptLineLiterals:
    """Find where string and regex literals end. Neither can cross a line break.

    A quote or slash without an end on its line is therefore not a literal. It is an
    apostrophe in JSX text or a division, and the code after it still counts.
    """

    def __init__(self, source: str) -> None:
        self.source = source
        self.names = frozenset(match.group(1) for match in _CONTEXTUAL_KEYWORD_AS_NAME_RE.finditer(source))
        self._failed_line_end = -1
        self._failures = 0

    def _end_of(self, start: int, end: int, closer: str) -> int | None:
        if start < self._failed_line_end and self._failures >= _MAX_OPEN_LITERALS_PER_LINE:
            return None  # keeps a line of unmatched quotes linear
        source = self.source
        position = start + 1
        in_class = False
        while position < end:
            character = source[position]
            if character == "\\" and (closer != "/" or source[position + 1 : position + 2] != "\n"):
                position += 2
                continue
            if character == "\n":
                break
            if closer == "/" and character in "[]":
                in_class = character == "["
            elif character == closer and not in_class:
                return position + 1
            position += 1
        self._failures = self._failures + 1 if position == self._failed_line_end else 1
        self._failed_line_end = position
        return None

    def string_end(self, start: int, end: int) -> int | None:
        """Return the position after the string literal at ``start``, or ``None``."""

        return self._end_of(start, end, self.source[start])

    def regex_end(self, start: int, end: int) -> int | None:
        """Return the position after the regex literal and its flags at ``start``, or ``None``."""

        position = self._end_of(start, end, "/")
        while position is not None and position < end and self.source[position].isalpha():
            position += 1
        return position

    def slash_starts_regex(self, position: int, region_start: int) -> bool:
        """Tell a regex literal from a division by the code before the slash."""

        source = self.source

        def before(index: int) -> int:
            index -= 1
            while index >= region_start and source[index].isspace():
                index -= 1
            return index

        previous = before(position)
        if previous < region_start:
            return True
        if source[previous] == "!":
            operand = before(previous)
            while operand >= region_start and source[operand] == "!":
                operand = before(operand)
            # TypeScript ``a! / 2`` asserts an operand, while ``return !/x/`` negates a regex.
            if operand < region_start or source[operand] not in ")]'\"`" and not _is_word(source[operand]):
                return True
            previous = operand
        elif source[previous] in _REGEX_PRECEDING_PUNCTUATION:
            return True
        elif source[previous] == ">":
            return previous > region_start and source[previous - 1] == "="
        if not _is_word(source[previous]):
            return False
        start = previous
        while start > region_start and _is_word(source[start - 1]):
            start -= 1
        word = source[start : previous + 1]
        is_property = start > region_start and source[start - 1] == "." and source[max(0, start - 3) : start] != "..."
        return word in _REGEX_PRECEDING_KEYWORDS and word not in self.names and not is_property


def _is_word(character: str) -> bool:
    return character.isalnum() or character in "_$"


@dataclass(frozen=True, slots=True)
class JavascriptToken:
    """One bounded token with no retained source offset or raw source text."""

    kind: Literal["identifier", "punctuation", "string"]
    value: str
    line: int


@dataclass(frozen=True, slots=True)
class JavascriptTokenization:
    """A token prefix and stable status suitable for fail-open consumers."""

    tokens: tuple[JavascriptToken, ...]
    complete: bool
    error_codes: tuple[str, ...]


def tokenize_javascript(
    source: str,
    *,
    max_tokens: int = MAX_JAVASCRIPT_TOKENS,
) -> JavascriptTokenization:
    """Return bounded JS/TS tokens while excluding comments and literals.

    Token production intentionally matches the original
    ``active_dynamic_execution`` lexer.  Status is additive: existing callers
    can continue consuming the same prefix, while semantic correlation must
    decline incomplete input instead of constructing a partial flow.
    """

    if max_tokens < 1:
        return JavascriptTokenization((), False, ("JS_TOKEN_LIMIT",))

    tokens: list[JavascriptToken] = []
    errors: list[str] = []
    length = len(source)

    def append(
        kind: Literal["identifier", "punctuation", "string"],
        value: str,
        token_line: int,
    ) -> bool:
        tokens.append(JavascriptToken(kind, value, token_line))
        if len(tokens) >= max_tokens:
            errors.append("JS_TOKEN_LIMIT")
            return True
        return False

    def record_error(code: str) -> None:
        if code not in errors:
            errors.append(code)

    def skip_quoted(position: int, end: int, quote: str, current_line: int) -> tuple[int, int, bool]:
        position += 1
        while position < end:
            character = source[position]
            if character == "\\":
                if position + 1 < end:
                    current_line += int(source[position + 1] == "\n")
                    position += 2
                    continue
                return end, current_line, False
            if character == quote:
                return position + 1, current_line, True
            current_line += int(character == "\n")
            position += 1
        return end, current_line, False

    literals = JavascriptLineLiterals(source)

    def template_expression_end(
        start: int,
        end: int,
        start_line: int,
        template_depth: int,
    ) -> tuple[int, int, str | None]:
        brace_depth = 0
        position = start
        current_line = start_line
        while position < end:
            character = source[position]
            if character in {"'", '"'}:
                position, current_line, closed = skip_quoted(position, end, character, current_line)
                if not closed:
                    return end, current_line, "JS_UNCLOSED_STRING"
                continue
            if source.startswith("//", position):
                newline = source.find("\n", position + 2, end)
                if newline < 0:
                    return end, current_line, "JS_UNCLOSED_TEMPLATE_EXPRESSION"
                position = newline + 1
                current_line += 1
                continue
            if source.startswith("/*", position):
                closing = source.find("*/", position + 2, end)
                if closing < 0:
                    return end, current_line, "JS_UNCLOSED_COMMENT"
                current_line += source.count("\n", position, closing + 2)
                position = closing + 2
                continue
            if character == "`":
                position, current_line, _spans, error = parse_template(
                    position,
                    end,
                    current_line,
                    template_depth + 1,
                    collect_spans=False,
                )
                if error is not None:
                    return end, current_line, error
                continue
            if character == "/" and literals.slash_starts_regex(position, start):
                regex_end = literals.regex_end(position, end)
                if regex_end is None:
                    return end, current_line, "JS_UNCLOSED_REGEX"
                position = regex_end
                continue
            if character == "{":
                brace_depth += 1
            elif character == "}":
                if brace_depth == 0:
                    return position, current_line, None
                brace_depth -= 1
            current_line += int(character == "\n")
            position += 1
        return end, current_line, "JS_UNCLOSED_TEMPLATE_EXPRESSION"

    def parse_template(
        start: int,
        end: int,
        start_line: int,
        template_depth: int,
        *,
        collect_spans: bool = True,
    ) -> tuple[int, int, list[tuple[int, int, int]], str | None]:
        if template_depth > MAX_JAVASCRIPT_TEMPLATE_DEPTH:
            return end, start_line, [], "JS_TEMPLATE_DEPTH_LIMIT"

        spans: list[tuple[int, int, int]] = []
        position = start + 1
        current_line = start_line
        while position < end:
            character = source[position]
            if character == "\\":
                if position + 1 >= end:
                    return end, current_line, [], "JS_UNCLOSED_TEMPLATE"
                current_line += int(source[position + 1] == "\n")
                position += 2
                continue
            if character == "`":
                return position + 1, current_line, spans, None
            if source.startswith("${", position):
                expression_start = position + 2
                expression_line = current_line
                closing, current_line, error = template_expression_end(
                    expression_start,
                    end,
                    expression_line,
                    template_depth,
                )
                if error is not None:
                    return end, current_line, [], error
                if collect_spans:
                    spans.append((expression_start, closing, expression_line))
                position = closing + 1
                continue
            current_line += int(character == "\n")
            position += 1
        return end, current_line, [], "JS_UNCLOSED_TEMPLATE"

    def starts_regex(region_token_start: int) -> bool:
        before = tokens[region_token_start:][-4:]
        if not before:
            return True
        last = before.pop()
        previous = before[-1] if before else None
        if last.value == "!" and last.kind == "punctuation" and previous is not None:
            # TypeScript ``a! / 2`` asserts an operand, while ``return !/x/`` negates a regex.
            if previous.kind == "identifier":
                last = before.pop()
                previous = before[-1] if before else None
            else:
                return previous.kind == "punctuation" and previous.value not in {")", "]"}
        if last.kind == "identifier":
            is_property = (
                previous is not None and previous.value == "." and [item.value for item in before] != ["."] * 3
            )
            return last.value in _REGEX_PRECEDING_KEYWORDS and last.value not in literals.names and not is_property
        if last.value == ">":
            return previous is not None and previous.value == "="
        return last.kind == "punctuation" and last.value in _REGEX_PRECEDING_PUNCTUATION

    def lex_region(start: int, end: int, start_line: int, template_depth: int) -> bool:
        position = start
        current_line = start_line
        region_token_start = len(tokens)
        while position < end and len(tokens) < max_tokens:
            character = source[position]
            if character.isspace():
                current_line += int(character == "\n")
                position += 1
                continue
            if source.startswith("//", position):
                newline = source.find("\n", position + 2, end)
                if newline < 0:
                    return True
                current_line += 1
                position = newline + 1
                continue
            if source.startswith("/*", position):
                closing = source.find("*/", position + 2, end)
                if closing < 0:
                    record_error("JS_UNCLOSED_COMMENT")
                    return True
                current_line += source.count("\n", position, closing + 2)
                position = closing + 2
                continue
            if character in {"'", '"'}:
                token_line = current_line
                quote = character
                value: list[str] = []
                position += 1
                closed = False
                while position < end:
                    current = source[position]
                    if current == "\\":
                        if position + 1 < end:
                            escaped = source[position + 1]
                            value.append(escaped)
                            current_line += int(escaped == "\n")
                            position += 2
                            continue
                        position += 1
                        break
                    if current == quote:
                        position += 1
                        closed = True
                        break
                    current_line += int(current == "\n")
                    if len(value) < MAX_JAVASCRIPT_STRING_CHARS:
                        value.append(current)
                    position += 1
                if not closed:
                    record_error("JS_UNCLOSED_STRING")
                if append("string", "".join(value), token_line):
                    return False
                continue
            if character == "`":
                following, following_line, spans, error = parse_template(
                    position,
                    end,
                    current_line,
                    template_depth + 1,
                )
                if error is not None:
                    record_error(error)
                    return True
                # Structural sentinels keep separately evaluated substitutions
                # from synthesizing a call across a template boundary, e.g.
                # `${eval}${(payload)}` or eval`${(payload)}`.
                if append("punctuation", _TEMPLATE_BOUNDARY, current_line):
                    return False
                for expression_start, expression_end, expression_line in spans:
                    if not lex_region(expression_start, expression_end, expression_line, template_depth + 1):
                        return False
                    if append("punctuation", _TEMPLATE_BOUNDARY, expression_line):
                        return False
                position = following
                current_line = following_line
                continue
            if character.isalpha() or character in {"_", "$"}:
                token_line = current_line
                following = position + 1
                while following < end and (source[following].isalnum() or source[following] in {"_", "$"}):
                    following += 1
                if append("identifier", source[position:following], token_line):
                    return False
                position = following
                continue
            if character == "/" and starts_regex(region_token_start):
                # Skipping regex literals prevents text such as /eval\(/ from
                # becoming a call token. One that does not close on its line is
                # a division and stays punctuation.
                following_regex = literals.regex_end(position, end)
                if following_regex is not None:
                    if append("punctuation", "/regex/", current_line):
                        return False
                    position = following_regex
                    continue
            if append("punctuation", character, current_line):
                return False
            position += 1
        return len(tokens) < max_tokens

    lex_region(0, length, 1, 0)

    return JavascriptTokenization(tuple(tokens), not errors, tuple(dict.fromkeys(errors)))


def javascript_token_prefix(
    source: str,
    *,
    max_tokens: int = MAX_JAVASCRIPT_TOKENS,
) -> list[JavascriptToken]:
    """Return the legacy list-shaped token prefix for compatibility."""

    return list(tokenize_javascript(source, max_tokens=max_tokens).tokens)


__all__ = [
    "JavascriptLineLiterals",
    "JavascriptToken",
    "JavascriptTokenization",
    "MAX_JAVASCRIPT_STRING_CHARS",
    "MAX_JAVASCRIPT_TEMPLATE_DEPTH",
    "MAX_JAVASCRIPT_TOKENS",
    "javascript_token_prefix",
    "tokenize_javascript",
]
