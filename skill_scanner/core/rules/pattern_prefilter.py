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
"""Work out which words a text must contain before a pattern can match it.

Searching for a few words is far faster than running a long pattern. The words are read
from the pattern itself, so a rule and its shortcut cannot drift apart. Anything this
module does not understand adds no requirement, and the pattern runs as before.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from typing import Any

try:
    from re import _constants as _sre  # type: ignore[attr-defined]
    from re import _parser  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - a Python that moved its private modules
    _parser = _sre = None

# The only characters outside ASCII that a case-insensitive pattern takes for an ASCII letter.
_ASCII_LOOKALIKES = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k"}
_MIN_WORD = 3
_MAX_WORDS = 48

Words = frozenset[str]
"""Alternatives: a match contains at least one of them."""


class TextIndex:
    """One text, with the folded copy that case-insensitive patterns are compared with."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._folded: str | None = None

    @property
    def folded(self) -> str:
        if self._folded is None:
            text = self.text if self.text.isascii() else self.text.translate(_ASCII_LOOKALIKES)
            self._folded = text.lower()
        return self._folded


class Prefilter:
    """What one pattern needs. ``may_match`` is never wrong when it says no."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.ignores_case = bool(pattern.flags & re.IGNORECASE)
        self.needs: tuple[Words, ...] = ()
        if _parser is None:
            return
        try:
            tree = _parser.parse(pattern.pattern, pattern.flags & ~re.UNICODE)
            needs = _needs(tree, self.ignores_case)
        except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError, re.error):
            return
        # The rarest first: long words, few alternatives.
        self.needs = tuple(sorted(set(needs), key=lambda words: (-min(map(_weight, words)), len(words), sorted(words))))

    def may_match(self, index: TextIndex) -> bool:
        if not self.needs:
            return True
        text = index.folded if self.ignores_case else index.text
        return all(any(word in text for word in words) for words in self.needs)


@lru_cache(maxsize=8192)
def prefilter(pattern: re.Pattern[str]) -> Prefilter:
    return Prefilter(pattern)


def _weight(word: str) -> int:
    """Characters outside ASCII say more: one Chinese character is rare in most texts."""
    return sum(1 if char.isascii() else _MIN_WORD for char in word)


def _literal(code: int, ignores_case: bool) -> str | None:
    """The character as it stands in the text that is searched, or ``None`` when it may have several forms."""
    char = chr(code)
    if char in "\r\n":
        return None
    if not ignores_case:
        return char
    if char.isascii():
        return char.lower()
    return char if char.lower() == char.upper() == char else None


def _needs(items: Iterable[tuple[Any, Any]], ignores_case: bool) -> list[Words]:
    """Collect what every match of a sequence contains."""
    needs: list[Words] = []
    run: list[str] = []

    def end_run() -> None:
        if run and _weight(word := "".join(run)) >= _MIN_WORD:
            needs.append(frozenset({word}))
        run.clear()

    for operator, argument in items:
        if operator is _sre.LITERAL:
            if (char := _literal(argument, ignores_case)) is not None:
                run.append(char)
                continue
        elif operator is _sre.AT:
            continue  # ``\b`` stands between two characters and takes none
        end_run()
        if operator is _sre.SUBPATTERN:
            _group, added, removed, body = argument
            if not added and not removed:
                needs.extend(_needs(body, ignores_case))
        elif operator is _sre.BRANCH:
            if (words := _any_of(_needs(body, ignores_case) for body in argument[1])) is not None:
                needs.append(words)
        elif operator in {_sre.MAX_REPEAT, _sre.MIN_REPEAT, _sre.POSSESSIVE_REPEAT}:
            if argument[0] >= 1:
                needs.extend(_needs(argument[2], ignores_case))
        elif operator is _sre.ATOMIC_GROUP:
            needs.extend(_needs(argument, ignores_case))
        elif operator is _sre.ASSERT:
            needs.extend(_needs(argument[1], ignores_case))
        elif operator is _sre.IN and all(kind is _sre.LITERAL for kind, _ in argument):
            chars = [_literal(code, ignores_case) for _, code in argument]
            if all(char is not None and not char.isascii() for char in chars):
                needs.append(frozenset(char for char in chars if char is not None))
    end_run()
    return needs


def _any_of(branches: Iterable[list[Words]]) -> Words | None:
    """One requirement for several alternatives, from the best requirement of each."""
    together: set[str] = set()
    for needs in branches:
        if not needs:
            return None
        together |= max(needs, key=lambda words: (min(map(_weight, words)), -len(words)))
        if len(together) > _MAX_WORDS:
            return None
    return frozenset(together)
