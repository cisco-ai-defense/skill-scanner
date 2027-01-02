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

"""Judge a YARA match by its exact position, never by other text on the line.

A line can hold several matches. An inert one (a mention in inline code, a link to
``javascript:void(0)``, a cache clean-up) must not excuse the next one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Any, Final

from .code_comments import CommentLanguage, comment_language, find_comment_starts
from .shell_targets import deletes_protected_path

_PROSE_SUFFIXES: Final = frozenset({".markdown", ".md", ".rst", ".txt"})
_INLINE_CODE_RE: Final = re.compile(r"`[^`\n]{1,512}`")
_KEY_MATERIAL_RE: Final = re.compile(r"[A-Za-z0-9+/=]{40}")
_NOOP_LINK_RE: Final = re.compile(
    r"""(?i)(?:href|action|src)\s*=\s*(?P<quote>\\?['"])?\s*javascript\s*:\s*void\s*(?:\(\s*0\s*\)|\s0)\s*;?\s*"""
    r"""(?(quote)(?P=quote)|(?=[\s>]))"""
)
_FENCE_RE: Final = re.compile(r"[ \t>]*(?P<marker>`{3,}|~{3,})[ \t]*(?P<language>[\w+#.-]*)")
_COMMENTED_FENCES: Final = frozenset({"bash", "ksh", "py", "python", "python3", "sh", "shell", "yaml", "yml", "zsh"})
_WINDOW: Final = 4_096


@lru_cache(maxsize=1)
def _encoded(text: str) -> bytes:
    """Encode the file being scanned once, not once per match."""
    return text.encode("utf-8", errors="ignore")


def _text_around(string_match: Mapping[str, Any], file_content: str | None) -> tuple[str, str, str] | None:
    """Return the line before the match, the matched text, and the line after it."""

    matched = str(string_match.get("matched_data", ""))
    offset = string_match.get("offset")
    if not file_content or not matched or not isinstance(offset, int) or offset < 0:
        return None
    raw = _encoded(file_content)
    end = offset + len(matched.encode("utf-8", errors="ignore"))
    line_start = max(raw.rfind(b"\n", 0, offset) + 1, offset - _WINDOW)
    line_end = raw.find(b"\n", end)
    line_end = min(len(raw) if line_end < 0 else line_end, end + _WINDOW)
    return (
        raw[line_start:offset].decode("utf-8", errors="ignore"),
        matched,
        raw[end:line_end].decode("utf-8", errors="ignore"),
    )


def is_inline_code_mention(string_match: Mapping[str, Any], file_path: str, file_content: str | None) -> bool:
    """Whether a match in prose sits inside one pair of backticks.

    In JavaScript a backtick opens a live string, so only documents count. A span that also
    holds key material shows a key, not the name of one.
    """

    around = _text_around(string_match, file_content)
    if around is None or PurePosixPath(file_path.replace("\\", "/")).suffix.lower() not in _PROSE_SUFFIXES:
        return False
    before, matched, after = around
    line = before + matched + after
    return any(
        span.start() < len(before)
        and len(before) + len(matched) < span.end()
        and _KEY_MATERIAL_RE.search(span.group(0)) is None
        for span in _INLINE_CODE_RE.finditer(line)
    )


def is_noop_javascript_link(string_match: Mapping[str, Any], file_content: str | None) -> bool:
    """Whether a ``javascript:`` link only says ``void(0)``."""

    around = _text_around(string_match, file_content)
    return around is not None and _NOOP_LINK_RE.match(around[1] + around[2]) is not None


def is_disposable_delete(string_match: Mapping[str, Any], file_content: str | None) -> bool:
    """Whether the ``rm`` behind a match only removes caches, temporary or local files."""

    around = _text_around(string_match, file_content)
    return around is not None and not deletes_protected_path(around[1] + around[2])


@lru_cache(maxsize=2)
def _comment_starts(content: str, language: CommentLanguage) -> dict[int, int]:
    return find_comment_starts(content.split("\n"), language)


@lru_cache(maxsize=2)
def _fences(content: str) -> dict[int, str]:
    """Map the zero-based lines inside Markdown fences to the fence language."""

    found: dict[int, str] = {}
    marker = language = ""
    for index, line in enumerate(content.split("\n")):
        fence = _FENCE_RE.match(line)
        if marker:
            if fence is not None and fence.group("marker").startswith(marker):
                marker = ""
            else:
                found[index] = language
        elif fence is not None:
            marker, language = fence.group("marker"), fence.group("language").lower()
    return found


def is_in_comment(string_match: Mapping[str, Any], file_path: str, file_content: str | None) -> bool:
    """Whether a match is comment text. A ``#`` in a console fence is a root prompt, not a comment."""

    around = _text_around(string_match, file_content)
    if around is None or not file_content:
        return False
    before = around[0]
    line = _encoded(file_content).count(b"\n", 0, string_match["offset"])
    language = comment_language(file_path, ())
    if language is not None:
        start = _comment_starts(file_content, language).get(line)
        return start is not None and len(before) >= start
    text = before.lstrip()
    if PurePosixPath(file_path.replace("\\", "/")).suffix.lower() in _PROSE_SUFFIXES:
        fence = _fences(file_content).get(line)
        return text.startswith("#") and fence in _COMMENTED_FENCES  # Outside a fence it is a heading
    return text.startswith(("#", "//"))


__all__ = ["is_disposable_delete", "is_in_comment", "is_inline_code_mention", "is_noop_javascript_link"]
