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

"""
LLM Response Parser.

Handles parsing of LLM responses, extracting JSON from various formats.
"""

import json
import re
from typing import Any

_ANALYSIS_KEYS = ("findings", "overall_assessment", "verdict", "primary_threats")
_MAX_TOO_DEEP_OBJECTS = 20
# A brace that can open a JSON object, or that ends the text. Trying to decode any
# other brace is slow, because the error for it counts the lines before it.
_OBJECT_START = re.compile(r"""\{(?=\s*+(?:["}]|\Z))""")
_WHITESPACE = re.compile(r"\s*+")
# An analysis key in JSON text: followed by a colon, or the last thing before the text breaks.
_ANALYSIS_KEY = re.compile(rf"""(?<!\\)"(?:{"|".join(_ANALYSIS_KEYS)})"\s*(?::|\Z)""")


def _is_broken_analysis(content: str, start: int, error: json.JSONDecodeError) -> bool:
    """Tell whether the object at ``start``, which does not decode, can be an analysis."""
    if content.startswith("...", error.pos):
        return False  # a format outline such as {"findings": [...]}, not a cut off analysis
    if _ANALYSIS_KEY.search(content[start : error.pos]):
        return True
    # The reply ends inside the object, before or within a key. The text after the
    # brace is not copied: a reply can hold thousands of them.
    position = _skip_whitespace(content, error.pos)
    if position == len(content):
        return True
    key = content[position + 1 : position + 1 + max(map(len, _ANALYSIS_KEYS))]
    return (
        content[position] == '"'
        and _skip_whitespace(content, position + 1 + len(key)) == len(content)
        and any(name.startswith(key.rstrip()) for name in _ANALYSIS_KEYS)
    )


def _skip_whitespace(content: str, position: int) -> int:
    match = _WHITESPACE.match(content, position)
    return match.end() if match else position


def _first_fence(content: str, objects: list[tuple[int, int]]) -> int:
    """Find the first code fence, ```json before any other, that is not inside a decoded object."""
    for marker in ("```json", "```"):
        for match in re.finditer(marker, content):
            if not any(start < match.start() < end for start, end in objects):
                return match.start()
    return -1


class ResponseParser:
    """Parses LLM responses and extracts JSON."""

    @staticmethod
    def parse(response_content: str) -> dict[str, Any]:
        """
        Parse LLM response JSON.

        Handles multiple formats:
        - Direct JSON
        - JSON in markdown code blocks
        - JSON with surrounding text

        Args:
            response_content: Raw response content

        Returns:
            Parsed JSON dictionary

        Raises:
            ValueError: If JSON cannot be parsed
        """
        if not response_content or not response_content.strip():
            raise ValueError("Empty response from LLM")

        # Try direct JSON parse
        try:
            result: dict[str, Any] = json.loads(response_content.strip())
            return result
        except (json.JSONDecodeError, RecursionError):
            pass

        # A reply can hold more than one analysis, e.g. an example next to the real
        # one, and code fences do not tell which is which.  Collect all of them.
        # raw_decode finds the end of an object, so braces and ``` inside JSON
        # strings (e.g. quoted SKILL.md code) do not matter.
        decoder = json.JSONDecoder()
        analyses: list[tuple[int, dict[str, Any]]] = []
        objects: list[tuple[int, int]] = []
        unreadable = False
        too_deep = 0
        position = 0
        while match := _OBJECT_START.search(response_content, position):
            start = match.start()
            position = start + 1
            try:
                parsed, end = decoder.raw_decode(response_content, start)
            except json.JSONDecodeError as error:
                unreadable = unreadable or _is_broken_analysis(response_content, start, error)
                continue
            except RecursionError:
                # Nested too deeply to decode, and so are most of the objects in it.
                unreadable = True
                too_deep += 1
                if too_deep > _MAX_TOO_DEEP_OBJECTS:
                    break
                continue
            objects.append((start, end))
            position = end
            # An analysis can be wrapped in another object. Text inside JSON strings is not one.
            pending: list[Any] = [parsed]
            while pending:
                value = pending.pop()
                if isinstance(value, list):
                    pending.extend(reversed(value))
                elif isinstance(value, dict) and isinstance(value.get("findings"), list):
                    analyses.append((end, value))
                elif isinstance(value, dict):
                    verdict = value.get("verdict")
                    if (isinstance(verdict, str) and verdict.upper() in ("SUSPICIOUS", "MALICIOUS")) or (
                        isinstance(value.get("primary_threats"), list) and value["primary_threats"]
                    ):
                        unreadable = True  # part of an analysis that reports something
                    pending.extend(reversed(list(value.values())))

        # Never report less than the reply contains: an analysis that is not clean
        # wins, and a clean one counts only if no other analysis was unreadable.
        # Of several that are not clean, take the first one from the code fence on.
        # Merging them is not safe: one invalid example finding rejects the reply.
        reported = [(end, a) for end, a in analyses if a["findings"] or a.get("verdict", "SAFE") != "SAFE"]
        if reported:
            fence = _first_fence(response_content, objects)
            return next((a for end, a in reported if end > fence), reported[0][1])
        if analyses and not unreadable:
            complete = [a for _, a in analyses if a.keys() >= set(_ANALYSIS_KEYS)]
            return (complete or [a for _, a in analyses])[-1]

        raise ValueError(f"Could not parse JSON from response: {response_content[:200]}")
