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
from typing import Any

_ANALYSIS_KEYS = ("findings", "overall_assessment", "verdict", "primary_threats")


def _is_broken_analysis(content: str, start: int, error: json.JSONDecodeError) -> bool:
    """Tell whether the object at ``start``, which does not decode, can be an analysis."""
    if any(f'"{key}"' in content[start : error.pos] for key in _ANALYSIS_KEYS):
        return True
    # The reply ends inside the object, before or within a key.
    rest = content[error.pos :].strip()
    return not rest or (rest[0] == '"' and any(key.startswith(rest[1:]) for key in _ANALYSIS_KEYS))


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
        except json.JSONDecodeError:
            pass

        # A reply can hold more than one analysis, e.g. an example next to the real
        # one, and code fences do not tell which is which.  Collect all of them.
        # raw_decode finds the end of an object, so braces and ``` inside JSON
        # strings (e.g. quoted SKILL.md code) do not matter.
        decoder = json.JSONDecoder()
        analyses: list[tuple[int, dict[str, Any]]] = []
        unreadable = False
        position = 0
        while (start := response_content.find("{", position)) != -1:
            position = start + 1
            try:
                parsed, end = decoder.raw_decode(response_content, start)
            except json.JSONDecodeError as error:
                unreadable = unreadable or _is_broken_analysis(response_content, start, error)
                continue
            if isinstance(parsed.get("findings"), list):
                analyses.append((end, parsed))
                position = end
            elif parsed.keys() & set(_ANALYSIS_KEYS):
                unreadable = True  # part of an analysis, not usable on its own

        # Never report less than the reply contains: an analysis that is not clean
        # wins, and a clean one counts only if no other analysis was unreadable.
        # Of several that are not clean, take the first one from the code fence on.
        # Merging them is not safe: one invalid example finding rejects the reply.
        reported = [(end, a) for end, a in analyses if a["findings"] or a.get("verdict", "SAFE") != "SAFE"]
        if reported:
            fence = max(response_content.find("```json"), response_content.find("```"))
            return next((a for end, a in reported if end > fence), reported[0][1])
        if analyses and not unreadable:
            return analyses[-1][1]

        raise ValueError(f"Could not parse JSON from response: {response_content[:200]}")
