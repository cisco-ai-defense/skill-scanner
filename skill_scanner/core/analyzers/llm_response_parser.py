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

        # raw_decode finds the end of an object without hand-counting braces, so
        # braces and ``` inside JSON strings (e.g. quoted SKILL.md code) and
        # trailing provider commentary do not matter.
        decoder = json.JSONDecoder()

        # Decode the first object that starts inside the markdown code block.  A
        # fence without a closing ``` (e.g. a truncated response) runs to the end.
        label = "```json" if "```json" in response_content else "```"
        fence = response_content.find(label)
        block_start = fence + len(label) if fence != -1 else 0
        block_end = response_content.find("```", block_start) if fence != -1 else -1
        start_idx = response_content.find("{", block_start, block_end if block_end != -1 else None)
        if start_idx != -1:
            try:
                parsed, _ = decoder.raw_decode(response_content, start_idx)
            except json.JSONDecodeError:
                pass
            else:
                if isinstance(parsed, dict):
                    return parsed

        # Without an outer fence, the ``` found above belongs to a string of the
        # object around it.  An object that ends before the fence, or that has
        # another object after it, can be an example (even a SAFE one) and must
        # not be returned in place of the analysis.
        start_idx = response_content.find("{", 0, fence) if fence != -1 else -1
        if start_idx != -1:
            try:
                parsed, end_idx = decoder.raw_decode(response_content, start_idx)
            except json.JSONDecodeError:
                pass
            else:
                if isinstance(parsed, dict) and end_idx > fence and "{" not in response_content[end_idx:]:
                    return parsed

        raise ValueError(f"Could not parse JSON from response: {response_content[:200]}")
