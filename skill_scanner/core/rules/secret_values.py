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

"""Tell a made-up example token from one that could be live."""

from __future__ import annotations

import re
from typing import Final

# The storage emulator Azurite ships with this key. It is public and opens only a local emulator.
_PUBLIC_KEYS: Final = ("Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",)
_MIN_RUN: Final = 5
_MIN_PART: Final = 8


def is_made_up_token(token: str) -> bool:
    """Whether at least half of a token's random part is ``abcdef``, ``123456`` or ``aaaaaa``.

    A generated token practically never holds such runs: five characters in sequence have a
    chance of about one in a million per position.
    """

    if any(token.endswith(key) for key in _PUBLIC_KEYS):
        return True
    parts = [part for part in re.split(r"[-_.=]+", token) if len(part) >= _MIN_PART] or [token]
    total = sum(len(part) for part in parts)
    return 2 * sum(_characters_in_runs(part.lower()) for part in parts) >= total


def _characters_in_runs(text: str) -> int:
    covered = 0
    start = 0
    step: int | None = None
    for index in range(1, len(text) + 1):
        following = _step(text[index - 1], text[index]) if index < len(text) else None
        if index < len(text) and following is not None and following in {step, following if step is None else step}:
            step = following
            continue
        if step is not None and index - start >= _MIN_RUN:
            covered += index - start
            start = index
        else:
            start = index - 1 if following is not None else index
        step = following
    return covered


def _step(first: str, second: str) -> int | None:
    """Return 1, -1 or 0 for neighbours in order, in reverse order or equal."""

    if first.isdigit() and second.isdigit():
        difference = (ord(second) - ord(first)) % 10
        return {0: 0, 1: 1, 9: -1}.get(difference)
    if first.isalpha() == second.isalpha() and ord(second) - ord(first) in {-1, 0, 1}:
        return ord(second) - ord(first)
    return None


__all__ = ["is_made_up_token"]
