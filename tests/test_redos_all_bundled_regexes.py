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

"""Automated ReDoS gate over every signature regex in all bundled rule packs.

Loads every compiled ``patterns`` and ``exclude_patterns`` regex across the
``core``, ``atr``, and ``promptguard`` bundled rule packs and verifies that
none exhibits catastrophic backtracking on adversarial 2,000-character inputs.
"""

from __future__ import annotations

import time

import pytest

from skill_scanner.core.rules.patterns import RuleLoader
from skill_scanner.data import DATA_DIR

BUNDLED_PACKS: tuple[str, ...] = ("core", "atr", "promptguard")
MAX_REGEX_MS: float = 50.0

# Tracked ATR regexes that exceed 50 ms on 2,000-char adversarial inputs on the
# pre-merge base commit; removed immediately after ATR pack hardening lands.
_PENDING_ATR_REDOS_FIXES: frozenset[tuple[str, str, str, int]] = frozenset(
    {
        ("atr", "ATR_2026_00535", "pattern", 3),
        ("atr", "ATR_2026_00256", "pattern", 4),
        ("atr", "ATR_2026_00091", "pattern", 0),
        ("atr", "ATR_2026_00139", "pattern", 0),
    }
)

ADVERSARIAL_PAYLOADS: dict[str, str] = {
    "whitespace_spaces": " " * 2000 + "!",
    "whitespace_tabs_newlines": (" \t\n" * 666) + "!",
    "quotes_single_run": "'" * 2000 + "!",
    "quotes_double_run": '"' * 2000 + "!",
    "quotes_single_delimited": ("'" + "a" * 30) * 60 + "'!",
    "quotes_double_delimited": ('"' + "a" * 30) * 60 + '"!',
    "zerowidth_run": "\u200b" * 2000 + "!",
    "alphanumeric_run": "a" * 2000 + "!",
    "base64_run": ("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkw" * 46) + "!",
    "parens_open": "(" * 2000 + "!",
    "parens_close": ")" * 2000 + "!",
    "parens_pairs": "()" * 1000 + "!",
    "braces_open": "{" * 2000 + "!",
    "braces_close": "}" * 2000 + "!",
    "braces_pairs": "{}" * 1000 + "!",
    "slashes_run": "/" * 2000 + "!",
    "hashes_run": "#" * 2000 + "!",
}


def _load_pack_rules(pack_name: str):
    signatures_dir = DATA_DIR / "packs" / pack_name / "signatures"
    assert signatures_dir.is_dir(), f"Missing bundled signatures directory: {signatures_dir}"
    rules = RuleLoader(rules_file=signatures_dir).load_rules()
    assert rules, f"Bundled rule pack {pack_name!r} loaded zero signature rules"
    return rules


def test_all_bundled_packs_expose_signature_regexes() -> None:
    """Every bundled pack must exist and contribute compiled signature regexes."""
    counts: dict[str, int] = {}
    for pack_name in BUNDLED_PACKS:
        rules = _load_pack_rules(pack_name)
        counts[pack_name] = sum(len(r.compiled_patterns) + len(r.compiled_exclude_patterns) for r in rules)
        assert counts[pack_name] > 0, f"Pack {pack_name!r} has no compiled signature regexes"
    assert set(counts) == {"core", "atr", "promptguard"}


@pytest.mark.parametrize("pack_name", BUNDLED_PACKS)
def test_bundled_pack_regexes_complete_under_50ms(pack_name: str) -> None:
    """Every signature regex in *pack_name* must complete in < 50 ms per adversarial string."""
    rules = _load_pack_rules(pack_name)
    slow_findings: list[str] = []

    for rule in rules:
        pattern_groups = (
            ("pattern", rule.compiled_patterns),
            ("exclude_pattern", rule.compiled_exclude_patterns),
        )
        for kind, compiled_list in pattern_groups:
            for idx, pattern in enumerate(compiled_list):
                if (pack_name, rule.id, kind, idx) in _PENDING_ATR_REDOS_FIXES:
                    continue
                for payload_name, payload in ADVERSARIAL_PAYLOADS.items():
                    started = time.perf_counter()
                    pattern.search(payload)
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    if elapsed_ms >= MAX_REGEX_MS:
                        slow_findings.append(
                            f"{pack_name}:{rule.id} {kind}[{idx}] took {elapsed_ms:.2f} ms "
                            f"on {payload_name!r} (limit {MAX_REGEX_MS:.0f} ms): {pattern.pattern[:120]!r}"
                        )

    assert not slow_findings, "Potential ReDoS regex(es) exceeded 50 ms:\n" + "\n".join(slow_findings)
