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

The limit follows the speed of the machine: a shared CI runner needs three times as
long as a laptop for the same search, so a fixed number of milliseconds fails there
without any pattern being at fault.
"""

from __future__ import annotations

import contextlib
import functools
import re
import signal
import threading
import time
from collections.abc import Iterator

import pytest

from skill_scanner.core.rules.patterns import RuleLoader
from skill_scanner.data import DATA_DIR

BUNDLED_PACKS: tuple[str, ...] = ("core", "atr", "promptguard")
MIN_LIMIT_MS: float = 50.0
# Reads the text once from every position, which is the most that a pattern may do.
REFERENCE = re.compile(r"(?:\w+\s+){40,}")
MAX_TIMES_REFERENCE = 3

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


@functools.cache
def _limit_ms() -> float:
    return max(MIN_LIMIT_MS, MAX_TIMES_REFERENCE * _search_ms(REFERENCE, "a" * 2000 + "!", enough=0.0))


@contextlib.contextmanager
def _stopped_after(seconds: float, name: str) -> Iterator[None]:
    """Stop a search that would never end, and say which one it was. ``re`` looks for signals while it searches."""

    def stop(_signal: int, _frame: object) -> None:
        raise AssertionError(f"{name} did not finish within {seconds:.0f} s")

    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        yield
        return
    previous = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _search_ms(pattern, payload: str, enough: float) -> float:
    """Return the best CPU time of a few attempts.

    A busy machine (CI runs the tests in parallel) can only add time, so one
    attempt under the limit is enough.  A pattern that backtracks badly is over
    the limit every time.
    """
    best = float("inf")
    for _ in range(5):
        started = time.thread_time()
        pattern.search(payload)
        best = min(best, (time.thread_time() - started) * 1000.0)
        if best < enough:
            break
    return best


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
def test_bundled_pack_regexes_stay_cheap(pack_name: str) -> None:
    """Every signature regex in *pack_name* must stay within the limit on each adversarial string."""
    limit = _limit_ms()
    rules = _load_pack_rules(pack_name)
    slow_findings: list[str] = []

    for rule in rules:
        pattern_groups = (
            ("pattern", rule.compiled_patterns),
            ("exclude_pattern", rule.compiled_exclude_patterns),
        )
        for kind, compiled_list in pattern_groups:
            for idx, pattern in enumerate(compiled_list):
                for payload_name, payload in ADVERSARIAL_PAYLOADS.items():
                    with _stopped_after(60, f"{pack_name}:{rule.id} {kind}[{idx}] on {payload_name!r}"):
                        elapsed_ms = _search_ms(pattern, payload, enough=limit)
                    if elapsed_ms >= limit:
                        slow_findings.append(
                            f"{pack_name}:{rule.id} {kind}[{idx}] took {elapsed_ms:.2f} ms "
                            f"on {payload_name!r} (limit {limit:.0f} ms): {pattern.pattern[:120]!r}"
                        )

    assert not slow_findings, "Potential ReDoS regex(es):\n" + "\n".join(slow_findings)


@pytest.mark.parametrize("pattern,length", [(r"(?:a|a)*b", 23), (r"(?:\w+\s?)+:", 23), (r"\w+\w+\s", 800)])
def test_the_limit_catches_a_pattern_that_backtracks(pattern: str, length: int) -> None:
    assert _search_ms(re.compile(pattern), "a" * length + "!", enough=_limit_ms()) > _limit_ms()


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="needs interval timers")
def test_a_search_that_never_ends_is_stopped() -> None:
    with pytest.raises(AssertionError, match="the slow one did not finish"), _stopped_after(0.2, "the slow one"):
        re.search(r"(?:a|a)*b", "a" * 60)
