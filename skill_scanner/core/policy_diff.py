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

"""Compare scan findings across two scan policies to detect policy regressions."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

from .models import Finding, ScanResult, Severity

Classification = Literal["loosened", "tightened", "unchanged"]

_SEVERITY_RANK: dict[str, int] = {
    Severity.SAFE.value: 0,
    Severity.INFO.value: 1,
    Severity.LOW.value: 2,
    Severity.MEDIUM.value: 3,
    Severity.HIGH.value: 4,
    Severity.CRITICAL.value: 5,
}


def _severity_rank(severity: Severity | str) -> int:
    value = severity.value if isinstance(severity, Severity) else str(severity).upper()
    if value not in _SEVERITY_RANK:
        raise ValueError(f"Unknown severity level: {severity!r}")
    return _SEVERITY_RANK[value]


@dataclass
class PolicyDiffEntry:
    """Single finding comparison between an old policy and a new policy."""

    skill_name: str
    skill_directory: str
    rule_id: str
    file_path: str | None
    line_number: int | None
    title: str
    old_severity: str | None
    new_severity: str | None
    classification: Classification
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_name": self.skill_name,
            "skill_directory": self.skill_directory,
            "rule_id": self.rule_id,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "title": self.title,
            "old_severity": self.old_severity,
            "new_severity": self.new_severity,
            "classification": self.classification,
            "reason": self.reason,
        }


@dataclass
class PolicyDiffResult:
    """Aggregated diff of findings produced under two scan policies."""

    old_policy: str
    new_policy: str
    fail_on_severity: str | None = None
    skills_scanned: int = 0
    skills_skipped: list[dict[str, str]] = field(default_factory=list)
    loosened: list[PolicyDiffEntry] = field(default_factory=list)
    tightened: list[PolicyDiffEntry] = field(default_factory=list)
    unchanged: list[PolicyDiffEntry] = field(default_factory=list)

    @property
    def has_loosened(self) -> bool:
        """Return True if any finding disappeared or dropped in severity."""
        return bool(self.loosened)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "old_policy": self.old_policy,
            "new_policy": self.new_policy,
            "fail_on_severity": self.fail_on_severity,
            "skills_scanned": self.skills_scanned,
            "has_loosened": self.has_loosened,
            "counts": {
                "loosened": len(self.loosened),
                "tightened": len(self.tightened),
                "unchanged": len(self.unchanged),
            },
            "loosened": [entry.to_dict() for entry in self.loosened],
            "tightened": [entry.to_dict() for entry in self.tightened],
            "unchanged": [entry.to_dict() for entry in self.unchanged],
        }
        if self.skills_skipped:
            result["skills_skipped"] = self.skills_skipped
        return result


def _finding_key(finding: Finding) -> tuple[str, str | None, int | None]:
    return (finding.rule_id, finding.file_path, finding.line_number)


def _classify_pair(
    old_finding: Finding | None,
    new_finding: Finding | None,
    threshold_rank: int | None,
) -> tuple[Classification, str]:
    if old_finding is not None and new_finding is None:
        return "loosened", "disappeared"
    if old_finding is None and new_finding is not None:
        return "tightened", "new_finding"

    assert old_finding is not None and new_finding is not None
    old_rank = _severity_rank(old_finding.severity)
    new_rank = _severity_rank(new_finding.severity)

    if new_rank < old_rank:
        if threshold_rank is not None and old_rank >= threshold_rank > new_rank:
            return "loosened", "dropped_below_threshold"
        return "loosened", "severity_lowered"

    if new_rank > old_rank:
        if threshold_rank is not None and old_rank < threshold_rank <= new_rank:
            return "tightened", "raised_to_threshold"
        return "tightened", "severity_raised"

    return "unchanged", "unchanged"


def _entry_sort_key(entry: PolicyDiffEntry) -> tuple[str, str, str, int, str]:
    return (
        entry.skill_name,
        entry.rule_id,
        entry.file_path or "",
        entry.line_number if entry.line_number is not None else -1,
        entry.reason,
    )


def diff_scan_results(
    old_results: list[ScanResult],
    new_results: list[ScanResult],
    *,
    old_policy: str,
    new_policy: str,
    fail_on_severity: str | None = None,
    skills_skipped: list[dict[str, str]] | None = None,
) -> PolicyDiffResult:
    """Compare findings from two scan runs over the same skill(s).

    Findings are matched within each skill by (rule_id, file_path, line_number).
    When multiple findings share that key, they are paired by descending severity so
    no finding is silently dropped.
    """
    threshold_rank = _severity_rank(fail_on_severity) if fail_on_severity is not None else None
    normalized_threshold = fail_on_severity.upper() if fail_on_severity is not None else None

    old_by_skill: dict[str, ScanResult] = {r.skill_directory: r for r in old_results}
    new_by_skill: dict[str, ScanResult] = {r.skill_directory: r for r in new_results}
    all_skill_dirs = sorted(set(old_by_skill) | set(new_by_skill))

    loosened: list[PolicyDiffEntry] = []
    tightened: list[PolicyDiffEntry] = []
    unchanged: list[PolicyDiffEntry] = []

    for skill_dir in all_skill_dirs:
        old_res = old_by_skill.get(skill_dir)
        new_res = new_by_skill.get(skill_dir)
        skill_name = (new_res or old_res).skill_name  # type: ignore[union-attr]

        old_buckets: dict[tuple[str, str | None, int | None], list[Finding]] = defaultdict(list)
        new_buckets: dict[tuple[str, str | None, int | None], list[Finding]] = defaultdict(list)

        if old_res is not None:
            for finding in old_res.findings:
                old_buckets[_finding_key(finding)].append(finding)
        if new_res is not None:
            for finding in new_res.findings:
                new_buckets[_finding_key(finding)].append(finding)

        all_keys = sorted(
            set(old_buckets) | set(new_buckets),
            key=lambda k: (k[0], k[1] or "", k[2] if k[2] is not None else -1),
        )

        for key in all_keys:
            old_list = sorted(old_buckets.get(key, []), key=lambda f: _severity_rank(f.severity), reverse=True)
            new_list = sorted(new_buckets.get(key, []), key=lambda f: _severity_rank(f.severity), reverse=True)
            pair_count = max(len(old_list), len(new_list))

            for idx in range(pair_count):
                old_f = old_list[idx] if idx < len(old_list) else None
                new_f = new_list[idx] if idx < len(new_list) else None
                classification, reason = _classify_pair(old_f, new_f, threshold_rank)
                ref = new_f or old_f
                assert ref is not None
                entry = PolicyDiffEntry(
                    skill_name=skill_name,
                    skill_directory=skill_dir,
                    rule_id=ref.rule_id,
                    file_path=ref.file_path,
                    line_number=ref.line_number,
                    title=ref.title,
                    old_severity=old_f.severity.value if old_f is not None else None,
                    new_severity=new_f.severity.value if new_f is not None else None,
                    classification=classification,
                    reason=reason,
                )
                if classification == "loosened":
                    loosened.append(entry)
                elif classification == "tightened":
                    tightened.append(entry)
                else:
                    unchanged.append(entry)

    loosened.sort(key=_entry_sort_key)
    tightened.sort(key=_entry_sort_key)
    unchanged.sort(key=_entry_sort_key)

    return PolicyDiffResult(
        old_policy=old_policy,
        new_policy=new_policy,
        fail_on_severity=normalized_threshold,
        skills_scanned=len(all_skill_dirs),
        skills_skipped=list(skills_skipped or []),
        loosened=loosened,
        tightened=tightened,
        unchanged=unchanged,
    )


def _format_location(entry: PolicyDiffEntry) -> str:
    if entry.file_path and entry.line_number is not None:
        return f"{entry.file_path}:{entry.line_number}"
    if entry.file_path:
        return entry.file_path
    return "<skill>"


def format_policy_diff_summary(diff: PolicyDiffResult) -> str:
    """Format a PolicyDiffResult as a concise human-readable report."""
    lines = [
        "=" * 70,
        "Policy Diff Report",
        "=" * 70,
        f"Old policy:     {diff.old_policy}",
        f"New policy:     {diff.new_policy}",
        f"Skills scanned: {diff.skills_scanned}",
    ]
    if diff.fail_on_severity:
        lines.append(f"Threshold:      {diff.fail_on_severity}")
    lines.extend(
        [
            f"Loosened:       {len(diff.loosened)}",
            f"Tightened:      {len(diff.tightened)}",
            f"Unchanged:      {len(diff.unchanged)}",
        ]
    )

    if diff.loosened:
        lines.append("")
        lines.append("Loosened findings (regression):")
        for entry in diff.loosened:
            old_s = entry.old_severity or "NONE"
            new_s = entry.new_severity or "NONE"
            lines.append(
                f"  - [{entry.skill_name}] {entry.rule_id} ({old_s} -> {new_s}, {entry.reason}) "
                f"at {_format_location(entry)}"
            )

    if diff.tightened:
        lines.append("")
        lines.append("Tightened findings:")
        for entry in diff.tightened:
            old_s = entry.old_severity or "NONE"
            new_s = entry.new_severity or "NONE"
            lines.append(
                f"  + [{entry.skill_name}] {entry.rule_id} ({old_s} -> {new_s}, {entry.reason}) "
                f"at {_format_location(entry)}"
            )

    if diff.skills_skipped:
        lines.append("")
        lines.append(f"Skipped skills ({len(diff.skills_skipped)}):")
        for skipped in diff.skills_skipped:
            lines.append(f"  ! {skipped.get('skill', '<unknown>')}: {skipped.get('reason', 'unknown error')}")

    if not diff.loosened and not diff.tightened and not diff.skills_skipped:
        lines.append("")
        lines.append("No finding changes between policies.")

    return "\n".join(lines)


def format_policy_diff_json(diff: PolicyDiffResult, *, compact: bool = False) -> str:
    """Serialize a PolicyDiffResult to JSON."""
    if compact:
        return json.dumps(diff.to_dict(), separators=(",", ":"))
    return json.dumps(diff.to_dict(), indent=2)
