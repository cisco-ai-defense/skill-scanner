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

"""Compare two saved JSON scan results.

Two findings match when the skill, the rule, the file and the evidence are the
same. The evidence is the flagged text plus the description, without line
numbers and counts, so a finding still matches after its line moves. Matches are
counted: a second copy of an accepted finding is new.

A finding's ``id`` is not used. Many analyzers build it from the line number.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, TypeVar

from .models import Severity

CROSS_SKILL_LABEL = "(cross-skill)"

_SEVERITY_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}
# The scanner lists these as the analyzer of a skill that no analyzer read.
_NOT_ANALYZERS = {"skill_loader", "scanner"}
# An LLM words its description differently in every run. Its quoted evidence is steadier.
_LLM_ANALYZERS = {"llm", "meta"}

_WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:[\\/]|\\\\")
_LINE_NUMBER_RE = re.compile(r"\bline \d+")
# A number standing alone: a count such as "3" or "12/70", a percentage, or a line
# number. Digits in a version, path, address, hash or quoted value are evidence.
_NUMBER_RE = re.compile(r"(?<![^\s(])\d+(?:/\d+|(?:\.\d+)?%)?(?=[,;:.)]*(?:\s|$))")

_T = TypeVar("_T")


class ScanDiffError(ValueError):
    """An input file is not a usable JSON scan result."""


@dataclass(eq=False)
class SavedFinding:
    """One finding from a saved result, with the key used to match it."""

    data: dict[str, Any]
    severity: Severity
    key: tuple[str, ...]
    skill_name: str | None = None
    skill_path: str | None = None
    skill_label: str = CROSS_SKILL_LABEL

    @property
    def file_path(self) -> str:
        """The file path below the skill folder."""
        return self.key[1]

    @property
    def line(self) -> int:
        line = self.data.get("line_number")
        return line if isinstance(line, int) else 0

    def to_dict(self) -> dict[str, Any]:
        return {"skill_name": self.skill_name, "skill_path": self.skill_path, **self.data}


@dataclass(eq=False)
class SavedSkill:
    """One skill from a saved result."""

    name: str
    path: str
    complete: bool
    findings: list[SavedFinding]
    label: str = ""

    @cached_property
    def parts(self) -> tuple[str, ...]:
        path = PureWindowsPath(self.path) if _WINDOWS_PATH_RE.match(self.path) else PurePosixPath(self.path)
        return path.parts

    def to_dict(self) -> dict[str, Any]:
        return {"skill_name": self.name, "skill_path": self.path, "findings_count": len(self.findings)}


@dataclass(eq=False)
class SavedScan:
    """A saved ``scan`` or ``scan-all`` result."""

    source: str
    single: bool
    skills: list[SavedSkill]
    cross_skill_findings: list[SavedFinding]
    analyzers: set[str]
    policies: set[tuple[str, str]]
    complete: bool
    # Everything the scan could not check, as (skill, reason).
    problems: list[tuple[str, str]]

    @property
    def findings_count(self) -> int:
        return len(self.cross_skill_findings) + sum(len(skill.findings) for skill in self.skills)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.source,
            "scan_complete": self.complete,
            "skills": len(self.skills),
            "findings": self.findings_count,
            "analyzers": sorted(self.analyzers),
            "policies": [{"name": name, "fingerprint_sha256": digest} for name, digest in sorted(self.policies)],
            "problems": [{"skill": skill, "reason": reason} for skill, reason in self.problems],
        }


@dataclass(eq=False)
class SeverityChange:
    """A matched finding whose severity is not the same in both scans."""

    old: SavedFinding
    new: SavedFinding

    @property
    def raised(self) -> bool:
        return _SEVERITY_RANK[self.new.severity] > _SEVERITY_RANK[self.old.severity]

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_severity": self.old.severity.value,
            "new_severity": self.new.severity.value,
            "raised": self.raised,
            "finding": self.new.to_dict(),
        }


@dataclass(eq=False)
class ScanDiff:
    """What changed between two saved scan results."""

    old: SavedScan
    new: SavedScan
    new_findings: list[SavedFinding] = field(default_factory=list)
    resolved_findings: list[SavedFinding] = field(default_factory=list)
    unchanged_findings: list[SavedFinding] = field(default_factory=list)
    severity_changes: list[SeverityChange] = field(default_factory=list)
    added_skills: list[SavedSkill] = field(default_factory=list)
    removed_skills: list[SavedSkill] = field(default_factory=list)
    moved_skills: list[tuple[SavedSkill, SavedSkill]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def regressions(self) -> list[SavedFinding]:
        """New findings, and findings whose severity went up. A gate looks at these."""
        return self.new_findings + [change.new for change in self.severity_changes if change.raised]

    @property
    def status(self) -> str:
        """Short status. It is only ``[OK]`` when nothing needs a second look."""
        if self.regressions:
            return "[NEW FINDINGS]" if self.new.complete else "[NEW FINDINGS, INCOMPLETE]"
        if not self.new.complete:
            return "[INCOMPLETE]"
        return "[WARNING] No new findings, but see the warnings" if self.warnings else "[OK] No new findings"

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "new": len(self.new_findings),
                "resolved": len(self.resolved_findings),
                "unchanged": len(self.unchanged_findings),
                "severity_raised": sum(change.raised for change in self.severity_changes),
                "severity_lowered": sum(not change.raised for change in self.severity_changes),
            },
            "scan_complete": self.old.complete and self.new.complete,
            "warnings": self.warnings,
            "old": self.old.to_dict(),
            "new": self.new.to_dict(),
            "added_skills": [skill.to_dict() for skill in self.added_skills],
            "removed_skills": [skill.to_dict() for skill in self.removed_skills],
            "moved_skills": [{"old_path": old.path, "new_path": new.path} for old, new in self.moved_skills],
            "new_findings": [finding.to_dict() for finding in self.new_findings],
            "severity_changes": [change.to_dict() for change in self.severity_changes],
            "resolved_findings": [finding.to_dict() for finding in self.resolved_findings],
            "unchanged_findings": [finding.to_dict() for finding in self.unchanged_findings],
        }


# ---------------------------------------------------------------------------
# Reading a saved result
# ---------------------------------------------------------------------------


def load_scan(path: str | Path) -> SavedScan:
    """Read a file written by ``scan --format json`` or ``scan-all --format json``."""
    try:
        data = json.loads(Path(path).read_bytes())
    except OSError as e:
        raise ScanDiffError(f"cannot read {path}: {e.strerror or e}") from e
    except (ValueError, RecursionError) as e:
        raise ScanDiffError(f"{path} is not valid JSON: {e}") from e
    try:
        return _parse_scan(data, str(path))
    except ScanDiffError as e:
        raise ScanDiffError(f"{path} is not a usable scan result: {e}") from e


def _get(data: Any, key: str, kind: type[_T], where: str, default: _T | None = None) -> _T:
    """Return ``data[key]``, or fail when it is missing or has the wrong type."""
    value = data.get(key, default) if isinstance(data, dict) else None
    if not isinstance(value, kind):
        raise ScanDiffError(f"'{key}' is missing or has the wrong type in {where}")
    return value


def _parse_scan(data: Any, source: str) -> SavedScan:
    single = isinstance(data, dict) and "findings" in data
    if not isinstance(data, dict) or single == ("results" in data):
        raise ScanDiffError("expected the output of 'scan --format json' or 'scan-all --format json'")

    problems: list[tuple[str, str]] = []
    cross_skill: list[SavedFinding] = []
    entries = [data]
    skipped: list[Any] = []
    if not single:
        entries = _get(data, "results", list, "the report")
        skipped = _get(_get(data, "summary", dict, "the report"), "skills_skipped", list, "the summary", [])
        for finding in _get(data, "cross_skill_findings", list, "the report", []):
            cross_skill.append(_parse_finding(finding, ""))
    if not entries:
        raise ScanDiffError("it contains no skills")
    for entry in skipped:
        problems.append((_get(entry, "skill", str, "a skipped skill"), f"skipped: {entry.get('reason')}"))

    skills: list[SavedSkill] = []
    analyzers: set[str] = set()
    policies: set[tuple[str, str]] = set()
    failures: list[tuple[SavedSkill, str]] = []
    for entry in entries:
        skill, reasons = _parse_skill(entry)
        skills.append(skill)
        failures.extend((skill, reason) for reason in reasons)
        analyzers.update(str(name) for name in entry["analyzers_used"])
        metadata = entry.get("scan_metadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        policies.add((str(metadata.get("policy_name", "")), str(metadata.get("policy_fingerprint_sha256", ""))))
    if len({skill.parts for skill in skills}) != len(skills):
        raise ScanDiffError("it lists the same 'skill_path' more than once")

    _set_labels(skills)
    problems.extend((skill.label, reason) for skill, reason in failures)
    return SavedScan(
        source=source,
        single=single,
        skills=skills,
        cross_skill_findings=cross_skill,
        analyzers=analyzers - _NOT_ANALYZERS,
        policies=policies,
        complete=not skipped and all(skill.complete for skill in skills),
        problems=problems,
    )


def _parse_skill(entry: Any) -> tuple[SavedSkill, list[str]]:
    """Return the skill and the reasons why its scan is not complete."""
    name = _get(entry, "skill_name", str, "a skill")
    where = f"skill '{name}'"
    path = _get(entry, "skill_path", str, where)
    complete = _get(entry, "scan_complete", bool, where)
    _get(entry, "analyzers_used", list, where)

    reasons = []
    for failure in _get(entry, "analyzers_failed", list, where, []):
        analyzer = _get(failure, "analyzer", str, f"'analyzers_failed' of {where}")
        reasons.append(f"{analyzer} failed: {failure.get('error')}")
        # A malformed manifest is listed as skill_loader, but that skill was still scanned.
        complete = complete and analyzer == "skill_loader"
    if not complete and not reasons:
        reasons.append("the scan did not complete")

    skill = SavedSkill(name=name, path=path, complete=complete, findings=[])
    for data in _get(entry, "findings", list, where):
        finding = _parse_finding(data, path)
        finding.skill_name, finding.skill_path = name, path
        skill.findings.append(finding)
    return skill, reasons


def _parse_finding(data: Any, skill_path: str) -> SavedFinding:
    rule_id = _get(data, "rule_id", str, "a finding")
    where = f"finding '{rule_id}'"
    try:
        severity = Severity(_get(data, "severity", str, where))
        _SEVERITY_RANK[severity]
    except (ValueError, KeyError) as e:
        raise ScanDiffError(f"'severity' is missing or unknown in {where}") from e
    description = _get(data, "description", str, where)
    file_path = data.get("file_path") or ""
    if not isinstance(file_path, str):
        raise ScanDiffError(f"'file_path' has the wrong type in {where}")

    # Some analyzers report absolute paths. Two checkouts do not share those.
    root = skill_path.rstrip("/\\")

    def relative(text: str) -> str:
        return text.replace(f"{root}/", "").replace(f"{root}\\", "").replace(root, "") if root else text

    snippet = _LINE_NUMBER_RE.sub("line", relative(str(data.get("snippet") or "")))
    if snippet.strip() and data.get("analyzer") in _LLM_ANALYZERS:
        description = ""
    description = _NUMBER_RE.sub("#", relative(description))
    evidence = (" ".join(text.split()) for text in (snippet, description))
    return SavedFinding(data=data, severity=severity, key=(rule_id, relative(file_path), *evidence))


def _set_labels(skills: list[SavedSkill]) -> None:
    """Name each skill by its path below the folder that holds all of them."""
    shared = skills[0].parts[:-1]
    for skill in skills:
        while skill.parts[: len(shared)] != shared or len(skill.parts) == len(shared):
            shared = shared[:-1]
            if not shared:
                break
    for skill in skills:
        skill.label = "/".join(skill.parts[len(shared) :]) or skill.name
        for finding in skill.findings:
            finding.skill_label = skill.label


# ---------------------------------------------------------------------------
# Comparing
# ---------------------------------------------------------------------------


def diff_scans(old: SavedScan, new: SavedScan) -> ScanDiff:
    """Compare two saved scan results."""
    diff = ScanDiff(old=old, new=new)
    for old_skill, new_skill in _match_skills(diff):
        _compare_findings(
            old_skill.findings if old_skill else [],
            new_skill.findings if new_skill else [],
            diff,
        )
    _compare_findings(old.cross_skill_findings, new.cross_skill_findings, diff)
    _add_warnings(diff)

    # Sorted, so the output does not depend on the order of the folders on disk.
    for findings in (diff.new_findings, diff.resolved_findings, diff.unchanged_findings):
        findings.sort(key=_display_order)
    diff.severity_changes.sort(key=lambda change: (not change.raised, *_display_order(change.new)))
    diff.added_skills.sort(key=lambda skill: skill.label)
    diff.removed_skills.sort(key=lambda skill: skill.label)
    diff.moved_skills.sort(key=lambda pair: pair[1].label)
    return diff


def _display_order(finding: SavedFinding) -> tuple[Any, ...]:
    return (-_SEVERITY_RANK[finding.severity], finding.skill_label, finding.file_path, finding.line, finding.key)


def _match_skills(diff: ScanDiff) -> list[tuple[SavedSkill | None, SavedSkill | None]]:
    """Pair the skills of both scans, and record added, removed and moved ones."""
    old, new = diff.old, diff.new
    if old.single and new.single:
        # The caller named these two skills, so compare them whatever they are called.
        return [(old.skills[0], new.skills[0])]

    old_root, new_root = _checkout_roots(old.skills, new.skills)
    by_path = {_below(skill.parts, new_root): skill for skill in new.skills}
    pairs: list[tuple[SavedSkill | None, SavedSkill | None]] = []
    unmatched: list[SavedSkill] = []
    for skill in old.skills:
        match = by_path.pop(_below(skill.parts, old_root), None)
        if match:
            pairs.append((skill, match))
        else:
            unmatched.append(skill)

    # A skill whose folder moved keeps its name. Skip names that are not unique.
    old_names = Counter(skill.name for skill in unmatched)
    new_names = Counter(skill.name for skill in by_path.values())
    moved = {skill.name: skill for skill in by_path.values() if new_names[skill.name] == old_names[skill.name] == 1}
    for skill in unmatched:
        match = moved.get(skill.name)
        pairs.append((skill, match))
        if match:
            diff.moved_skills.append((skill, match))
        else:
            diff.removed_skills.append(skill)
    for skill in by_path.values():
        if skill.name not in moved:
            pairs.append((None, skill))
            diff.added_skills.append(skill)
    return pairs


def _checkout_roots(old: list[SavedSkill], new: list[SavedSkill]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Find the two folders that hold the same skills, such as two checkouts of a repository.

    The report does not say which folder was scanned. Each old skill votes for
    what is left of its path, and of the new path most like it, after removing
    the ending both share. Skills that did not move all vote for the same roots.
    """
    endings: dict[tuple[str, ...], list[tuple[str, ...]]] = defaultdict(list)
    for skill in new:
        for start in range(len(skill.parts)):
            endings[skill.parts[start:]].append(skill.parts[:start])
    votes: Counter[tuple[tuple[str, ...], tuple[str, ...]]] = Counter()
    for skill in old:
        for start in range(len(skill.parts)):
            if matches := endings.get(skill.parts[start:]):
                votes.update((skill.parts[:start], new_root) for new_root in matches)
                break
    if not votes:
        return (), ()
    return min(votes, key=lambda roots: (-votes[roots], len(roots[0]) + len(roots[1]), roots))


def _below(parts: tuple[str, ...], root: tuple[str, ...]) -> tuple[bool, tuple[str, ...]]:
    """Return the path below *root*, or the whole path when it is somewhere else."""
    inside = parts[: len(root)] == root
    return inside, parts[len(root) :] if inside else parts


def _compare_findings(old: list[SavedFinding], new: list[SavedFinding], diff: ScanDiff) -> None:
    """Sort the findings of one skill into new, resolved, unchanged and re-rated."""
    old_by_key: dict[tuple[str, ...], list[SavedFinding]] = defaultdict(list)
    new_by_key: dict[tuple[str, ...], list[SavedFinding]] = defaultdict(list)
    for finding in sorted(old, key=_display_order):
        old_by_key[finding.key].append(finding)
    for finding in sorted(new, key=_display_order):
        new_by_key[finding.key].append(finding)

    # Copies of one finding pair up one to one. The closest pairs go first, so that
    # the copy left over is most likely the one that was added or removed.
    passes: tuple[Callable[[SavedFinding], object], ...] = (
        lambda finding: (finding.severity, finding.line),
        lambda finding: finding.severity,
        lambda finding: None,
    )
    for key in dict.fromkeys([*old_by_key, *new_by_key]):
        old_left, new_left = old_by_key.get(key, []), new_by_key.get(key, [])
        for closeness in passes:
            waiting: dict[object, list[SavedFinding]] = defaultdict(list)
            for finding in old_left:
                waiting[closeness(finding)].append(finding)
            unpaired = []
            for finding in new_left:
                candidates = waiting[closeness(finding)]
                if not candidates:
                    unpaired.append(finding)
                    continue
                match = candidates.pop(0)
                if match.severity == finding.severity:
                    diff.unchanged_findings.append(finding)
                else:
                    diff.severity_changes.append(SeverityChange(match, finding))
            new_left = unpaired
            old_left = [finding for findings in waiting.values() for finding in findings]
        diff.new_findings.extend(new_left)
        diff.resolved_findings.extend(old_left)


def _add_warnings(diff: ScanDiff) -> None:
    """Say why a finding can appear or disappear without a change to the skill."""
    old, new = diff.old, diff.new
    warn = diff.warnings.append
    if not new.complete:
        warn("The NEW scan is incomplete. It may miss findings, and a resolved finding may not be fixed.")
    if not old.complete:
        warn("The OLD scan is incomplete. A new finding may have been there before.")
    if old.analyzers != new.analyzers:
        only_old = ", ".join(sorted(old.analyzers - new.analyzers)) or "none"
        only_new = ", ".join(sorted(new.analyzers - old.analyzers)) or "none"
        warn(
            f"The scans used different analyzers (only in OLD: {only_old}; only in NEW: {only_new}). "
            "A resolved finding may only mean that it was not checked."
        )
    if old.policies != new.policies:
        warn(
            f"The scans used different policy settings (OLD: {_policy_names(old)}; NEW: {_policy_names(new)}). "
            "A resolved finding may only mean that it was not reported."
        )
    elif any(not digest for _, digest in old.policies):
        warn("The results do not record which policy was used, so the policies could not be compared.")
    if old.single != new.single:
        warn("One result is from 'scan' and the other is from 'scan-all', so they cover different skills.")
    elif old.single and old.skills[0].name != new.skills[0].name:
        warn(f"The skill names differ (OLD: {old.skills[0].name}; NEW: {new.skills[0].name}).")
    if old.cross_skill_findings and not new.cross_skill_findings:
        warn("Only the OLD scan has cross-skill findings. Check that both scans used --check-overlap.")


def _policy_names(scan: SavedScan) -> str:
    return ", ".join(f"{name or 'unknown'} {digest[:12]}".strip() for name, digest in sorted(scan.policies))
