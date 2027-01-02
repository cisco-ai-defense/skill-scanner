# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""An analyzer that crashes never makes a skill look clean, and never takes other findings with it."""

from __future__ import annotations

import inspect
import json
import threading
from pathlib import Path

import pytest

from skill_scanner.cli import cli
from skill_scanner.core.analyzers import adjudicator as adjudicator_module
from skill_scanner.core.analyzers.adjudicator import AdjudicationResult
from skill_scanner.core.analyzers.base import BaseAnalyzer
from skill_scanner.core.analyzers.pipeline_analyzer import PipelineAnalyzer
from skill_scanner.core.cel import CelGoRuntime, CelMode, CelRollout, CelRule
from skill_scanner.core.cel.runtime import CelRuntimeUnavailable
from skill_scanner.core.models import Finding, Severity, ThreatCategory
from skill_scanner.core.scan_policy import ScanPolicy
from skill_scanner.core.scanner import SkillScanner

_SKILL = "---\nname: {name}\ndescription: Formats notes for the team every week.\nlicense: MIT\n---\n\nFormat notes.\n"


def _skill(root: Path, name: str = "notes") -> Path:
    (root / name).mkdir(parents=True)
    (root / name / "SKILL.md").write_text(_SKILL.format(name=name))
    return root / name


class _Reports(BaseAnalyzer):
    """Reports one finding per skill."""

    def __init__(self, name: str = "static_analyzer", rule_id: str = "CEL_RULE") -> None:
        super().__init__(name)
        self.rule_id = rule_id

    def analyze(self, skill):
        return [
            Finding(
                id="one",
                rule_id=self.rule_id,
                category=ThreatCategory.COMMAND_INJECTION,
                severity=Severity.MEDIUM,
                title="Candidate",
                description="Candidate",
                file_path="SKILL.md",
                line_number=7,
                analyzer="static",
                metadata={"semantic_facts": {"evidence_kind": "pattern_match", "context_kind": "documentation"}},
            )
        ]


class _Crashes(BaseAnalyzer):
    def __init__(self, name: str = "broken_analyzer") -> None:
        super().__init__(name)

    def analyze(self, skill):
        raise RuntimeError("boom")


@pytest.mark.parametrize("name", ["broken_analyzer", "llm_analyzer"])
def test_a_crash_keeps_the_other_findings_and_makes_the_skill_unsafe(tmp_path: Path, name: str) -> None:
    with SkillScanner(analyzers=[_Reports(), _Crashes(name)]) as scanner:
        report = scanner.scan_directory(_skill(tmp_path).parent)

    (result,) = report.scan_results
    severities = {finding.rule_id: finding.severity for finding in result.findings}
    assert severities["CEL_RULE"] is Severity.MEDIUM
    assert severities["SKILL_SCAN_FAILED"] is Severity.HIGH
    assert (result.is_safe, result.scan_complete) == (False, False)
    assert result.analyzers_failed == [{"analyzer": name, "error": "RuntimeError: boom"}]
    assert (report.total_skills_scanned, report.safe_count) == (1, 0)


def test_the_adjudicator_cannot_play_down_a_crash(tmp_path: Path, monkeypatch) -> None:
    def adjudicate(self, findings, skill):
        for finding in findings:
            finding.severity = Severity.INFO

    monkeypatch.setattr(adjudicator_module.Adjudicator, "is_available", lambda self: True)
    monkeypatch.setattr(adjudicator_module.Adjudicator, "adjudicate", adjudicate)
    policy = ScanPolicy.default()
    policy.adjudicator.enabled = True

    with SkillScanner(analyzers=[_Reports(), _Crashes()], policy=policy) as scanner:
        result = scanner.scan_skill(_skill(tmp_path))

    severities = {finding.rule_id: finding.severity for finding in result.findings}
    assert severities["CEL_RULE"] is Severity.INFO
    assert severities["SKILL_SCAN_FAILED"] is Severity.HIGH
    assert not result.is_safe


def _cli(monkeypatch, capsys, *args: str) -> tuple[int, dict]:
    monkeypatch.setattr("sys.argv", ["skill-scanner", *args, "--format", "json"])
    exit_code = cli.main()
    return exit_code, json.loads(capsys.readouterr().out)


def test_scan_command_fails_after_a_crash_without_a_gate_flag(tmp_path: Path, monkeypatch, capsys) -> None:
    skill_dir = _skill(tmp_path)
    assert _cli(monkeypatch, capsys, "scan", str(skill_dir))[0] == 0

    def crash(self, skill):
        raise RuntimeError("boom")

    monkeypatch.setattr(PipelineAnalyzer, "analyze", crash)
    exit_code, result = _cli(monkeypatch, capsys, "scan", str(skill_dir))

    assert exit_code == 1
    assert "SKILL_SCAN_FAILED" in {finding["rule_id"] for finding in result["findings"]}


@pytest.mark.parametrize("crash", [False, True], ids=["finished", "crashed"])
def test_a_crash_cannot_make_cel_suppress_a_finding(tmp_path: Path, crash: bool) -> None:
    policy = ScanPolicy.default()
    policy.cel.mode = CelMode.ENFORCE
    rule = CelRule("CEL_RULE", "f.candidate.context_kind == 'code'", rollout=CelRollout.ENFORCE)
    try:
        CelGoRuntime([rule])
    except CelRuntimeUnavailable:
        pytest.skip("the cel-go helper is not built")
    analyzers = [_Reports(), *([_Crashes()] if crash else [])]

    with SkillScanner(analyzers=analyzers, policy=policy, cel_rules=[rule]) as scanner:
        result = scanner.scan_skill(_skill(tmp_path))

    kept = [finding for finding in result.findings if finding.rule_id == "CEL_RULE"]
    assert bool(kept) is crash
    if crash:
        assert kept[0].metadata["cel"]["reason"] == "ANALYZER_FAILED"


def test_scans_at_the_same_time_keep_their_own_adjudicator_audit(tmp_path: Path, monkeypatch) -> None:
    both_started = threading.Barrier(2, timeout=30)

    def adjudicate(self, findings, skill):
        both_started.wait()
        self.audit.append(AdjudicationResult(skill.name, "false_positive", 0.9, "reason", None))
        both_started.wait()

    monkeypatch.setattr(adjudicator_module.Adjudicator, "is_available", lambda self: True)
    monkeypatch.setattr(adjudicator_module.Adjudicator, "adjudicate", adjudicate)
    policy = ScanPolicy.default()
    policy.adjudicator.enabled = True
    audits: dict[str, list[str]] = {}

    with SkillScanner(analyzers=[_Reports()], policy=policy) as scanner:

        def scan(name: str) -> None:
            result = scanner.scan_skill(tmp_path / name)
            audits[name] = [entry["rule_id"] for entry in result.scan_metadata["adjudicator"]["audit"]]

        for name in ("one", "two"):
            _skill(tmp_path, name)
        threads = [threading.Thread(target=scan, args=(name,)) for name in ("one", "two")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    assert audits == {"one": ["one"], "two": ["two"]}


def test_directory_scans_have_no_thread_option() -> None:
    """Analyzers keep their last error on themselves, so one scanner must not scan two skills at once."""
    assert "max_workers" not in inspect.signature(SkillScanner.scan_directory).parameters
