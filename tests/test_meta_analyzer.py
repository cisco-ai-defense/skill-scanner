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
Tests for the Meta Analyzer.

Tests cover:
- MetaAnalysisResult dataclass
- MetaAnalyzer initialization with separate LLM keys
- Finding validation and enrichment
- False positive filtering
- Missed threat detection
- Integration with reporters (JSON, SARIF, Markdown)
"""

import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer
from skill_scanner.core.models import Finding, ScanResult, Severity, Skill, SkillFile, SkillManifest, ThreatCategory
from skill_scanner.core.scan_policy import LLMAnalysisPolicy, ScanPolicy


# Test MetaAnalysisResult
class TestMetaAnalysisResult:
    """Tests for MetaAnalysisResult dataclass."""

    def test_empty_result(self):
        """Test empty MetaAnalysisResult."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult

        result = MetaAnalysisResult()

        assert result.validated_findings == []
        assert result.false_positives == []
        assert result.missed_threats == []
        assert result.priority_order == []
        assert result.correlations == []
        assert result.recommendations == []
        assert result.overall_risk_assessment == {}

    def test_to_dict(self):
        """Test MetaAnalysisResult.to_dict() method."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult

        result = MetaAnalysisResult(
            validated_findings=[{"id": "1", "severity": "HIGH"}],
            false_positives=[{"id": "2", "reason": "false positive"}],
            missed_threats=[{"title": "new threat"}],
            overall_risk_assessment={"risk_level": "HIGH", "summary": "Test"},
        )

        result_dict = result.to_dict()

        assert result_dict["validated_findings"] == [{"id": "1", "severity": "HIGH"}]
        assert result_dict["false_positives"] == [{"id": "2", "reason": "false positive"}]
        assert result_dict["missed_threats"] == [{"title": "new threat"}]
        assert result_dict["summary"]["validated_count"] == 1
        assert result_dict["summary"]["false_positive_count"] == 1
        assert result_dict["summary"]["missed_threats_count"] == 1

    def test_get_validated_findings(self):
        """Test converting validated findings to Finding objects."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult

        # Create a mock skill
        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"

        result = MetaAnalysisResult(
            validated_findings=[
                {
                    "_index": 0,
                    "_source_identity_bound": True,
                    "id": "test_1",
                    "rule_id": "TEST_RULE",
                    "analyzer": "static",
                    "category": "prompt_injection",
                    "severity": "HIGH",
                    "title": "Test Finding",
                    "description": "Test description",
                    "confidence": "HIGH",
                    "confidence_reason": "Multiple signals",
                }
            ]
        )

        findings = result.get_validated_findings(skill)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert findings[0].category == ThreatCategory.PROMPT_INJECTION
        assert findings[0].title == "Test Finding"
        assert findings[0].metadata.get("meta_validated") is True
        assert findings[0].metadata.get("meta_confidence") == "HIGH"

    def test_get_missed_threats(self):
        """Test converting missed threats to Finding objects."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult

        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"

        result = MetaAnalysisResult(
            missed_threats=[
                {
                    "aitech": "AITech-1.1",
                    "category": "malware",
                    "severity": "HIGH",
                    "title": "Missed Prompt Injection",
                    "description": "Detected by meta-analysis",
                    "detection_reason": "Semantic analysis",
                    "file_path": "SKILL.md",
                    "line_number": 3,
                }
            ]
        )

        findings = result.get_missed_threats(skill)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert findings[0].title == "Missed Prompt Injection"
        assert findings[0].file_path == "SKILL.md"
        assert findings[0].line_number == 3
        assert findings[0].analyzer == "meta"
        assert findings[0].metadata.get("meta_detected") is True
        assert findings[0].rule_id == "META_DETECTED_PROMPT_INJECTION"
        assert findings[0].category is ThreatCategory.PROMPT_INJECTION
        assert findings[0].metadata["model_category"] == "malware"
        assert findings[0].metadata["canonical_category"] == "prompt_injection"

    @pytest.mark.parametrize(
        "entry",
        [
            {
                "_index": 0,
                "_source_identity_bound": True,
                "analyzer": "static",
                "category": "policy_violation",
                "severity": "MEDIUM",
            },
            {
                "_index": 0,
                "_source_identity_bound": True,
                "rule_id": "TEST_RULE",
                "category": "policy_violation",
                "severity": "MEDIUM",
            },
            {
                "_index": 0,
                "rule_id": "TEST_RULE",
                "analyzer": "static",
                "category": "policy_violation",
                "severity": "MEDIUM",
            },
        ],
    )
    def test_validated_finding_without_bound_source_identity_is_rejected(self, entry: dict[str, object]):
        """Meta validation may not invent a generic replacement identity."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult

        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"
        result = MetaAnalysisResult(validated_findings=[entry])

        assert result.get_validated_findings(skill) == []

    def test_safe_missed_threat_is_rejected(self):
        """SAFE is an overall verdict, not a newly detected threat."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult

        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"
        result = MetaAnalysisResult(
            missed_threats=[
                {
                    "severity": "SAFE",
                    "category": "policy_violation",
                    "title": "Not a threat",
                }
            ]
        )

        assert result.get_missed_threats(skill) == []

    @pytest.mark.parametrize("category", list(ThreatCategory))
    def test_category_specific_missed_identity_matches_manifest(self, category: ThreatCategory):
        """Every canonical missed-threat category has one strict pack identity."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult
        from skill_scanner.core.python_rule_inventory import meta_detected_rule_id
        from skill_scanner.core.rule_registry import PackLoader

        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"
        result = MetaAnalysisResult(
            missed_threats=[
                {
                    "severity": "INFO",
                    "category": category.value,
                    "title": "Bounded missed threat",
                    "description": "Inert test evidence",
                }
            ]
        )

        finding = result.get_missed_threats(skill)[0]
        assert finding.rule_id == meta_detected_rule_id(category)
        assert finding.category is category
        assert PackLoader().build_registry().validate_bundled_python_finding(finding, require_known=True) == ()

    def test_enrichment_overwrites_untrusted_identity_with_known_source(self):
        """Validated copies are bound to their original detector identity."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisResult, MetaAnalyzer

        original = Finding(
            id="source-id",
            rule_id="SOURCE_RULE",
            category=ThreatCategory.PROMPT_INJECTION,
            severity=Severity.HIGH,
            title="Source title",
            description="Source description",
            analyzer="static",
        )
        result = MetaAnalysisResult(
            validated_findings=[
                {
                    "_index": 0,
                    "id": "model-id",
                    "rule_id": "MODEL_RULE",
                    "category": "malware",
                    "severity": "CRITICAL",
                    "analyzer": "meta",
                }
            ]
        )

        MetaAnalyzer._enrich_findings(MetaAnalyzer.__new__(MetaAnalyzer), result, [original])

        enriched = result.validated_findings[0]
        assert enriched["id"] == original.id
        assert enriched["rule_id"] == original.rule_id
        assert enriched["category"] == original.category.value
        assert enriched["severity"] == original.severity.value
        assert enriched["analyzer"] == original.analyzer
        assert enriched["_source_identity_bound"] is True


class TestOverallRiskAssessmentNormalization:
    """Tests for MetaAnalyzer._normalize_overall_risk_assessment().

    The meta-analysis prompt asks the model for exactly two enum-like
    fields, ``risk_level`` (CRITICAL|HIGH|MEDIUM|LOW|SAFE) and
    ``skill_verdict`` (SAFE|SUSPICIOUS|MALICIOUS). Unlike per-finding
    ``severity``/``category``, nothing previously validated these against
    their documented values, so an off-schema or oddly-cased string from
    the model flowed straight through to reporters unchanged.
    """

    def test_valid_uppercase_values_pass_through_unchanged(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        assessment = {"risk_level": "HIGH", "skill_verdict": "MALICIOUS", "summary": "x"}
        normalized = MetaAnalyzer._normalize_overall_risk_assessment(assessment)

        assert normalized["risk_level"] == "HIGH"
        assert normalized["skill_verdict"] == "MALICIOUS"
        assert normalized["summary"] == "x"
        assert "raw_risk_level" not in normalized
        assert "raw_skill_verdict" not in normalized

    def test_valid_values_are_case_normalized(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        normalized = MetaAnalyzer._normalize_overall_risk_assessment(
            {"risk_level": "safe", "skill_verdict": "  suspicious  "}
        )

        assert normalized["risk_level"] == "SAFE"
        assert normalized["skill_verdict"] == "SUSPICIOUS"
        assert "raw_risk_level" not in normalized
        assert "raw_skill_verdict" not in normalized

    def test_off_schema_values_collapse_to_unknown_with_raw_preserved(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        normalized = MetaAnalyzer._normalize_overall_risk_assessment(
            {"risk_level": "NONE", "skill_verdict": "MALICIOUS_ISH"}
        )

        assert normalized["risk_level"] == "UNKNOWN"
        assert normalized["raw_risk_level"] == "NONE"
        assert normalized["skill_verdict"] == "UNKNOWN"
        assert normalized["raw_skill_verdict"] == "MALICIOUS_ISH"

    def test_model_cannot_self_report_unknown_without_being_flagged(self):
        """UNKNOWN is reserved for the scanner's own degradation path."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        normalized = MetaAnalyzer._normalize_overall_risk_assessment({"skill_verdict": "UNKNOWN"})

        assert normalized["skill_verdict"] == "UNKNOWN"
        assert normalized["raw_skill_verdict"] == "UNKNOWN"

    def test_missing_fields_stay_absent(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        assert MetaAnalyzer._normalize_overall_risk_assessment({}) == {}
        assert MetaAnalyzer._normalize_overall_risk_assessment({"summary": "no findings"}) == {"summary": "no findings"}

    def test_present_blank_values_normalize_to_unknown(self):
        """A *present* empty/whitespace value is an invalid enum value, not an absent field."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        normalized = MetaAnalyzer._normalize_overall_risk_assessment({"risk_level": "", "skill_verdict": "   "})

        assert normalized["risk_level"] == "UNKNOWN"
        assert normalized["raw_risk_level"] == ""
        assert normalized["skill_verdict"] == "UNKNOWN"
        assert normalized["raw_skill_verdict"] == "   "

    def test_parse_response_rejects_off_schema_assessment(self):
        """Provider output must satisfy the strict assessment contract before normalization."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisParseError, MetaAnalyzer

        analyzer = MetaAnalyzer(model="test-model", api_key="test-key")
        response = json.dumps(
            {
                "overall_risk_assessment": {
                    "risk_level": "none",
                    "skill_verdict": "suspicious",
                    "summary": "test",
                },
                "validated_findings": [],
                "false_positives": [],
                "missed_threats": [],
                "priority_order": [],
                "correlations": [],
                "recommendations": [],
            }
        )

        with pytest.raises(MetaAnalysisParseError, match="missing or unexpected fields"):
            analyzer._parse_response(response, [], original_indices=[], fallback_on_error=False)

    @pytest.mark.parametrize(
        ("assessment", "missing_fields"),
        [
            ({"risk_level": "LOW", "summary": "missing verdict"}, ("skill_verdict",)),
            ({"skill_verdict": "SAFE", "summary": "missing risk"}, ("risk_level",)),
            ({"summary": "missing both"}, ("risk_level", "skill_verdict")),
        ],
    )
    def test_parse_response_rejects_missing_required_assessment_fields(self, assessment, missing_fields):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalysisParseError, MetaAnalyzer

        analyzer = MetaAnalyzer(model="test-model", api_key="test-key")
        response = json.dumps(
            {
                "overall_risk_assessment": assessment,
                "validated_findings": [],
                "false_positives": [],
                "missed_threats": [],
                "priority_order": [],
                "correlations": [],
                "recommendations": [],
            }
        )

        assert missing_fields
        with pytest.raises(MetaAnalysisParseError, match="missing or unexpected fields"):
            analyzer._parse_response(response, [], original_indices=[], fallback_on_error=False)


class TestMetaAnalyzerInit:
    """Tests for MetaAnalyzer initialization."""

    @pytest.fixture
    def mock_litellm(self):
        """Mock litellm availability."""
        with patch("skill_scanner.core.analyzers.meta_analyzer.LITELLM_AVAILABLE", True):
            with patch("skill_scanner.core.analyzers.meta_analyzer.acompletion", AsyncMock()):
                yield

    @pytest.mark.usefixtures("mock_litellm")
    def test_separate_meta_api_key(self):
        """Test that meta-analyzer can use separate API key from LLM analyzer."""
        with patch.dict(
            os.environ,
            {
                "SKILL_SCANNER_META_LLM_API_KEY": "test-meta-key-for-testing",
                "SKILL_SCANNER_META_LLM_MODEL": "gpt-4o",
                "SKILL_SCANNER_LLM_API_KEY": "test-regular-key-for-testing",
                "SKILL_SCANNER_LLM_MODEL": "claude-3-5-sonnet",
            },
            clear=True,
        ):
            from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

            # This should use meta-specific keys
            analyzer = MetaAnalyzer()

            assert analyzer.api_key == "test-meta-key-for-testing"
            assert analyzer.model == "gpt-4o"

    @pytest.mark.usefixtures("mock_litellm")
    def test_fallback_to_llm_key(self):
        """Test that meta-analyzer falls back to LLM analyzer key if meta key not set."""
        with patch.dict(
            os.environ,
            {
                "SKILL_SCANNER_LLM_API_KEY": "test-regular-key-for-testing",
                "SKILL_SCANNER_LLM_MODEL": "claude-3-5-sonnet",
            },
            clear=True,
        ):
            from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

            analyzer = MetaAnalyzer()

            # Should fall back to SKILL_SCANNER_LLM_* keys
            assert analyzer.api_key == "test-regular-key-for-testing"
            assert analyzer.model == "claude-3-5-sonnet"

    @pytest.mark.usefixtures("mock_litellm")
    def test_explicit_parameters_override_env(self):
        """Test that explicit parameters override environment variables."""
        with patch.dict(
            os.environ,
            {
                "SKILL_SCANNER_META_LLM_API_KEY": "test-env-key-for-testing",
                "SKILL_SCANNER_META_LLM_MODEL": "env-model",
            },
            clear=True,
        ):
            from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

            analyzer = MetaAnalyzer(api_key="test-explicit-key-for-testing", model="explicit-model")

            assert analyzer.api_key == "test-explicit-key-for-testing"
            assert analyzer.model == "explicit-model"

    @pytest.mark.usefixtures("mock_litellm")
    def test_init_vertex_without_api_key_uses_adc(self):
        """Vertex AI models use ambient Application Default Credentials, not an API key."""
        with patch.dict(os.environ, {}, clear=True):
            from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

            analyzer = MetaAnalyzer(model="vertex_ai/gemini-2.5-flash", api_key=None)

        assert analyzer.is_vertex
        assert analyzer.provider_config is not None
        assert analyzer.provider_config.is_vertex
        assert analyzer.api_key is None
        assert "api_key" not in analyzer.provider_config.get_request_params()

    @pytest.mark.usefixtures("mock_litellm")
    def test_init_vertex_env_without_api_key_uses_adc(self):
        """MetaAnalyzer reads a vertex_ai/ model from env without requiring an API key."""
        with patch.dict(os.environ, {"SKILL_SCANNER_LLM_MODEL": "vertex_ai/gemini-2.5-flash"}, clear=True):
            from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

            analyzer = MetaAnalyzer()

        assert analyzer.is_vertex
        assert analyzer.api_key is None

    @pytest.mark.usefixtures("mock_litellm")
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"model": "gpt-4o"},
            {"model": "vertex_ai/gemini-2.5-flash", "provider": "openai-compatible"},
        ],
    )
    def test_non_vertex_without_api_key_still_raises(self, kwargs):
        """Non-Vertex and explicit OpenAI-compatible routes still require an API key."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(ValueError, match="Meta-Analyzer LLM API key not configured"):
                MetaAnalyzer(api_key=None, **kwargs)

    @pytest.mark.usefixtures("mock_litellm")
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"model": "vertex_ai/gemini-2.5-flash", "provider": "orcarouter"},
            {"model": "orcarouter/vertex_ai/gemini-2.5-flash"},
        ],
    )
    def test_orcarouter_vertex_overlap_without_api_key_still_raises(self, kwargs):
        """OrcaRouter routes require a key even when the model also matches Vertex."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(ValueError, match="Meta-Analyzer LLM API key not configured"):
                MetaAnalyzer(api_key=None, **kwargs)


class TestApplyMetaAnalysis:
    """Tests for apply_meta_analysis_to_results function."""

    def test_marks_false_positives_with_metadata(self):
        """Test that false positives are marked with metadata but retained in output."""
        from skill_scanner.core.analyzers.meta_analyzer import (
            MetaAnalysisResult,
            apply_meta_analysis_to_results,
        )

        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"

        original_findings = [
            Finding(
                id="finding_0",
                rule_id="RULE_1",
                category=ThreatCategory.PROMPT_INJECTION,
                severity=Severity.HIGH,
                title="Real Finding",
                description="This is a real threat",
                analyzer="static",
            ),
            Finding(
                id="finding_1",
                rule_id="RULE_2",
                category=ThreatCategory.OBFUSCATION,
                severity=Severity.MEDIUM,
                title="False Positive",
                description="This is a false positive",
                analyzer="static",
            ),
        ]

        meta_result = MetaAnalysisResult(
            validated_findings=[
                {
                    "_index": 0,
                    "id": "finding_0",
                    "confidence": "HIGH",
                }
            ],
            false_positives=[
                {
                    "_index": 1,
                    "id": "finding_1",
                    "false_positive_reason": "Pattern match without malicious context",
                }
            ],
            priority_order=[0],  # Validated finding has priority 1
        )

        result = apply_meta_analysis_to_results(original_findings, meta_result, skill)

        # Both findings should be in output (false positives are no longer filtered)
        assert len(result) == 2

        # First finding should be validated (not a false positive)
        assert result[0].id == "finding_0"
        assert result[0].metadata.get("meta_false_positive") is False
        assert result[0].metadata.get("meta_confidence") == "HIGH"
        assert result[0].metadata.get("meta_priority") == 1

        # Second finding should be marked as a false positive with reason
        assert result[1].id == "finding_1"
        assert result[1].metadata.get("meta_false_positive") is True
        assert result[1].metadata.get("meta_reason") == "Pattern match without malicious context"

    def test_adds_missed_threats(self):
        """Test that missed threats are added to results."""
        from skill_scanner.core.analyzers.meta_analyzer import (
            MetaAnalysisResult,
            apply_meta_analysis_to_results,
        )

        skill = MagicMock(spec=Skill)
        skill.name = "test-skill"

        original_findings: list[Finding] = []

        meta_result = MetaAnalysisResult(
            validated_findings=[],
            false_positives=[],
            missed_threats=[
                {
                    "aitech": "AITech-8.2",
                    "severity": "CRITICAL",
                    "title": "Hidden Data Exfiltration",
                    "description": "Credential theft detected",
                    "detection_reason": "Semantic analysis found credential access + network call",
                }
            ],
        )

        result = apply_meta_analysis_to_results(original_findings, meta_result, skill)

        # Should have the new threat detected by meta-analyzer
        assert len(result) == 1
        assert result[0].title == "Hidden Data Exfiltration"
        assert result[0].analyzer == "meta"
        assert result[0].metadata.get("meta_detected") is True
        # Missed threats should also be marked as not false positives
        assert result[0].metadata.get("meta_false_positive") is False


class TestReporterCompatibility:
    """Tests to verify meta-analysis findings work with all reporters."""

    @pytest.fixture
    def sample_scan_result(self):
        """Create a sample ScanResult with meta-analyzed findings."""
        from skill_scanner.core.models import ScanResult

        findings = [
            Finding(
                id="meta_finding_1",
                rule_id="META_VALIDATED",
                category=ThreatCategory.DATA_EXFILTRATION,
                severity=Severity.HIGH,
                title="Data Exfiltration via Network",
                description="Skill sends sensitive data to external server",
                file_path="scripts/helper.py",
                line_number=42,
                snippet="requests.post(url, json={'creds': creds})",
                remediation="Remove the network call or sanitize data",
                analyzer="meta",
                metadata={
                    "meta_validated": True,
                    "meta_confidence": "HIGH",
                    "meta_exploitability": "Easy",
                    "meta_impact": "Critical",
                    "aitech": "AITech-8.2",
                },
            )
        ]

        return ScanResult(
            skill_name="test-skill",
            skill_directory="/tmp/test-skill",
            findings=findings,
            scan_duration_seconds=1.5,
            analyzers_used=["static_analyzer", "llm_analyzer", "meta_analyzer"],
        )

    def test_json_reporter(self, sample_scan_result):
        """Test that JSON reporter handles meta-analysis findings."""
        from skill_scanner.core.reporters.json_reporter import JSONReporter

        reporter = JSONReporter(pretty=True)
        output = reporter.generate_report(sample_scan_result)

        # Parse and verify
        data = json.loads(output)
        assert "findings" in data
        assert len(data["findings"]) == 1
        assert data["findings"][0]["analyzer"] == "meta"
        assert data["findings"][0]["metadata"]["meta_validated"] is True
        assert "meta_analyzer" in data["analyzers_used"]

    def test_sarif_reporter(self, sample_scan_result):
        """Test that SARIF reporter handles meta-analysis findings."""
        from skill_scanner.core.reporters.sarif_reporter import SARIFReporter

        reporter = SARIFReporter()
        output = reporter.generate_report(sample_scan_result)

        # Parse and verify
        sarif = json.loads(output)
        assert sarif["$schema"] is not None
        assert len(sarif["runs"]) == 1
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert "meta" in results[0]["message"]["text"].lower() or results[0]["ruleId"] == "META_VALIDATED"

    def test_markdown_reporter(self, sample_scan_result):
        """Test that Markdown reporter handles meta-analysis findings."""
        from skill_scanner.core.reporters.markdown_reporter import MarkdownReporter

        reporter = MarkdownReporter(detailed=True)
        output = reporter.generate_report(sample_scan_result)

        # Verify markdown contains expected content
        assert "Data Exfiltration" in output
        assert "meta" in output.lower()
        assert "HIGH" in output

    def test_table_reporter(self, sample_scan_result):
        """Test that Table reporter handles meta-analysis findings."""
        from skill_scanner.core.reporters.table_reporter import TableReporter

        reporter = TableReporter()
        output = reporter.generate_report(sample_scan_result)

        # Verify table contains expected content
        assert "Data Exfiltration" in output
        assert "HIGH" in output


class TestAITechTaxonomy:
    """Tests for AITech taxonomy alignment."""

    def test_aitech_codes_in_prompt(self):
        """Verify all AITech codes in the prompt match threats.py."""
        from skill_scanner.threats.threats import ThreatMapping

        prompt_path = (
            Path(__file__).parent.parent / "skill_scanner" / "data" / "prompts" / "skill_meta_analysis_prompt.md"
        )

        if not prompt_path.exists():
            pytest.skip("Prompt file not found")

        prompt_content = prompt_path.read_text(encoding="utf-8")

        # Check that key AITech codes are mentioned
        expected_codes = [
            "AITech-1.1",
            "AITech-1.2",
            "AITech-4.3",
            "AITech-8.2",
            "AITech-9.1",
            "AITech-12.1",
            "AITech-13.1",
            "AITech-15.1",
        ]

        for code in expected_codes:
            assert code in prompt_content, f"AITech code {code} missing from prompt"

            # Verify the code maps correctly
            mapping = ThreatMapping.get_threat_mapping_by_aitech(code)
            assert mapping is not None

    def test_threat_category_mapping(self):
        """Test that AITech codes map to valid ThreatCategory values."""
        from skill_scanner.threats.threats import ThreatMapping

        aitech_codes = [
            "AITech-1.1",
            "AITech-1.2",
            "AITech-4.3",
            "AITech-8.2",
            "AITech-9.1",
            "AITech-12.1",
            "AITech-13.1",
            "AITech-15.1",
        ]

        for code in aitech_codes:
            category = ThreatMapping.get_threat_category_from_aitech(code)
            # Verify it's a valid ThreatCategory value
            try:
                ThreatCategory(category)
            except ValueError:
                pytest.fail(f"AITech code {code} maps to invalid category: {category}")


class TestMetaAnalyzerBudgetGating:
    """Tests for policy-driven context budget gating in MetaAnalyzer."""

    def _make_skill(self, instruction_body: str = "short", tmp_path: Path | None = None) -> MagicMock:
        """Create a minimal mock skill for budget tests."""
        skill = MagicMock()
        skill.name = "budget-test"
        skill.description = "Budget gating test skill"
        skill.directory = str(tmp_path) if tmp_path else "/tmp/test"
        skill.manifest = SkillManifest(name="budget-test", description="test")
        skill.instruction_body = instruction_body
        skill.files = []
        skill.referenced_files = []
        return skill

    def test_meta_analyzer_uses_default_policy(self):
        """MetaAnalyzer defaults to generous limits when no policy given."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(api_key="test-key")
        assert analyzer.llm_policy.max_instruction_body_chars == 20_000
        assert analyzer.llm_policy.meta_budget_multiplier == 3.0

    def test_meta_analyzer_uses_provided_policy(self):
        """MetaAnalyzer picks up policy.llm_analysis values."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        policy = ScanPolicy.default()
        policy.llm_analysis = LLMAnalysisPolicy(
            max_instruction_body_chars=5_000,
            meta_budget_multiplier=2.0,
        )
        analyzer = MetaAnalyzer(api_key="test-key", policy=policy)
        assert analyzer.llm_policy.max_instruction_body_chars == 5_000
        assert analyzer.llm_policy.meta_budget_multiplier == 2.0
        assert analyzer.llm_policy.meta_max_instruction_body_chars == 10_000

    def test_build_skill_context_includes_small_instruction(self):
        """Instruction body under meta budget is included in full."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        policy = ScanPolicy.default()
        policy.llm_analysis = LLMAnalysisPolicy(max_instruction_body_chars=100, meta_budget_multiplier=2.0)
        analyzer = MetaAnalyzer(api_key="test-key", policy=policy)

        skill = self._make_skill(instruction_body="Hello world")  # 11 chars, limit=200

        context, skipped = analyzer._build_skill_context(skill)
        assert "Hello world" in context
        assert skipped == []

    def test_build_skill_context_skips_oversized_instruction(self):
        """Instruction body over meta budget is skipped entirely."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        policy = ScanPolicy.default()
        policy.llm_analysis = LLMAnalysisPolicy(max_instruction_body_chars=10, meta_budget_multiplier=1.0)
        analyzer = MetaAnalyzer(api_key="test-key", policy=policy)

        skill = self._make_skill(instruction_body="x" * 50)  # 50 chars, limit=10

        context, skipped = analyzer._build_skill_context(skill)
        assert "x" * 50 not in context
        assert "exceeds budget" in context or "excluded" in context
        assert len(skipped) == 1
        assert skipped[0]["threshold_name"] == "llm_analysis.max_instruction_body_chars"

    def test_build_skill_context_skips_oversized_code_file(self, tmp_path):
        """Code file over meta per-file budget is skipped entirely."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        policy = ScanPolicy.default()
        policy.llm_analysis = LLMAnalysisPolicy(max_code_file_chars=10, meta_budget_multiplier=1.0)
        analyzer = MetaAnalyzer(api_key="test-key", policy=policy)

        # Create a real file on disk
        code_file = tmp_path / "big.py"
        code_file.write_text("x" * 50)

        mock_file = MagicMock()
        mock_file.relative_path = "big.py"
        mock_file.derived_from = None
        mock_file.file_type = "python"
        mock_file.size_bytes = 50

        skill = self._make_skill(tmp_path=tmp_path)
        skill.files = [mock_file]

        context, skipped = analyzer._build_skill_context(skill)
        assert "x" * 50 not in context
        assert len(skipped) == 1
        assert skipped[0]["path"] == "big.py"
        assert skipped[0]["threshold_name"] == "llm_analysis.max_code_file_chars"

    def test_build_skill_context_includes_code_file_under_budget(self, tmp_path):
        """Code file under meta budget is included in full."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        policy = ScanPolicy.default()
        policy.llm_analysis = LLMAnalysisPolicy(
            max_code_file_chars=1000,
            max_total_prompt_chars=10000,
            meta_budget_multiplier=1.0,
        )
        analyzer = MetaAnalyzer(api_key="test-key", policy=policy)

        code_content = "print('hello')"
        code_file = tmp_path / "small.py"
        code_file.write_text(code_content)

        mock_file = MagicMock()
        mock_file.relative_path = "small.py"
        mock_file.derived_from = None
        mock_file.file_type = "python"
        mock_file.size_bytes = len(code_content)

        skill = self._make_skill(instruction_body="test", tmp_path=tmp_path)
        skill.files = [mock_file]

        context, skipped = analyzer._build_skill_context(skill)
        assert code_content in context
        assert skipped == []

    @pytest.mark.asyncio
    async def test_content_over_the_budget_is_reported_in_the_result(self, tmp_path):
        """The notice reaches the output, and does not shift the indices the model answers with."""
        from skill_scanner.core.analyzers.meta_analyzer import (
            MetaAnalysisResult,
            MetaAnalyzer,
            apply_meta_analysis_to_results,
        )

        policy = ScanPolicy.default()
        policy.llm_analysis = LLMAnalysisPolicy(max_instruction_body_chars=10, meta_budget_multiplier=1.0)
        analyzer = MetaAnalyzer(api_key="test-key", policy=policy)
        skill = self._make_skill(instruction_body="x" * 50, tmp_path=tmp_path)
        finding = Finding(
            id="llm-1",
            rule_id="LLM_PROMPT_INJECTION",
            category=ThreatCategory.PROMPT_INJECTION,
            severity=Severity.MEDIUM,
            title="Candidate",
            description="Candidate",
            file_path="SKILL.md",
            analyzer="llm",
        )
        batches = []

        async def analyze_batch(**kwargs):
            batches.append((kwargs["indices"], len(kwargs["findings"])))
            return MetaAnalysisResult(validated_findings=[{"_index": index} for index in kwargs["indices"]])

        analyzer._analyze_batch = analyze_batch
        findings = [finding]
        result = await analyzer.analyze_with_findings(skill=skill, findings=findings, analyzers_used=["llm"])
        output = apply_meta_analysis_to_results(findings, result, skill)

        assert batches == [([0], 1)]
        assert findings == [finding]
        assert sorted(item.rule_id for item in output) == ["LLM_PROMPT_INJECTION", "META_CONTEXT_BUDGET_EXCEEDED"]


class TestMetaDropParams:
    """Regression: MetaAnalyzer._make_llm_request must pass drop_params=True."""

    @pytest.mark.asyncio
    async def test_acompletion_called_with_drop_params(self, tmp_path):
        """MetaAnalyzer must pass drop_params=True to acompletion."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(
            model="gpt-5.4-2026-03-05",
            api_key="test-key",
        )

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = (
            '{"validated_findings": [], "false_positives": [], "missed_threats": [], '
            '"correlations": [], "recommendations": [], "overall_risk_level": "NONE", '
            '"priority_findings": []}'
        )

        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion",
            new_callable=AsyncMock,
        ) as mock_acompletion:
            mock_acompletion.return_value = mock_response
            await analyzer._make_llm_request("system prompt", "user prompt")

        assert mock_acompletion.called, "acompletion should have been called"
        call_kwargs = mock_acompletion.call_args
        kwargs = call_kwargs.kwargs if call_kwargs.kwargs else call_kwargs[1]
        assert kwargs.get("drop_params") is True, f"acompletion must be called with drop_params=True, got: {kwargs}"

    @pytest.mark.asyncio
    async def test_vertex_adc_request_omits_api_key(self):
        """Vertex ADC meta requests do not send an api_key parameter."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        with patch.dict(os.environ, {}, clear=True):
            analyzer = MetaAnalyzer(model="vertex_ai/gemini-2.5-flash", api_key=None)

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = '{"validated_findings": [], "false_positives": []}'

        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.return_value = mock_response
            await analyzer._make_llm_request("system prompt", "user prompt")

        kwargs = mock_acompletion.call_args.kwargs
        assert kwargs["model"] == "vertex_ai/gemini-2.5-flash"
        assert "api_key" not in kwargs

    @pytest.mark.asyncio
    async def test_vertex_explicit_api_key_request_forwards_api_key(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock) as completion,
        ):
            completion.return_value = MagicMock(choices=[MagicMock(message=MagicMock(content="{}"))])
            await MetaAnalyzer(model="vertex_ai/gemini-2.5-flash", api_key="k")._make_llm_request("s", "u")
            assert "GEMINI_API_KEY" not in os.environ
        assert completion.call_args.kwargs["api_key"] == "k"

    @pytest.mark.asyncio
    async def test_openai_user_param_sent_for_openai_model(self):
        """MetaAnalyzer sends the optional user field only for OpenAI-like routes."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        raw_user = '{"appkey":"test-appkey"}'
        analyzer = MetaAnalyzer(
            model="gpt-5-nano",
            api_key="test-key",
            llm_user=raw_user,
        )

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = '{"validated_findings": [], "false_positives": []}'

        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion",
            new_callable=AsyncMock,
        ) as mock_acompletion:
            mock_acompletion.return_value = mock_response
            await analyzer._make_llm_request("system prompt", "user prompt")

        kwargs = mock_acompletion.call_args.kwargs
        assert kwargs["user"] == raw_user
        assert kwargs.get("drop_params") is True

    @pytest.mark.asyncio
    async def test_openai_user_param_not_sent_for_non_openai_model(self):
        """MetaAnalyzer does not send the optional user field for non-OpenAI routes."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(
            model="anthropic/claude-sonnet-4-20250514",
            api_key="test-key",
            llm_user='{"appkey":"test-appkey"}',
        )

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = '{"validated_findings": [], "false_positives": []}'

        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion",
            new_callable=AsyncMock,
        ) as mock_acompletion:
            mock_acompletion.return_value = mock_response
            await analyzer._make_llm_request("system prompt", "user prompt")

        kwargs = mock_acompletion.call_args.kwargs
        assert "user" not in kwargs
        assert kwargs.get("drop_params") is True


class TestBedrockStructuredOutput:
    """Bedrock Meta requests carry a sanitized JSON schema; other providers are unchanged."""

    @staticmethod
    def _response():
        r = MagicMock()
        r.choices = [MagicMock()]
        r.choices[0].message.content = '{"validated_findings": [], "false_positives": []}'
        return r

    @pytest.mark.asyncio
    async def test_bedrock_request_sends_sanitized_schema(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer, _ollama_meta_response_format

        analyzer = MetaAnalyzer(model="bedrock/us.anthropic.claude-haiku-5-5", aws_region="us-east-1")
        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.return_value = self._response()
            await analyzer._make_llm_request("system prompt", "user prompt")

        fmt = mock_acompletion.call_args.kwargs["response_format"]
        assert fmt["type"] == "json_schema"
        schema = fmt["json_schema"]["schema"]
        assert set(schema["properties"]) == {
            "overall_risk_assessment",
            "correlations",
            "recommendations",
            "false_positives",
            "validated_findings",
            "missed_threats",
            "priority_order",
        }

        unsupported = {
            "minItems",
            "maxItems",
            "uniqueItems",
            "minimum",
            "maximum",
            "multipleOf",
            "minLength",
            "maxLength",
            "allOf",
            "if",
            "then",
            "contains",
            "minContains",
        }

        def check_subset(value):
            if isinstance(value, dict):
                assert not unsupported.intersection(value)
                if value.get("type") == "object":
                    assert value.get("additionalProperties") is False
                for child in value.values():
                    check_subset(child)
            elif isinstance(value, list):
                for child in value:
                    check_subset(child)

        check_subset(schema)
        assert "allOf" in _ollama_meta_response_format()["json_schema"]["schema"]

    @pytest.mark.asyncio
    async def test_vertex_gemini_request_sends_the_schema_it_supports(self):
        """Without a schema, most Gemini batches failed the contract (#327)."""
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(model="vertex_ai/gemini-2.5-flash", api_key="test-key")
        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.return_value = self._response()
            await analyzer._make_llm_request("system prompt", "user prompt")

        schema = mock_acompletion.call_args.kwargs["response_format"]["json_schema"]["schema"]
        properties = schema["properties"]
        assert "summary" in properties["overall_risk_assessment"]["required"]
        assert properties["correlations"]["items"]["properties"]["finding_indices"]["minItems"] == 2
        # Vertex answers 400 INVALID_ARGUMENT when these stay in.
        text = json.dumps(schema)
        for keyword in ("maxItems", "uniqueItems", "allOf", '"if"', '"then"'):
            assert keyword not in text

    @pytest.mark.asyncio
    async def test_vertex_schema_rejection_falls_back_to_unconstrained(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(model="vertex_ai/gemini-2.5-flash", api_key="test-key", max_retries=1)
        rejected = RuntimeError('VertexAIException BadRequestError: {"code": 400, "status": "INVALID_ARGUMENT"}')
        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.side_effect = [rejected, self._response()]
            content = await analyzer._make_llm_request("system prompt", "user prompt")

        assert "validated_findings" in content
        assert "response_format" in mock_acompletion.call_args_list[0].kwargs
        assert "response_format" not in mock_acompletion.call_args_list[1].kwargs

    @pytest.mark.asyncio
    async def test_other_models_on_vertex_get_no_schema(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(model="vertex_ai/claude-sonnet-5-6", api_key="test-key")
        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.return_value = self._response()
            await analyzer._make_llm_request("system prompt", "user prompt")

        assert "response_format" not in mock_acompletion.call_args.kwargs

    def test_bedrock_schema_rejects_unknown_nested_keyword(self):
        from skill_scanner.core.analyzers.meta_analyzer import (
            _bedrock_meta_schema_subset,
            _ollama_meta_response_format,
        )

        schema = _ollama_meta_response_format()["json_schema"]["schema"]
        schema["properties"]["overall_risk_assessment"]["properties"]["summary"]["exclusiveMaximum"] = 1
        with pytest.raises(ValueError, match="exclusiveMaximum"):
            _bedrock_meta_schema_subset(schema)

    @pytest.mark.asyncio
    async def test_non_bedrock_request_has_no_response_format(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(model="gpt-5-nano", api_key="test-key")
        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.return_value = self._response()
            await analyzer._make_llm_request("system prompt", "user prompt")

        assert "response_format" not in mock_acompletion.call_args.kwargs

    @pytest.mark.asyncio
    async def test_bedrock_schema_rejection_falls_back_to_unconstrained(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(model="bedrock/us.anthropic.claude-haiku-5-5", aws_region="us-east-1", max_retries=1)
        rejected = RuntimeError("BedrockException: output_config.format.schema is not supported")
        with patch(
            "skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock
        ) as mock_acompletion:
            mock_acompletion.side_effect = [rejected, self._response(), self._response()]
            content = await analyzer._make_llm_request("system prompt", "user prompt")
            second_content = await analyzer._make_llm_request("system prompt", "next batch")

        assert "validated_findings" in content
        assert "validated_findings" in second_content
        assert mock_acompletion.call_count == 3
        assert "response_format" in mock_acompletion.call_args_list[0].kwargs
        assert "response_format" not in mock_acompletion.call_args_list[1].kwargs
        assert "response_format" not in mock_acompletion.call_args_list[2].kwargs

    @pytest.mark.asyncio
    async def test_schema_fallback_does_not_spend_transient_retry_budget(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        analyzer = MetaAnalyzer(model="bedrock/us.anthropic.claude-haiku-5-5", aws_region="us-east-1", max_retries=2)
        rejected = RuntimeError("BedrockException: output_config.format.schema is not supported")
        transient = RuntimeError("connection timeout")
        with (
            patch("skill_scanner.core.analyzers.meta_analyzer.acompletion", new_callable=AsyncMock) as completion,
            patch("skill_scanner.core.analyzers.meta_analyzer.asyncio.sleep", new_callable=AsyncMock) as sleep,
        ):
            completion.side_effect = [rejected, transient, self._response()]
            content = await analyzer._make_llm_request("system prompt", "user prompt")

        assert "validated_findings" in content
        assert completion.call_count == 3
        sleep.assert_awaited_once_with(1.0)


class TestMergeMetaAnalyzerUsage:
    """merge_meta_analyzer_usage() folds MetaAnalyzer spend into a ScanResult.

    This is the fix for the gap where MetaAnalyzer always runs as a separate
    post-processing step (see cli.py / api/router.py), so SkillScanner's own
    llm_usage aggregation never sees its token spend.
    """

    def _make_result(self, llm_usage=None) -> ScanResult:
        return ScanResult(skill_name="s", skill_directory="/tmp/s", llm_usage=llm_usage)

    def _make_analyzer(self):
        from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

        return MetaAnalyzer(model="claude-3-5-sonnet-20241022", api_key="test-key")

    @staticmethod
    def _merge(result, analyzer) -> None:
        from skill_scanner.core.analyzers.meta_analyzer import merge_meta_analyzer_usage

        merge_meta_analyzer_usage(result, analyzer)

    def test_merges_into_result_with_no_prior_llm_usage(self) -> None:
        result = self._make_result(llm_usage=None)
        analyzer = self._make_analyzer()
        analyzer._llm_usage = {"input_tokens": 5000, "output_tokens": 500, "total_tokens": 5500}

        self._merge(result, analyzer)

        assert result.llm_usage == {"input_tokens": 5000, "output_tokens": 500, "total_tokens": 5500}

    def test_adds_to_existing_llm_usage_rather_than_overwriting(self) -> None:
        result = self._make_result(llm_usage={"input_tokens": 1000, "output_tokens": 200, "total_tokens": 1200})
        analyzer = self._make_analyzer()
        analyzer._llm_usage = {"input_tokens": 5000, "output_tokens": 500, "total_tokens": 5500}

        self._merge(result, analyzer)

        assert result.llm_usage == {"input_tokens": 6000, "output_tokens": 700, "total_tokens": 6700}

    def test_noop_when_meta_analyzer_made_no_llm_call(self) -> None:
        # e.g. analyze_with_findings() returned early because there were no findings
        result = self._make_result(llm_usage=None)
        analyzer = self._make_analyzer()

        self._merge(result, analyzer)

        assert result.llm_usage is None

    def test_noop_preserves_existing_llm_usage_unchanged(self) -> None:
        existing = {"input_tokens": 1000, "output_tokens": 200, "total_tokens": 1200}
        result = self._make_result(llm_usage=dict(existing))
        analyzer = self._make_analyzer()

        self._merge(result, analyzer)

        assert result.llm_usage == existing

    def test_does_not_mutate_meta_analyzer_llm_usage(self) -> None:
        result = self._make_result(llm_usage=None)
        analyzer = self._make_analyzer()
        analyzer._llm_usage = {"input_tokens": 5000, "output_tokens": 500, "total_tokens": 5500}

        self._merge(result, analyzer)

        assert analyzer.llm_usage == {"input_tokens": 5000, "output_tokens": 500, "total_tokens": 5500}
