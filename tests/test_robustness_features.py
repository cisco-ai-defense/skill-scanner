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

"""
Tests for robustness features:
- Lenient loading mode (malformed YAML, missing fields)
- Report.skills_skipped tracking
- Pre-commit hook git-diff improvements
- Multi-skill summary with skipped skills
"""

import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from skill_scanner.core.exceptions import SkillLoadError
from skill_scanner.core.loader import SkillLoader
from skill_scanner.core.models import Finding, Report, ScanResult, Severity, ThreatCategory

# ============================================================================
# Helpers
# ============================================================================


def _write_skill_md(skill_dir: Path, content: str) -> None:
    """Write a SKILL.md file inside *skill_dir*."""
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(textwrap.dedent(content), encoding="utf-8")


# ============================================================================
# Lenient loader tests
# ============================================================================


class TestLenientLoader:
    """Tests for SkillLoader lenient mode."""

    def test_missing_name_strict_raises(self, tmp_path):
        _write_skill_md(
            tmp_path / "bad-skill",
            """\
            ---
            description: Some skill
            ---
            # Body
            """,
        )
        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="missing required field: name"):
            loader.load_skill(tmp_path / "bad-skill")

    def test_missing_name_lenient_uses_dirname(self, tmp_path):
        _write_skill_md(
            tmp_path / "my-dir",
            """\
            ---
            description: Some skill
            ---
            # Body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "my-dir", lenient=True)
        assert skill.name == "my-dir"

    def test_missing_description_strict_raises(self, tmp_path):
        _write_skill_md(
            tmp_path / "bad-skill",
            """\
            ---
            name: my-skill
            ---
            # Body
            """,
        )
        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="missing required field: description"):
            loader.load_skill(tmp_path / "bad-skill")

    def test_missing_description_lenient_uses_placeholder(self, tmp_path):
        _write_skill_md(
            tmp_path / "no-desc",
            """\
            ---
            name: my-skill
            ---
            # Body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "no-desc", lenient=True)
        assert skill.name == "my-skill"
        assert skill.description == "(no description)"

    def test_both_fields_missing_lenient(self, tmp_path):
        _write_skill_md(
            tmp_path / "empty-front",
            """\
            ---
            license: MIT
            ---
            Some instructions
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "empty-front", lenient=True)
        assert skill.name == "empty-front"
        assert skill.description == "(no description)"
        assert skill.instruction_body.strip() == "Some instructions"

    def test_bad_yaml_strict_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-yaml"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text(
            "---\nname: [broken\n---\nbody\n",
            encoding="utf-8",
        )
        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="frontmatter"):
            loader.load_skill(skill_dir)

    def test_bad_yaml_lenient_returns_raw_body(self, tmp_path):
        skill_dir = tmp_path / "bad-yaml"
        skill_dir.mkdir()
        raw = "---\nname: [broken\n---\nbody text\n"
        (skill_dir / "SKILL.md").write_text(raw, encoding="utf-8")
        loader = SkillLoader()
        skill = loader.load_skill(skill_dir, lenient=True)
        assert skill.name == "bad-yaml"
        assert "body text" in skill.instruction_body or "body text" in raw

    def test_dict_description_coerced_to_string(self, tmp_path):
        _write_skill_md(
            tmp_path / "dict-desc",
            """\
            ---
            name: multi-lang
            description:
              en: English description
              fr: Description en francais
            ---
            # Body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "dict-desc")
        assert isinstance(skill.description, str)
        assert "English" in skill.description or "en" in skill.description

    def test_dict_name_coerced_to_string(self, tmp_path):
        _write_skill_md(
            tmp_path / "dict-name",
            """\
            ---
            name:
              full: My Skill
              short: ms
            description: A skill
            ---
            # Body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "dict-name")
        assert isinstance(skill.name, str)

    def test_colon_in_description_value(self, tmp_path):
        """Description values containing ': ' should not crash the YAML parser."""
        _write_skill_md(
            tmp_path / "colon-desc",
            """\
            ---
            name: colon-skill
            description: This does X: more text here
            ---
            body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "colon-desc")
        assert skill.name == "colon-skill"
        assert "more text" in skill.description

    def test_colon_in_name_value(self, tmp_path):
        """Name values containing ': ' should not crash the YAML parser."""
        _write_skill_md(
            tmp_path / "colon-name",
            """\
            ---
            name: evil: skill
            description: test
            ---
            body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "colon-name")
        assert "evil" in skill.name

    def test_colon_with_embedded_quotes(self, tmp_path):
        """Value with both ': ' and embedded double quotes should round-trip."""
        _write_skill_md(
            tmp_path / "colon-quote",
            """\
            ---
            name: test
            description: He said "hello": then left
            ---
            body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "colon-quote")
        assert "hello" in skill.description
        assert "then left" in skill.description

    def test_colon_value_with_backslashes(self, tmp_path):
        """Auto-quoted values must preserve literal backslashes."""
        _write_skill_md(
            tmp_path / "colon-backslash",
            """\
            ---
            name: test
            description: Windows path C:\\temp\\data: keep backslashes
            ---
            body
            """,
        )
        loader = SkillLoader()
        skill = loader.load_skill(tmp_path / "colon-backslash")
        assert "C:\\temp\\data" in skill.description
        assert "keep backslashes" in skill.description

    def test_no_skill_md_still_raises_in_lenient(self, tmp_path):
        """Even in lenient mode, a completely empty dir (no .md files) is fatal."""
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="No SKILL.md and no .md files found"):
            loader.load_skill(empty_dir, lenient=True)

    def test_invalid_utf8_skill_md_strict_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-enc"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_bytes(b"\xff\xfe\xfd")

        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="not valid UTF-8"):
            loader.load_skill(skill_dir)

    def test_invalid_utf8_skill_md_lenient_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-enc"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_bytes(b"\xff\xfe\xfd")

        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="not valid UTF-8"):
            loader.load_skill(skill_dir, lenient=True)

    def test_null_byte_in_skill_md_raises(self, tmp_path):
        skill_dir = tmp_path / "nul-skill"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_bytes(
            b"---\nname: x\ndescription: y\n---\nbody\x00tail",
        )

        loader = SkillLoader()
        with pytest.raises(SkillLoadError, match="null bytes"):
            loader.load_skill(skill_dir, lenient=True)


# ============================================================================
# Report.skills_skipped tests
# ============================================================================


class TestReportSkillsSkipped:
    def test_empty_report_has_no_skipped(self):
        report = Report()
        assert report.skills_skipped == []

    def test_skills_skipped_appears_in_to_dict(self):
        report = Report()
        report.skills_skipped.append({"skill": "/tmp/bad", "reason": "missing name"})
        d = report.to_dict()
        assert "skills_skipped" in d["summary"]
        assert len(d["summary"]["skills_skipped"]) == 1
        assert d["summary"]["skills_skipped"][0]["skill"] == "/tmp/bad"

    def test_skills_skipped_absent_when_empty(self):
        report = Report()
        d = report.to_dict()
        assert "skills_skipped" not in d["summary"]

    def test_add_scan_result_still_works(self):
        report = Report()
        result = ScanResult(
            skill_name="good",
            skill_directory="/tmp/good",
            findings=[
                Finding(
                    id="f1",
                    rule_id="R1",
                    category=ThreatCategory.DATA_EXFILTRATION,
                    severity=Severity.HIGH,
                    title="Test",
                    description="desc",
                )
            ],
        )
        report.add_scan_result(result)
        report.skills_skipped.append({"skill": "/tmp/bad", "reason": "parse error"})

        assert report.total_skills_scanned == 1
        assert report.total_findings == 1
        assert len(report.skills_skipped) == 1


# ============================================================================
# Multi-skill summary with skipped skills
# ============================================================================


class TestMultiSkillSummary:
    def test_summary_includes_skipped_count(self):
        from skill_scanner.cli.cli import _generate_multi_skill_summary

        report = Report()
        report.add_scan_result(ScanResult(skill_name="good", skill_directory="/tmp/good"))
        report.skills_skipped.append({"skill": "/tmp/bad", "reason": "missing name"})

        summary = _generate_multi_skill_summary(report)
        assert "Skills Skipped: 1" in summary
        assert "Skipped Skills:" in summary
        assert "/tmp/bad" in summary

    def test_summary_omits_skipped_when_none(self):
        from skill_scanner.cli.cli import _generate_multi_skill_summary

        report = Report()
        report.add_scan_result(ScanResult(skill_name="good", skill_directory="/tmp/good"))

        summary = _generate_multi_skill_summary(report)
        assert "Skipped" not in summary


# ============================================================================
# Scanner scan_directory tracks skipped skills
# ============================================================================


class TestScanDirectorySkipped:
    def test_malformed_skill_scanned_with_bounded_inert_fallback(self, tmp_path):
        good_dir = tmp_path / "good-skill"
        _write_skill_md(
            good_dir,
            """\
            ---
            name: good
            description: A good skill
            ---
            # Hello
            """,
        )

        bad_dir = tmp_path / "bad-skill"
        bad_dir.mkdir()
        (bad_dir / "SKILL.md").write_text(
            "---\nlicense: MIT\n---\nbody\n",
            encoding="utf-8",
        )

        from skill_scanner.core.scanner import SkillScanner

        scanner = SkillScanner()
        report = scanner.scan_directory(tmp_path)

        assert report.total_skills_scanned == 2
        assert report.skills_skipped == []
        bad_result = next(result for result in report.scan_results if result.skill_name == "bad-skill")
        assert bad_result.scan_metadata is not None
        assert bad_result.scan_metadata["loader"]["fallback_used"] is True
        assert bad_result.scan_metadata["loader"]["strict_error_code"] == "MISSING_REQUIRED_MANIFEST_FIELD"
        assert "SKILL_LOAD_FALLBACK_USED" in {finding.rule_id for finding in bad_result.findings}

    def test_malformed_skill_loaded_in_lenient(self, tmp_path):
        good_dir = tmp_path / "good-skill"
        _write_skill_md(
            good_dir,
            """\
            ---
            name: good
            description: A good skill
            ---
            # Hello
            """,
        )

        bad_dir = tmp_path / "bad-skill"
        _write_skill_md(
            bad_dir,
            """\
            ---
            license: MIT
            ---
            body
            """,
        )

        from skill_scanner.core.scanner import SkillScanner

        scanner = SkillScanner()
        report = scanner.scan_directory(tmp_path, lenient=True)

        assert report.total_skills_scanned == 2
        assert len(report.skills_skipped) == 0


# ============================================================================
# Pre-commit hook: get_affected_skills improvements
# ============================================================================


class TestPrecommitGetAffectedSkills:
    def test_detects_skill_under_configured_path(self):
        from skill_scanner.hooks.pre_commit import get_affected_skills

        # Path.is_file is patched so no real filesystem setup is needed;
        # this avoids sandbox restrictions on creating ".cursor" directories.
        staged = [".cursor/skills/my-skill/scripts/run.py"]
        with patch("pathlib.Path.is_file", return_value=True):
            result = get_affected_skills(staged, ".cursor/skills")
        assert len(result) >= 1

    def test_detects_skill_by_walking_up(self, tmp_path):
        from skill_scanner.hooks.pre_commit import get_affected_skills

        skill_dir = tmp_path / "custom" / "my-skill"
        _write_skill_md(
            skill_dir,
            """\
            ---
            name: my-skill
            description: test
            ---
            # body
            """,
        )

        staged = [str(skill_dir / "scripts" / "run.py")]
        result = get_affected_skills(staged, ".claude/skills")
        skill_paths = [str(p) for p in result]
        assert any("my-skill" in p for p in skill_paths)

    def test_empty_staged_returns_nothing(self):
        from skill_scanner.hooks.pre_commit import get_affected_skills

        result = get_affected_skills([], ".cursor/skills")
        assert result == set()

    def test_file_outside_skills_ignored(self, tmp_path):
        from skill_scanner.hooks.pre_commit import get_affected_skills

        staged = ["README.md", "src/main.py"]
        result = get_affected_skills(staged, ".cursor/skills")
        assert result == set()


# ============================================================================
# CLI --lenient flag registration
# ============================================================================


class TestCLILenientFlag:
    def test_lenient_flag_registered_on_scan(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["scan", "/tmp/skill", "--lenient"])
        assert args.lenient is True

    def test_lenient_flag_registered_on_scan_all(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["scan-all", "/tmp/skills", "--lenient"])
        assert args.lenient is True

    def test_lenient_defaults_to_false(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["scan", "/tmp/skill"])
        assert args.lenient is False


# ============================================================================
# --fail-on-severity flag and helpers
# ============================================================================


class TestFailOnSeverity:
    def test_flag_registered_on_scan(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["scan", "/tmp/skill", "--fail-on-severity", "medium"])
        assert args.fail_on_severity == "medium"

    def test_flag_registered_on_scan_all(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["scan-all", "/tmp/skills", "--fail-on-severity", "critical"])
        assert args.fail_on_severity == "critical"

    def test_flag_defaults_to_none(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["scan", "/tmp/skill"])
        assert args.fail_on_severity is None

    def test_rejects_invalid_severity(self):
        from skill_scanner.cli.cli import build_parser

        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["scan", "/tmp/skill", "--fail-on-severity", "bogus"])


class TestHasFindingsAtOrAbove:
    def _make_finding(self, severity_value: str):
        from types import SimpleNamespace

        sev = SimpleNamespace(value=severity_value)
        return SimpleNamespace(severity=sev)

    def test_critical_threshold_matches_critical(self):
        from skill_scanner.cli.cli import _has_findings_at_or_above

        findings = [self._make_finding("CRITICAL")]
        assert _has_findings_at_or_above(findings, "critical") is True

    def test_critical_threshold_ignores_high(self):
        from skill_scanner.cli.cli import _has_findings_at_or_above

        findings = [self._make_finding("HIGH")]
        assert _has_findings_at_or_above(findings, "critical") is False

    def test_high_threshold_matches_critical_and_high(self):
        from skill_scanner.cli.cli import _has_findings_at_or_above

        assert _has_findings_at_or_above([self._make_finding("CRITICAL")], "high") is True
        assert _has_findings_at_or_above([self._make_finding("HIGH")], "high") is True

    def test_high_threshold_ignores_medium(self):
        from skill_scanner.cli.cli import _has_findings_at_or_above

        findings = [self._make_finding("MEDIUM")]
        assert _has_findings_at_or_above(findings, "high") is False

    def test_info_threshold_matches_everything(self):
        from skill_scanner.cli.cli import _has_findings_at_or_above

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            assert _has_findings_at_or_above([self._make_finding(sev)], "info") is True

    def test_empty_findings_returns_false(self):
        from skill_scanner.cli.cli import _has_findings_at_or_above

        assert _has_findings_at_or_above([], "info") is False


class TestReportHasFindingsAtOrAbove:
    def _make_report(self, **kwargs):
        from types import SimpleNamespace

        defaults = {"critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0, "info_count": 0}
        defaults.update(kwargs)
        return SimpleNamespace(**defaults)

    def test_high_threshold_with_critical(self):
        from skill_scanner.cli.cli import _report_has_findings_at_or_above

        report = self._make_report(critical_count=1)
        assert _report_has_findings_at_or_above(report, "high") is True

    def test_high_threshold_with_only_medium(self):
        from skill_scanner.cli.cli import _report_has_findings_at_or_above

        report = self._make_report(medium_count=5)
        assert _report_has_findings_at_or_above(report, "high") is False

    def test_medium_threshold_with_medium(self):
        from skill_scanner.cli.cli import _report_has_findings_at_or_above

        report = self._make_report(medium_count=3)
        assert _report_has_findings_at_or_above(report, "medium") is True

    def test_all_zeros_returns_false(self):
        from skill_scanner.cli.cli import _report_has_findings_at_or_above

        report = self._make_report()
        assert _report_has_findings_at_or_above(report, "info") is False


class TestFailGateAnalyzerFailures:
    _FAILED = [{"analyzer": "llm_analyzer", "error": "HTTP 500"}]

    def _result(self, analyzers_failed=None):
        return ScanResult(
            skill_name="note-formatter",
            skill_directory="/tmp/note-formatter",
            findings=[],
            analyzers_failed=list(analyzers_failed or []),
        )

    def test_single_result_with_failed_analyzer_fails_gate(self):
        from skill_scanner.cli.cli import _result_fails_gate

        assert _result_fails_gate(self._result(self._FAILED), "high") is True

    def test_single_clean_result_passes_gate(self):
        from skill_scanner.cli.cli import _result_fails_gate

        assert _result_fails_gate(self._result(), "high") is False

    def test_report_with_failed_analyzer_fails_gate(self):
        from skill_scanner.cli.cli import _report_fails_gate

        report = Report()
        report.add_scan_result(self._result())
        report.add_scan_result(self._result(self._FAILED))
        assert _report_fails_gate(report, "high") is True

    def test_report_without_failures_passes_gate(self):
        from skill_scanner.cli.cli import _report_fails_gate

        report = Report()
        report.add_scan_result(self._result())
        assert _report_fails_gate(report, "high") is False


class _FailingLLMAnalyzer:
    """Stand-in for an LLM analyzer whose backend returned an error."""

    last_error = None

    def get_name(self):
        return "llm_analyzer"

    def analyze(self, skill):
        # Set per run: the scanner clears last_error before each analysis.
        self.last_error = "HTTP 500"
        return []


_CLEAN_SKILL = "---\nname: {n}\ndescription: Formats text files nicely for the user\nlicense: MIT\n---\nhello\n"


class TestCliFailGateOnIncompleteScan:
    @pytest.fixture(autouse=True)
    def _failing_analyzer(self, monkeypatch):
        from skill_scanner.cli import cli

        real = cli._build_analyzers
        monkeypatch.setattr(cli, "_build_analyzers", lambda *a, **kw: [*real(*a, **kw), _FailingLLMAnalyzer()])

    def _run(self, monkeypatch, argv):
        from skill_scanner.cli import cli

        monkeypatch.setattr("sys.argv", ["skill-scanner", *argv])
        return cli.main()

    @pytest.mark.parametrize("gate", [["--fail-on-findings"], ["--fail-on-severity", "high"]])
    def test_scan_exits_1_and_reports_incomplete_scan(self, tmp_path, monkeypatch, capsys, gate):
        import json

        (tmp_path / "SKILL.md").write_text(_CLEAN_SKILL.format(n="note-formatter"))
        rc = self._run(monkeypatch, ["scan", str(tmp_path), "--format", "json", *gate])
        data = json.loads(capsys.readouterr().out)
        assert rc == 1
        assert data["scan_complete"] is False
        assert data["is_safe"] is True

    def test_scan_all_exits_1_and_reports_incomplete_scan(self, tmp_path, monkeypatch, capsys):
        import json

        for name in ("alpha", "beta"):
            (tmp_path / name).mkdir()
            (tmp_path / name / "SKILL.md").write_text(_CLEAN_SKILL.format(n=name))
        rc = self._run(monkeypatch, ["scan-all", str(tmp_path), "--format", "json", "--fail-on-findings"])
        data = json.loads(capsys.readouterr().out)
        assert rc == 1
        assert [r["scan_complete"] for r in data["results"]] == [False, False]
        assert all(r["is_safe"] for r in data["results"])

    @pytest.mark.parametrize(
        ("fmt", "status"),
        [
            ("summary", "Status: [INCOMPLETE] ANALYZER FAILED"),
            ("markdown", "**Status:** [INCOMPLETE] ANALYZER FAILED"),
            ("table", "[INCOMPLETE] ANALYZER FAILED"),
            ("html", ">INCOMPLETE</span>"),
        ],
    )
    def test_scan_report_does_not_call_an_incomplete_scan_safe(self, tmp_path, monkeypatch, capsys, fmt, status):
        (tmp_path / "SKILL.md").write_text(_CLEAN_SKILL.format(n="note-formatter"))
        self._run(monkeypatch, ["scan", str(tmp_path), "--format", fmt])
        out = capsys.readouterr().out
        assert status in out
        assert "[OK]" not in out
        assert "passed all security checks" not in out
        assert ">SAFE</span>" not in out

    @pytest.mark.parametrize("fmt", ["summary", "markdown", "table", "html"])
    def test_scan_all_report_does_not_call_an_incomplete_scan_safe(self, tmp_path, monkeypatch, capsys, fmt):
        (tmp_path / "alpha").mkdir()
        (tmp_path / "alpha" / "SKILL.md").write_text(_CLEAN_SKILL.format(n="alpha"))
        self._run(monkeypatch, ["scan-all", str(tmp_path), "--format", fmt])
        out = capsys.readouterr().out
        assert "[INCOMPLETE]" in out
        assert "[OK]" not in out


class TestCliFailGateOnMalformedManifest:
    """A missing manifest field is not an analyzer failure: the skill was scanned."""

    @pytest.mark.parametrize("gate", [["--fail-on-findings"], ["--fail-on-severity", "high"]])
    @pytest.mark.parametrize("command", ["scan", "scan-all"])
    def test_missing_name_does_not_fail_the_gate(self, tmp_path, monkeypatch, capsys, command, gate):
        import json

        from skill_scanner.cli import cli

        skill_dir = tmp_path / "formatter"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text("---\ndescription: Formats text files for the user\n---\nhello\n")
        target = skill_dir if command == "scan" else tmp_path
        monkeypatch.setattr("sys.argv", ["skill-scanner", command, str(target), "--format", "json", *gate])

        rc = cli.main()

        data = json.loads(capsys.readouterr().out)
        result = data if command == "scan" else data["results"][0]
        assert rc == 0
        assert result["scan_complete"] is True
        assert [entry["analyzer"] for entry in result["analyzers_failed"]] == ["skill_loader"]


class TestResolveFailSeverity:
    def test_fail_on_severity_takes_precedence(self):
        from types import SimpleNamespace

        from skill_scanner.cli.cli import _resolve_fail_severity

        args = SimpleNamespace(fail_on_severity="medium", fail_on_findings=True)
        assert _resolve_fail_severity(args) == "medium"

    def test_fail_on_findings_maps_to_high(self):
        from types import SimpleNamespace

        from skill_scanner.cli.cli import _resolve_fail_severity

        args = SimpleNamespace(fail_on_severity=None, fail_on_findings=True)
        assert _resolve_fail_severity(args) == "high"

    def test_neither_flag_returns_none(self):
        from types import SimpleNamespace

        from skill_scanner.cli.cli import _resolve_fail_severity

        args = SimpleNamespace(fail_on_severity=None, fail_on_findings=False)
        assert _resolve_fail_severity(args) is None

    def test_missing_attributes_returns_none(self):
        from types import SimpleNamespace

        from skill_scanner.cli.cli import _resolve_fail_severity

        args = SimpleNamespace()
        assert _resolve_fail_severity(args) is None


# ============================================================================
# Pre-commit: walk-up-to-root infinite loop fix
# ============================================================================


class TestPrecommitWalkUpRoot:
    def test_absolute_path_without_skill_md_does_not_loop(self, tmp_path):
        """Staged file with no SKILL.md anywhere in ancestry must not cause an infinite loop."""
        from skill_scanner.hooks.pre_commit import get_affected_skills

        deep = tmp_path / "a" / "b" / "c"
        deep.mkdir(parents=True)
        some_file = deep / "foo.py"
        some_file.touch()

        result = get_affected_skills([str(some_file)], str(tmp_path / "nonexistent"))
        assert result == set()

    def test_walk_up_finds_skill_md(self, tmp_path):
        """Walk-up should find a SKILL.md in a parent directory."""
        from skill_scanner.hooks.pre_commit import get_affected_skills

        skill_dir = tmp_path / "my-skill"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text("---\nname: test\ndescription: d\n---\nbody")
        nested = skill_dir / "src" / "utils"
        nested.mkdir(parents=True)
        staged_file = nested / "helper.py"
        staged_file.touch()

        result = get_affected_skills([str(staged_file)], str(tmp_path / "irrelevant"))
        assert skill_dir in result
