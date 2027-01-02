# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""A scan that an analyzer could not finish is reported as incomplete everywhere."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from skill_scanner.cli import cli
from skill_scanner.core.analyzers.aidefense_analyzer import AIDefenseAnalyzer
from skill_scanner.core.analyzers.base import BaseAnalyzer
from skill_scanner.core.analyzers.virustotal_analyzer import VirusTotalAnalyzer
from skill_scanner.core.loader import SkillLoader
from skill_scanner.core.models import ScanResult
from skill_scanner.core.reporters.html_reporter import HTMLReporter
from skill_scanner.core.scan_policy import ScanPolicy
from skill_scanner.core.scanner import SkillScanner
from skill_scanner.hooks import pre_commit

_SKILL = "---\nname: notes\ndescription: Formats notes.\nlicense: MIT\n---\n\nFormat notes.\n"


class _Unavailable(BaseAnalyzer):
    def __init__(self) -> None:
        super().__init__(name="remote_check")

    def analyze(self, skill):
        self.last_error = "HTTP 503"
        return []


def _meta_reply() -> MagicMock:
    reply = {"validated_findings": [], "false_positives": [], "correlations": [], "missed_threats": []}
    response = MagicMock()
    response.choices = [MagicMock(finish_reason="stop")]
    response.choices[0].message.content = json.dumps({**reply, "recommendations": []})
    response.usage = MagicMock(prompt_tokens=1, completion_tokens=1, total_tokens=2)
    return response


def test_meta_analysis_reads_a_skill_whose_manifest_was_recovered(tmp_path, monkeypatch, capsys):
    """A missing manifest field does not fail the gate, so reloading the skill must not either."""
    monkeypatch.setenv("SKILL_SCANNER_LLM_API_KEY", "test-key")
    monkeypatch.setenv("SKILL_SCANNER_LLM_MODEL", "claude-3-5-sonnet-20241022")
    (tmp_path / "SKILL.md").write_text("---\ndescription: Formats notes.\n---\n\nFormat notes.\n")
    argv = [
        "skill-scanner",
        "scan",
        str(tmp_path),
        "--enable-meta",
        "--format",
        "json",
        "--fail-on-severity",
        "critical",
    ]
    monkeypatch.setattr("sys.argv", argv)

    with patch("skill_scanner.core.analyzers.meta_analyzer.acompletion", AsyncMock(return_value=_meta_reply())):
        exit_code = cli.main()

    data = json.loads(capsys.readouterr().out)
    assert "meta_analyzer" in data["analyzers_used"], data
    assert "meta_analyzer" not in {entry["analyzer"] for entry in data.get("analyzers_failed", [])}
    assert (data["scan_complete"], exit_code) == (True, 0)


@pytest.mark.parametrize("files", [{}, {"run.py": "print(1)\n"}])
def test_ai_defense_reply_without_a_verdict_makes_the_scan_incomplete(tmp_path, files):
    (tmp_path / "SKILL.md").write_text(_SKILL)
    for name, content in files.items():
        (tmp_path / name).write_text(content)
    response = MagicMock(status_code=200)
    response.json.return_value = {}

    with patch("httpx.AsyncClient.post", AsyncMock(return_value=response)):
        result = SkillScanner(analyzers=[AIDefenseAnalyzer(api_key="test-key")]).scan_skill(tmp_path)

    assert not result.scan_complete
    (failure,) = result.failed_analyzers
    assert all(name in failure["error"] for name in ("SKILL.md", *files))


@pytest.mark.parametrize("upload", [None, {"malicious": 0, "total_engines": 0}])
@pytest.mark.parametrize("lookup_error", [None, "VirusTotal API returned HTTP 500; file was not checked"])
def test_virustotal_upload_without_a_verdict_is_an_error(tmp_path, monkeypatch, upload, lookup_error):
    (tmp_path / "SKILL.md").write_text(_SKILL)
    (tmp_path / "tool.bin").write_bytes(b"\x00\x01")
    analyzer = VirusTotalAnalyzer(api_key="test-key", upload_files=True)

    def lookup(_hash):
        if lookup_error:
            analyzer._note_error(lookup_error)
        return None, False

    monkeypatch.setattr(analyzer, "_query_virustotal", lookup)
    monkeypatch.setattr(analyzer, "_upload_and_scan", lambda *_args: upload)
    analyzer.analyze(SkillLoader().load_skill(tmp_path))

    assert analyzer.last_error == (lookup_error or "tool.bin: VirusTotal returned no verdict for the upload")
    assert analyzer.validated_binary_files == []


def test_skill_that_was_never_read_is_incomplete(tmp_path):
    (tmp_path / "big").mkdir()
    (tmp_path / "big" / "SKILL.md").write_text(_SKILL + "x" * 2_000)
    (tmp_path / "binary").mkdir()
    (tmp_path / "binary" / "SKILL.md").write_bytes(b"\xff\xfe\x00\x01")
    policy = ScanPolicy.default()
    policy.file_limits.max_loader_file_size_bytes = 1_000

    report = SkillScanner(policy=policy).scan_directory(tmp_path)

    # Directories are listed in the order of the file system.
    assert sorted((result.skill_name, result.scan_complete) for result in report.scan_results) == [
        ("big", False),
        ("binary", False),
    ]
    assert {entry["analyzer"] for result in report.scan_results for entry in result.failed_analyzers} == {
        "skill_loader"
    }


def test_html_report_shows_an_incomplete_scan_next_to_a_meta_verdict():
    result = ScanResult(
        skill_name="notes",
        skill_directory="/skills/notes",
        analyzers_failed=[{"analyzer": "virustotal_analyzer", "error": "HTTP 500"}],
        scan_metadata={"meta_risk_assessment": {"skill_verdict": "SUSPICIOUS", "risk_level": "MEDIUM"}},
    )

    html = HTMLReporter().generate_report(result)

    assert "Scan incomplete" in html and "virustotal_analyzer" in html and "SUSPICIOUS" in html
    result.analyzers_failed.clear()
    assert "Scan incomplete" not in HTMLReporter().generate_report(result)


def test_pre_commit_hook_blocks_an_incomplete_scan(tmp_path: Path, monkeypatch, capsys):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    skill_dir = tmp_path / ".claude" / "skills" / "notes"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(_SKILL)
    monkeypatch.chdir(tmp_path)

    with patch("skill_scanner.core.analyzer_factory.build_analyzers", return_value=[_Unavailable()]):
        exit_code = pre_commit.main(["--scan-all"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "remote_check failed: HTTP 503" in captured.err
    assert "No issues found" not in captured.out


def test_batch_scan_does_not_pretend_that_meta_analysis_ran(tmp_path: Path, monkeypatch) -> None:
    pytest.importorskip("fastapi")
    from skill_scanner.api import router

    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "SKILL.md").write_text(_SKILL)
    monkeypatch.setattr(router, "_ALLOWED_ROOTS", [tmp_path.resolve()])
    monkeypatch.setattr(router, "META_AVAILABLE", False)
    monkeypatch.setattr(router, "MetaAnalyzer", None)
    monkeypatch.setattr(router, "apply_meta_analysis_to_results", None)

    request = router.BatchScanRequest(skills_directory=str(tmp_path), enable_meta=True)
    router._run_batch_scan("meta-unavailable", request)

    outcome = router.scan_results_cache.get("meta-unavailable")
    assert outcome["status"] == "error"
    assert "litellm" in outcome["error"]


def test_api_response_reports_the_failed_analyzer(tmp_path, monkeypatch):
    testclient = pytest.importorskip("fastapi.testclient")
    from skill_scanner.api import router
    from skill_scanner.api.api import app

    (tmp_path / "SKILL.md").write_text(_SKILL)
    monkeypatch.setattr(router, "_ALLOWED_ROOTS", [tmp_path.resolve()])
    monkeypatch.setattr(router, "_build_analyzers", lambda *_args, **_kwargs: [_Unavailable()])

    response = testclient.TestClient(app).post("/scan", json={"skill_directory": str(tmp_path)})

    assert response.status_code == 200, response.text
    data = response.json()
    assert (data["is_safe"], data["scan_complete"]) == (True, False)
    assert data["analyzers_failed"] == [{"analyzer": "remote_check", "error": "HTTP 503"}]


@pytest.mark.parametrize(
    ("option", "analyzer", "variable"),
    [
        ("--use-virustotal", "virustotal_analyzer", "VIRUSTOTAL_API_KEY"),
        ("--use-aidefense", "aidefense_analyzer", "AI_DEFENSE_API_KEY"),
    ],
)
def test_requested_analyzer_without_a_key_fails_the_gate(tmp_path, monkeypatch, capsys, option, analyzer, variable):
    monkeypatch.delenv(variable, raising=False)
    (tmp_path / "SKILL.md").write_text(_SKILL)
    for arguments, exit_code in (([], 0), (["--fail-on-findings"], 1)):
        monkeypatch.setattr(
            "sys.argv", ["skill-scanner", "scan", str(tmp_path), option, "--format", "json", *arguments]
        )

        assert cli.main() == exit_code
        data = json.loads(capsys.readouterr().out)
        assert data["scan_complete"] is False
        assert data["analyzers_failed"] == [{"analyzer": analyzer, "error": f"no API key: set {variable}"}]


def test_reports_name_the_loader_when_the_skill_was_never_read(tmp_path):
    (tmp_path / "SKILL.md").write_text(_SKILL + "x" * 2_000)
    policy = ScanPolicy.default()
    policy.file_limits.max_loader_file_size_bytes = 1_000

    data = SkillScanner(policy=policy).scan_skill(tmp_path).to_dict()

    assert data["scan_complete"] is False
    assert data["analyzers_failed"] == [{"analyzer": "skill_loader", "error": "SKILL_METADATA_SIZE_LIMIT_EXCEEDED"}]
