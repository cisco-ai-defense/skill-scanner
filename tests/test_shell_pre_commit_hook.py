# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""The shell fallback of the pre-commit hook must fail closed."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

_HOOK = Path(__file__).resolve().parents[1] / "scripts" / "pre-commit-hook.sh"

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git"
)


def _run_hook(
    tmp_path: Path, *, severities: list[str], scanner_exit: int, output: str | None = None, **report_fields: object
) -> subprocess.CompletedProcess[str]:
    """Run the hook against a stub scanner that reports *severities* and exits with *scanner_exit*."""

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    report = tmp_path / "report.json"
    findings = [{"severity": severity, "metadata": {"severity": "HIGH"}} for severity in severities]
    report.write_text(output or json.dumps({"findings": findings, **report_fields}, indent=2))
    stub = bin_dir / "skill-scanner"
    stub.write_text(f'#!/bin/sh\ncat "{report}"\nexit {scanner_exit}\n')
    stub.chmod(0o755)
    git = shutil.which("git")
    assert git is not None
    (bin_dir / "git").symlink_to(git)

    repository = tmp_path / "repository"
    skill = repository / ".claude" / "skills" / "demo"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: demo\ndescription: Demo skill\n---\n")
    # No virtual environment on PATH: the hook must not hand over to the Python version.
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "init", "-q"], cwd=repository, env=env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repository, env=env, check=True)
    return subprocess.run(
        ["bash", str(_HOOK)], cwd=repository, env=env, capture_output=True, text=True, timeout=60, check=False
    )


@pytest.mark.parametrize("severities", [[], ["LOW"], ["MEDIUM", "LOW"]])
def test_a_failed_scan_blocks_the_commit_whatever_it_found(tmp_path: Path, severities: list[str]) -> None:
    result = _run_hook(tmp_path, severities=severities, scanner_exit=1)

    assert result.returncode == 1, result.stdout
    assert "skill-scanner failed (exit 1)" in result.stdout


def test_low_findings_of_a_finished_scan_do_not_block(tmp_path: Path) -> None:
    result = _run_hook(tmp_path, severities=["LOW"], scanner_exit=0)

    assert result.returncode == 0, result.stdout


def test_suppressed_findings_do_not_block(tmp_path: Path) -> None:
    suppressed = [{"severity": "HIGH"}, {"severity": "CRITICAL"}]

    result = _run_hook(tmp_path, severities=["LOW"], scanner_exit=0, suppressed_findings=suppressed)

    assert result.returncode == 0, result.stdout
    assert "1 finding(s) (below threshold)" in result.stdout


@pytest.mark.parametrize("output", ["not JSON", "{}", '{"findings": [{}]}'])
def test_a_report_that_cannot_be_read_blocks(tmp_path: Path, output: str) -> None:
    result = _run_hook(tmp_path, severities=[], scanner_exit=0, output=output)

    assert result.returncode == 1, result.stdout
    assert "could not be read" in result.stdout


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_severe_findings_block(tmp_path: Path, severity: str) -> None:
    result = _run_hook(tmp_path, severities=[severity], scanner_exit=0)

    assert result.returncode == 1, result.stdout
