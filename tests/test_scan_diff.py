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

"""Tests for ``skill-scanner diff``."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

from skill_scanner.cli.cli import main
from skill_scanner.core.models import Finding, Report, ScanResult, Severity, ThreatCategory
from skill_scanner.core.reporters.json_reporter import JSONReporter
from skill_scanner.core.scan_diff import ScanDiffError, diff_scans, load_scan

EVAL_SKILL = Path(__file__).parent.parent / "evals" / "skills" / "command-injection" / "eval-execution"
POLICY = {"policy_name": "default", "policy_fingerprint_sha256": "a" * 64}


def finding(line: int | None = 5, severity: Severity = Severity.HIGH, **fields) -> Finding:
    values = {
        "id": f"RULE_{line}",
        "rule_id": "RULE",
        "category": ThreatCategory.COMMAND_INJECTION,
        "title": "Runs a command",
        "description": "Pattern detected: eval(x)",
        "file_path": "run.py",
        "snippet": "eval(x)",
        "analyzer": "static",
        **fields,
    }
    return Finding(severity=severity, line_number=line, **values)


def skill(path: str = "/old/skills/one", *findings: Finding, **fields) -> ScanResult:
    values = {
        "skill_name": Path(path).name,
        "analyzers_used": ["static_analyzer"],
        "scan_metadata": dict(POLICY),
        **fields,
    }
    return ScanResult(skill_directory=path, findings=list(findings), **values)


def report(*skills: ScanResult, skipped: list | None = None, cross: list | None = None) -> Report:
    result = Report(skills_skipped=skipped or [])
    for entry in skills:
        result.add_scan_result(entry)
    result.add_cross_skill_findings(cross or [])
    return result


@pytest.fixture
def save(tmp_path):
    """Save a result the way the CLI does, and return its path."""

    def _save(name: str, result: ScanResult | Report, pretty: bool = True) -> str:
        path = tmp_path / f"{name}.json"
        JSONReporter(pretty=pretty).save_report(result, str(path))
        return str(path)

    return _save


@pytest.fixture
def compare(save):
    return lambda old, new: diff_scans(load_scan(save("old", old)), load_scan(save("new", new)))


@pytest.fixture
def run(monkeypatch, capsys):
    """Run the CLI in this process and return (exit code, stdout, stderr)."""

    def _run(*args: str) -> tuple[int, str, str]:
        monkeypatch.setattr(sys, "argv", ["skill-scanner", *args])
        code = main()
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def counts(diff) -> tuple[int, int, int, int]:
    """Return (new, resolved, unchanged, severity changed)."""
    return (
        len(diff.new_findings),
        len(diff.resolved_findings),
        len(diff.unchanged_findings),
        len(diff.severity_changes),
    )


# -- matching findings -------------------------------------------------------


def test_moved_and_reindented_line_is_unchanged(compare):
    diff = compare(skill("/s/one", finding(5)), skill("/s/one", finding(50, snippet="    eval(x)")))
    assert counts(diff) == (0, 0, 1, 0)
    assert diff.unchanged_findings[0].line == 50
    assert diff.status.startswith("[OK]")


@pytest.mark.parametrize(
    "change",
    [
        {"snippet": "eval(y)"},
        {"rule_id": "OTHER"},
        {"file_path": "other.py"},
        # OSV keeps the same snippet when a dependency gets another advisory.
        {"description": "Dependency 'a==1' has 2 advisories: GHSA-1, GHSA-2"},
    ],
)
def test_a_different_finding_is_new(compare, change):
    diff = compare(skill("/s/one", finding()), skill("/s/one", finding(**change)))
    assert counts(diff) == (1, 1, 0, 0)


def test_second_copy_of_an_accepted_finding_is_new(compare):
    diff = compare(skill("/s/one", finding(5)), skill("/s/one", finding(5), finding(90)))
    assert counts(diff) == (1, 0, 1, 0)
    assert diff.new_findings[0].line == 90


def test_copy_added_above_the_accepted_line_is_the_new_one(compare):
    diff = compare(skill("/s/one", finding(5)), skill("/s/one", finding(2), finding(5)))
    assert [f.line for f in diff.new_findings] == [2]


def test_removed_copy_is_resolved(compare):
    diff = compare(skill("/s/one", finding(5), finding(9)), skill("/s/one", finding(5)))
    assert counts(diff) == (0, 1, 1, 0)
    assert diff.resolved_findings[0].line == 9


def test_line_numbers_and_counts_in_the_text_are_ignored(compare):
    old = finding(
        snippet="# acquisition from line 3; run at line 9", description="Found at line 9 (3 of 12 files, 65%)."
    )
    new = finding(
        snippet="# acquisition from line 4; run at line 10", description="Found at line 10 (4 of 13 files, 7%)."
    )
    assert counts(compare(skill("/s/one", old), skill("/s/one", new))) == (0, 0, 1, 0)


@pytest.mark.parametrize(
    ("old", "new"), [("../a1", "../a2"), ("10.0.0.1", "10.0.0.2"), ("pkg==1.0", "pkg==1.1"), ("v 1.5", "v 1.6")]
)
def test_digits_inside_a_value_are_kept(compare, old, new):
    old_finding = finding(snippet=None, description=f"Uses '{old}'.")
    new_finding = finding(snippet=None, description=f"Uses '{new}'.")
    assert counts(compare(skill("/s/one", old_finding), skill("/s/one", new_finding))) == (1, 1, 0, 0)


def test_llm_finding_matches_on_quoted_evidence(compare):
    old = finding(analyzer="llm", rule_id="LLM_MALWARE", description="It runs code.")
    new = finding(analyzer="llm", rule_id="LLM_MALWARE", description="Arbitrary code is executed.")
    assert counts(compare(skill("/s/one", old), skill("/s/one", new))) == (0, 0, 1, 0)


@pytest.mark.parametrize(
    ("old", "new", "raised"),
    [(Severity.LOW, Severity.HIGH, True), (Severity.HIGH, Severity.LOW, False)],
)
def test_severity_change(compare, old, new, raised):
    diff = compare(skill("/s/one", finding(5, old)), skill("/s/one", finding(8, new)))
    assert counts(diff) == (0, 0, 0, 1)
    assert diff.severity_changes[0].raised is raised
    assert len(diff.regressions) == int(raised)


def test_severity_change_next_to_an_unchanged_copy(compare):
    old = skill("/s/one", finding(5, Severity.MEDIUM), finding(9, Severity.LOW))
    new = skill("/s/one", finding(5, Severity.LOW), finding(9, Severity.HIGH), finding(20, Severity.LOW))
    diff = compare(old, new)
    assert counts(diff) == (1, 0, 1, 1)
    assert (diff.severity_changes[0].old.severity, diff.severity_changes[0].new.severity) == (
        Severity.MEDIUM,
        Severity.HIGH,
    )


# -- matching skills ---------------------------------------------------------


def test_skills_match_across_checkout_paths(compare):
    names = ["team-a/deploy", "team-b/deploy", "lint"]
    old = report(*(skill(f"/home/ci/base/skills/{n}", finding(snippet=n)) for n in names))
    # Some analyzers report absolute paths.
    new = report(
        *(
            skill(f"/tmp/pr-7/skills/{n}", finding(snippet=n, file_path=f"/tmp/pr-7/skills/{n}/run.py"))
            for n in reversed(names)
        )
    )
    diff = compare(old, new)
    assert counts(diff) == (0, 0, 3, 0)
    assert not (diff.added_skills or diff.removed_skills or diff.moved_skills)


def test_same_finding_in_another_skill_is_new(compare):
    old = report(skill("/old/a", finding()), skill("/old/b"))
    new = report(skill("/new/a"), skill("/new/b", finding()))
    diff = compare(old, new)
    assert counts(diff) == (1, 1, 0, 0)
    assert diff.new_findings[0].skill_label == "b"


def test_added_and_removed_skills(compare):
    old = report(skill("/old/keep", finding()), skill("/old/gone", finding()))
    new = report(skill("/new/keep", finding()), skill("/new/group/fresh", finding()))
    diff = compare(old, new)
    assert counts(diff) == (1, 1, 1, 0)
    assert [s.label for s in diff.added_skills] == ["group/fresh"]
    assert [s.label for s in diff.removed_skills] == ["gone"]


def test_moved_folder_matches_by_unique_name(compare):
    old = report(skill("/old/keep"), skill("/old/a", finding(), skill_name="deploy"))
    new = report(skill("/new/keep"), skill("/new/tools/b", finding(), skill_name="deploy"))
    diff = compare(old, new)
    assert counts(diff) == (0, 0, 1, 0)
    assert [(o.label, n.label) for o, n in diff.moved_skills] == [("a", "tools/b")]


def test_moved_folder_with_an_ambiguous_name_is_not_guessed(compare):
    old = report(skill("/old/keep"), skill("/old/a", finding(), skill_name="deploy"))
    new = report(skill("/new/keep"), *(skill(f"/new/{n}", finding(), skill_name="deploy") for n in "bc"))
    diff = compare(old, new)
    assert counts(diff) == (2, 1, 0, 0)
    assert not diff.moved_skills


def test_renamed_skill_in_the_same_folder_is_unchanged(compare):
    old = report(skill("/old/a", finding(), skill_name="before"), skill("/old/b"))
    new = report(skill("/new/a", finding(), skill_name="after"), skill("/new/b"))
    assert counts(compare(old, new)) == (0, 0, 1, 0)


def test_two_single_scans_are_always_compared(compare):
    diff = compare(skill("/tmp/before", finding()), skill("/work/after", finding()))
    assert counts(diff) == (0, 0, 1, 0)
    assert any("skill names differ" in warning for warning in diff.warnings)


def test_windows_paths(compare):
    old = report(skill("C:\\old\\a", finding(), skill_name="a"), skill("C:\\old\\b", skill_name="b"))
    new = report(skill("D:\\ci\\new\\a", finding(), skill_name="a"), skill("D:\\ci\\new\\b", skill_name="b"))
    diff = compare(old, new)
    assert counts(diff) == (0, 0, 1, 0)
    assert not diff.moved_skills


def test_cross_skill_findings(compare):
    overlap = finding(None, Severity.MEDIUM, snippet=None, description="'a' and 'b' have 72% similar descriptions.")
    closer = finding(None, Severity.MEDIUM, snippet=None, description="'a' and 'b' have 80% similar descriptions.")
    skills = [skill("/s/a"), skill("/s/b")]
    assert counts(compare(report(*skills, cross=[overlap]), report(*skills, cross=[closer]))) == (0, 0, 1, 0)
    diff = compare(report(*skills, cross=[overlap]), report(*skills))
    assert counts(diff) == (0, 1, 0, 0)
    assert any("--check-overlap" in warning for warning in diff.warnings)


# -- results that must not look clean ----------------------------------------


FAILED = [{"analyzer": "llm_analyzer", "error": "timeout"}]


@pytest.mark.parametrize(
    "new",
    [
        report(skill("/s/one", analyzers_failed=FAILED)),
        report(skill("/s/one"), skipped=[{"skill": "/s/two", "reason": "crashed"}]),
        report(skill("/s/one", scan_metadata={**POLICY, "loader": {"content_scanned": False}})),
    ],
    ids=["analyzer failed", "skill skipped", "skill not loaded"],
)
def test_incomplete_new_scan_fails_the_gate(save, run, new):
    old_file, new_file = save("old", report(skill("/s/one", finding()))), save("new", new)
    code, out, _ = run("diff", old_file, new_file, "--fail-on-severity", "critical")
    assert code == 1
    assert "[INCOMPLETE]" in out and "Problems in the NEW scan" in out
    assert "[OK]" not in out
    # Without a gate it is reported, but it does not fail.
    code, out, _ = run("diff", old_file, new_file)
    assert code == 0 and "[INCOMPLETE]" in out


def test_incomplete_old_scan_is_a_warning_only(save, run):
    old = save("old", skill("/s/one", analyzers_failed=FAILED))
    code, out, _ = run("diff", old, save("new", skill("/s/one")), "--fail-on-findings")
    assert code == 0
    assert "The OLD scan is incomplete" in out and "llm_analyzer failed: timeout" in out
    assert "Status: [OK]" not in out


def test_malformed_manifest_is_shown_but_does_not_fail_the_gate(save, run):
    """Like ``scan``: this skill was still scanned, so the scan is complete."""
    new = save("new", skill("/s/one", analyzers_failed=[{"analyzer": "skill_loader", "error": "bad YAML"}]))
    code, out, _ = run("diff", save("old", skill("/s/one")), new, "--fail-on-findings")
    assert code == 0 and "skill_loader failed: bad YAML" in out


def test_different_analyzers_and_policies_are_warnings(compare):
    old = skill("/s/one", finding(), analyzers_used=["static_analyzer", "llm_analyzer"])
    new = skill("/s/one", scan_metadata={"policy_name": "quiet", "policy_fingerprint_sha256": "b" * 64})
    diff = compare(old, new)
    assert any("different analyzers (only in OLD: llm_analyzer" in warning for warning in diff.warnings)
    assert any("different policy settings" in warning and "quiet" in warning for warning in diff.warnings)
    assert not diff.status.startswith("[OK]")


def test_unknown_policy_is_a_warning(compare):
    diff = compare(skill("/s/one", scan_metadata=None), skill("/s/one", scan_metadata=None))
    assert any("do not record which policy" in warning for warning in diff.warnings)


def _edited(**changes) -> str:
    data = json.loads(JSONReporter().generate_report(skill("/s/one", finding())))
    data["findings"][0].update(changes.pop("finding", {}))
    data.update(changes)
    return json.dumps({key: value for key, value in data.items() if value != "drop"})


@pytest.mark.parametrize(
    "content",
    [
        "",
        "not json",
        "[]",
        "{}",
        "null",
        '{"results": [], "summary": {}}',
        '{"results": {}, "summary": {}}',
        '{"results": [1], "summary": {}}',
        '{"runs": [], "version": "2.1.0"}',
        "[" * 100_000,
        _edited()[:-20],
        _edited(findings=None),
        _edited(scan_complete="drop"),
        _edited(skill_path="drop"),
        _edited(analyzers_used="drop"),
        _edited(results=[]),
        _edited(finding={"severity": "SAFE"}),
        _edited(finding={"severity": None}),
        _edited(finding={"rule_id": None}),
        json.dumps({"summary": {}, "results": [json.loads(_edited())] * 2}),
        json.dumps({"results": [json.loads(_edited())]}),
    ],
    # The reports contain the time. Parallel workers need the same test names.
    ids=[
        "empty",
        "not-json",
        "list",
        "object",
        "null",
        "no-results",
        "results-object",
        "results-number",
        "sarif",
        "deep-nesting",
        "cut-off",
        "findings-null",
        "no-scan-complete",
        "no-skill-path",
        "no-analyzers",
        "results-and-findings",
        "severity-safe",
        "severity-null",
        "rule-null",
        "duplicate-skill",
        "no-summary",
    ],
)
@pytest.mark.parametrize("bad_side", ["old", "new"])
def test_malformed_input_is_an_error(tmp_path, save, run, content, bad_side):
    bad = tmp_path / "bad.json"
    bad.write_text(content, encoding="utf-8")
    good = save("good", skill("/s/one"))
    with pytest.raises(ScanDiffError):
        load_scan(bad)
    code, out, err = run("diff", *((str(bad), good) if bad_side == "old" else (good, str(bad))))
    assert code == 2
    assert out == "" and "Error comparing scans" in err


def test_missing_file_is_an_error(tmp_path, save, run):
    code, out, err = run("diff", save("old", skill("/s/one")), str(tmp_path / "none.json"))
    assert (code, out) == (2, "") and "cannot read" in err


def test_terminal_output_escapes_control_characters(save, run):
    evil = finding(title="\x1b[2Jtitle\u202e", file_path="a\x1b]0;x\x07\n[OK].py", rule_id="R\x1b[31m")
    new = skill("/s/o\x1bne", evil, skill_name="o\x1bne", analyzers_failed=[{"analyzer": "x", "error": "\x1b[1A"}])
    code, out, _ = run("diff", save("old", skill("/s/one")), save("new", report(new, skill("/s/b\x07"))))
    assert code == 0
    assert not [char for char in out if char != "\n" and not char.isprintable()]
    assert "\\x1b[2Jtitle\\u202e" in out and "\\n[OK].py" in out


# -- exit codes and output ---------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "gate", "expected"),
    [
        ([], [finding()], [], 0),
        ([], [finding()], ["--fail-on-findings"], 1),
        ([], [finding()], ["--fail-on-severity", "high"], 1),
        ([], [finding()], ["--fail-on-severity", "critical"], 0),
        ([], [finding(severity=Severity.MEDIUM)], ["--fail-on-findings"], 0),
        ([], [finding(severity=Severity.INFO)], ["--fail-on-severity", "info"], 1),
        ([finding()], [finding(9)], ["--fail-on-severity", "info"], 0),
        ([finding()], [], ["--fail-on-severity", "info"], 0),
        ([finding(severity=Severity.LOW)], [finding()], ["--fail-on-findings"], 1),
        ([finding(severity=Severity.LOW)], [finding(severity=Severity.MEDIUM)], ["--fail-on-findings"], 0),
        ([finding(severity=Severity.CRITICAL)], [finding()], ["--fail-on-findings"], 0),
    ],
)
def test_exit_codes(save, run, old, new, gate, expected):
    files = save("old", skill("/s/one", *old)), save("new", skill("/s/one", *new))
    for output_format in ("summary", "json"):
        code, _, _ = run("diff", *files, *gate, "--format", output_format)
        assert code == expected


def test_json_output(save, run, tmp_path):
    old = save("old", report(skill("/old/a", finding(5), finding(7, snippet="gone()")), skill("/old/b")))
    new = save(
        "new", report(skill("/new/a", finding(6)), skill("/new/c", finding(severity=Severity.LOW))), pretty=False
    )
    target = tmp_path / "diff.json"
    code, out, _ = run("diff", old, new, "--format", "json", "--compact", "-o", str(target), "--fail-on-findings")
    assert code == 0 and "Report saved to" in out
    text = target.read_text(encoding="utf-8")
    data = json.loads(text)
    assert "\n" not in text
    assert data["summary"] == {
        "new": 1,
        "resolved": 1,
        "unchanged": 1,
        "severity_raised": 0,
        "severity_lowered": 0,
    }
    assert data["scan_complete"] is True
    assert data["new_findings"][0]["skill_path"] == "/new/c"
    assert data["resolved_findings"][0]["snippet"] == "gone()"
    assert data["unchanged_findings"][0]["line_number"] == 6
    assert [s["skill_path"] for s in data["added_skills"] + data["removed_skills"]] == ["/new/c", "/old/b"]
    assert data["gate"] == {"fail_on_severity": "high", "failures": []}


def test_unwritable_output_is_an_error(save, run, tmp_path):
    result = save("old", skill("/s/one"))
    code, _, err = run("diff", result, result, "-o", str(tmp_path / "missing" / "out.txt"))
    assert code == 1 and "Error writing the comparison" in err


@pytest.mark.parametrize("command", ["scan", "scan-all"])
def test_real_scans_of_two_checkouts(tmp_path, run, command):
    """Scan a real skill and an edited copy, then compare the saved results."""
    results = []
    for side in ("old", "new"):
        root = tmp_path / side / "skills"
        shutil.copytree(EVAL_SKILL, root / "calc")
        source = root / "calc" / "calculate.py"
        if side == "new":
            source.write_text("# a new first line\n" + source.read_text(encoding="utf-8"), encoding="utf-8")
        target = str(tmp_path / f"{side}.json")
        scanned = root / "calc" if command == "scan" else root
        assert run(command, str(scanned), "--format", "json", "-o", target)[0] == 0
        results.append(target)

    code, out, _ = run("diff", *results, "--format", "json", "--fail-on-severity", "info")
    data = json.loads(out)
    assert code == 0
    assert data["summary"]["new"] == data["summary"]["resolved"] == 0
    assert data["summary"]["unchanged"] > 0
    assert data["warnings"] == []
