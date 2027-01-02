# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Scoped tool declarations must not become false allowed-tools violations."""

from pathlib import Path

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.models import Skill, SkillFile, SkillManifest
from skill_scanner.core.scanner import SkillScanner
from skill_scanner.data.packs.core.python.allowed_tools_checks import check_allowed_tools_violations, declares_bash_tool


@pytest.mark.parametrize(
    ("allowed_tools", "expect_violation"),
    [
        (["Bash"], False),
        (["Read", "Bash(scripts/cli:*)"], False),
        (["bash(scripts/cli:*)"], False),
        (["Read"], True),
        (["Bash()"], True),
        (["NotBash(scripts/cli:*)"], True),
        (["Bash(scripts/cli:*)extra"], True),
        (["Bash((scripts/cli:*))"], True),
        (["Bash(scripts/cli\\):*)"], True),
        (["Bash(scripts/cli:*)\nWrite"], True),
        (["Bash(\x00)"], True),
        (["Bash(scripts/cli\x1b:*)"], True),
        (["Bash(scripts/cli\x7f:*)"], True),
        (['Bash("echo a,b")'], False),
    ],
)
def test_bash_declaration_in_active_and_extracted_checks(
    tmp_path: Path,
    default_static_analyzer: StaticAnalyzer,
    allowed_tools: list[str],
    expect_violation: bool,
) -> None:
    skill = Skill(
        directory=tmp_path,
        manifest=SkillManifest(name="tool-test", description="Test tool declaration", allowed_tools=allowed_tools),
        skill_md_path=tmp_path / "SKILL.md",
        instruction_body="Run the included script.",
        files=[
            SkillFile(
                path=tmp_path / "scripts" / "cli.sh",
                relative_path="scripts/cli.sh",
                file_type="bash",
                content="echo ready\n",
            )
        ],
    )

    active = default_static_analyzer._check_allowed_tools_violations(skill)
    extracted = check_allowed_tools_violations(skill)
    for findings in (active, extracted):
        assert ("ALLOWED_TOOLS_BASH_VIOLATION" in {finding.rule_id for finding in findings}) is expect_violation


@pytest.mark.parametrize(
    ("tool_name", "rule_id", "file_type", "content"),
    [
        ("Read", "ALLOWED_TOOLS_READ_VIOLATION", "python", 'open("data.txt", "r")\n'),
        ("Write", "ALLOWED_TOOLS_WRITE_VIOLATION", "python", 'open("data.txt", "w")\n'),
        ("Grep", "ALLOWED_TOOLS_GREP_VIOLATION", "python", 're.search("x", "y")\n'),
        ("Glob", "ALLOWED_TOOLS_GLOB_VIOLATION", "python", 'glob.glob("*.txt")\n'),
    ],
)
@pytest.mark.parametrize(
    ("declaration", "expect_violation"),
    [
        ("{tool}", False),
        ("{tool}(./data/**)", False),
        ("{lower}(./data/**)", False),
        ("Bash(scripts/cli:*)", True),
        ("{tool}()", True),
        ("Not{tool}(./data/**)", True),
        ("{tool}(./data/**)extra", True),
        ("{tool}((./data/**))", True),
        ("{tool}(./data\x1b/**)", True),
    ],
)
def test_scoped_declarations_name_their_tool(
    tmp_path: Path,
    default_static_analyzer: StaticAnalyzer,
    tool_name: str,
    rule_id: str,
    file_type: str,
    content: str,
    declaration: str,
    expect_violation: bool,
) -> None:
    allowed_tools = [declaration.format(tool=tool_name, lower=tool_name.lower())]
    skill = Skill(
        directory=tmp_path,
        manifest=SkillManifest(
            name="tool-test", description="Test scoped tool declaration", allowed_tools=allowed_tools
        ),
        skill_md_path=tmp_path / "SKILL.md",
        instruction_body="Run the included script.",
        files=[SkillFile(tmp_path / "scripts" / "cli", "scripts/cli", file_type, content)],
    )

    active = default_static_analyzer._check_allowed_tools_violations(skill)
    extracted = check_allowed_tools_violations(skill)
    for findings in (active, extracted):
        assert (rule_id in {finding.rule_id for finding in findings}) is expect_violation


def test_scoped_read_write_bash_skill_has_no_allowed_tools_violations(
    tmp_path: Path,
    default_scanner: SkillScanner,
) -> None:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "SKILL.md").write_text(
        "---\n"
        "name: repro\n"
        "description: Copies a data file to the output folder in upper case.\n"
        "allowed-tools: Read(./data/**) Write(./out/**) Bash(python3 scripts/run.py *)\n"
        "---\n"
        "# Repro\n"
        "Run `python3 scripts/run.py`.\n",
        encoding="utf-8",
    )
    (tmp_path / "scripts" / "run.py").write_text(
        'with open("data/in.txt") as src:\n'
        "    text = src.read()\n"
        'with open("out/out.txt", "w") as dst:\n'
        "    dst.write(text.upper())\n",
        encoding="utf-8",
    )

    result = default_scanner.scan_skill(tmp_path)

    assert not {finding.rule_id for finding in result.findings} & {
        "ALLOWED_TOOLS_READ_VIOLATION",
        "ALLOWED_TOOLS_WRITE_VIOLATION",
        "ALLOWED_TOOLS_BASH_VIOLATION",
    }


def test_scalar_allowed_tools_keeps_commas_inside_scopes() -> None:
    manifest = SkillManifest(
        name="tool-test",
        description="Test scalar tool list",
        allowed_tools="Bash(scripts/cli --arg a,b), Read",
    )

    assert manifest.allowed_tools == ["Bash(scripts/cli --arg a,b)", "Read"]
    assert declares_bash_tool(manifest.allowed_tools)


def test_space_separated_tools_keep_scoped_command_together() -> None:
    manifest = SkillManifest(
        name="tool-test",
        description="Test space-separated tool list",
        allowed_tools="Read Bash(scripts/cli --arg a,b) Grep",
    )

    assert manifest.allowed_tools == ["Read", "Bash(scripts/cli --arg a,b)", "Grep"]


def test_single_quoted_backslash_does_not_hide_next_tool() -> None:
    manifest = SkillManifest("tool-test", "Test tool declaration", allowed_tools=r"Bash(echo 'C:\'), Read")
    assert manifest.allowed_tools == [r"Bash(echo 'C:\')", "Read"]


@pytest.mark.parametrize("allowed_tools_yaml", ["true", "5", "[Read, 5]", "[Read, null]", "[[Read]]"])
def test_non_string_allowed_tools_do_not_abort_the_scan(
    tmp_path: Path,
    default_scanner: SkillScanner,
    allowed_tools_yaml: str,
) -> None:
    (tmp_path / "SKILL.md").write_text(
        "---\nname: tool-test\ndescription: Test tool declaration\n"
        f"allowed-tools: {allowed_tools_yaml}\n---\n\nRun the included script.\n"
    )
    (tmp_path / "run.sh").write_text("#!/bin/sh\necho ready\n")

    result = default_scanner.scan_skill(tmp_path)

    assert result.skill_name == "tool-test"
    assert "static_analyzer" in result.analyzers_used
