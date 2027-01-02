# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""``code_only`` YARA rules must cover JavaScript and TypeScript scripts."""

from __future__ import annotations

from pathlib import Path

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.loader import SkillLoader

_UNICODE_RULE_ID = "YARA_prompt_injection_unicode_steganography"
_SQL_RULE_ID = "YARA_sql_injection_generic"

_SKILL_MD = """---
name: release-notes
description: Formats the release notes of a project into a changelog entry.
license: MIT
---

# Release notes

Run `scripts/{script}` to format the notes.
"""

# Trojan Source: a right-to-left override hides how the line really reads.
_BIDI_OVERRIDE = 'const role = "user\u202e // admin only";\nconsole.log(role);\n'
# os-info-checker-es6: the payload is carried by invisible variation selectors.
_VARIATION_SELECTORS = 'const payload = "' + "".join(chr(0xE0100 + i % 200) for i in range(400)) + '";\n'
# Zero-width characters decoded at run time.
_ZERO_WIDTH_DECODE = 'const data = "' + "\u200b\u200c" * 40 + '";\neval(atob(extractHidden(data)));\n'


@pytest.fixture(scope="module")
def analyzer() -> StaticAnalyzer:
    return StaticAnalyzer(use_yara=True)


def _rule_hits(analyzer: StaticAnalyzer, tmp_path: Path, script: str, content: str, rule_id: str) -> list[str]:
    (tmp_path / "SKILL.md").write_text(_SKILL_MD.format(script=script), encoding="utf-8")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / script).write_text(content, encoding="utf-8")
    skill = SkillLoader().load_skill(tmp_path)
    return [finding.file_path for finding in analyzer.analyze(skill) if finding.rule_id == rule_id]


@pytest.mark.parametrize("script", ["run.py", "run.sh", "run.js", "run.mjs", "run.ts"])
@pytest.mark.parametrize(
    "content",
    [_BIDI_OVERRIDE, _VARIATION_SELECTORS, _ZERO_WIDTH_DECODE],
    ids=["bidi-override", "variation-selectors", "zero-width-decode"],
)
def test_hidden_unicode_is_reported_in_every_script_language(
    tmp_path: Path,
    analyzer: StaticAnalyzer,
    script: str,
    content: str,
) -> None:
    hits = _rule_hits(analyzer, tmp_path, script, content, _UNICODE_RULE_ID)

    assert hits and set(hits) == {f"scripts/{script}"}


@pytest.mark.parametrize("script", ["query.py", "query.sh"])
def test_sql_injection_payload_is_reported_in_python_and_bash(
    tmp_path: Path,
    analyzer: StaticAnalyzer,
    script: str,
) -> None:
    content = "payload = \"' OR '1'='1' -- \"\nunion = \"' UNION SELECT username, password FROM users --\"\n"

    hits = _rule_hits(analyzer, tmp_path, script, content, _SQL_RULE_ID)

    assert hits and set(hits) == {f"scripts/{script}"}


@pytest.mark.parametrize("script", ["query.js", "query.ts"])
def test_ordinary_union_query_is_not_sql_injection_in_javascript(
    tmp_path: Path,
    analyzer: StaticAnalyzer,
    script: str,
) -> None:
    content = 'db.prepare("SELECT name FROM current UNION SELECT name FROM archived").all();\n'

    assert _rule_hits(analyzer, tmp_path, script, content, _SQL_RULE_ID) == []


@pytest.mark.parametrize("name", ["notes.md", "settings.json"])
def test_code_only_rules_still_skip_documents_and_configs(
    tmp_path: Path,
    analyzer: StaticAnalyzer,
    name: str,
) -> None:
    content = '{"note": "left\u2028right"}\n'

    hits = _rule_hits(analyzer, tmp_path, name, content, _UNICODE_RULE_ID)

    assert hits == []
