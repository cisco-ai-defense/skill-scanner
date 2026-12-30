# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Round-two dependency regressions; fixture code is never executed."""

from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path

import pytest

from skill_scanner.core.models import Severity, Skill, SkillFile, SkillManifest
from skill_scanner.data.packs.core.python import bundled_dependency_checks as checks


def make_skill(files, instructions="Run `bash helper.sh`."):
    root = Path("/inert-skill")
    return Skill(
        root,
        SkillManifest("fixture", "Inert structural fixture"),
        root / "SKILL.md",
        instructions,
        files=[SkillFile(root / p, p, lang, content=text) for p, lang, text in files],
    )


def shell_severity(source):
    skill = make_skill([("helper.sh", "bash", source), ("vendor/demo.sh", "bash", "# inert")])
    return checks.check_bundled_dependencies(skill)[0].severity


def test_entrypoint_clause_scans_have_linear_work(monkeypatch):
    instruction = "Never run node helper.js; " * 1000
    skill = make_skill([], instruction)
    original_compile = checks.re.compile
    scanned = events = 0

    class CountedQualifiers:
        def __init__(self, pattern):
            self.pattern = pattern

        def finditer(self, string):
            nonlocal scanned, events
            scanned += len(string)
            for event in self.pattern.finditer(string):
                events += 1
                yield event

    def counted_compile(pattern, *args, **kwargs):
        compiled = original_compile(pattern, *args, **kwargs)
        return CountedQualifiers(compiled) if "?P<boundary>" in pattern else compiled

    monkeypatch.setattr(checks.re, "compile", counted_compile)
    assert not checks._documented_entrypoint(skill, "helper.js")
    assert events >= 1000
    assert 0 < scanned <= 2 * len(instruction)


@pytest.mark.parametrize("dependency", [[], [("vendor/readme.md", "markdown", "Data only")]])
def test_no_qualifying_tree_skips_entrypoint_detection(monkeypatch, dependency):
    skill = make_skill([("helper.sh", "bash", "echo inert"), *dependency])

    def unexpected_detection(*args):
        pytest.fail("entrypoint detection ran without a qualifying tree")

    monkeypatch.setattr(checks, "_documented_entrypoint", unexpected_detection)
    assert checks.check_bundled_dependencies(skill) == []


@pytest.mark.parametrize(
    "source,expected",
    [
        ("cat <<EOF\ninert\\\nEOF\nsource vendor/demo.sh\nEOF\n", Severity.MEDIUM),
        ("cat <<'EOF'\ninert\\\nEOF\nsource vendor/demo.sh\n", Severity.HIGH),
        ("cat <<EOF\ninert\\\\\nEOF\nsource vendor/demo.sh\n", Severity.HIGH),
        ("cat <<EOF\nE\\\nOF\nsource vendor/demo.sh\n", Severity.HIGH),
    ],
)
def test_heredoc_continuation_before_delimiter_comparison(source, expected):
    assert shell_severity(source) == expected


@pytest.mark.parametrize("word", ["x#y", "x\\ #y", "'x#y'"])
def test_hash_inside_shell_word_preserves_heredoc(word):
    assert shell_severity(f"printf {word} <<EOF\nsource vendor/demo.sh\nEOF\n") == Severity.MEDIUM


def test_real_shell_comment_does_not_open_heredoc():
    assert shell_severity("printf x # <<EOF\nsource vendor/demo.sh\n") == Severity.HIGH


@pytest.mark.parametrize("word", [r"END\ DOC", "'END DOC'", 'END" DOC"', r'"END"\ DOC'])
def test_complete_heredoc_delimiter_word_preserves_escaped_whitespace(word):
    source = f"cat <<{word}\nsource vendor/demo.sh\nEND DOC\n"
    assert shell_severity(source) == Severity.MEDIUM
    assert shell_severity(source + "source vendor/demo.sh\n") == Severity.HIGH


@pytest.mark.parametrize("quote", ["'", '"'])
def test_multiline_quoted_heredoc_lookalike_keeps_real_import(quote):
    source = f"printf '%s\\n' {quote}\ncat <<EOF\n{quote}\nsource vendor/demo.sh\n"
    assert shell_severity(source) == Severity.HIGH


@pytest.mark.parametrize("quote", ["'", '"'])
def test_multiline_literal_source_stays_inert(quote):
    assert shell_severity(f"printf '%s\\n' {quote}\nsource vendor/demo.sh\n{quote}\n") == Severity.MEDIUM


def test_continued_source_command_is_detected():
    assert shell_severity("source \\\n    vendor/demo.sh\n") == Severity.HIGH


@pytest.mark.parametrize(
    "word,delimiter",
    [
        ("$'EOF'", "EOF"),
        (r"$'E\117F'", "EOF"),
        (r"$'E\x4fF'", "EOF"),
        (r"$'END\tDOC'", "END\tDOC"),
        (r"$'E\'OF'", "E'OF"),
        ("pre$'EOF'", "preEOF"),
        ("\"$'EOF'\"", "$'EOF'"),
        (r"\$'E\'", "$E\\"),
    ],
)
def test_ansi_c_heredoc_delimiter_closes_before_real_import(word, delimiter):
    source = f"cat <<{word}\nsource vendor/demo.sh\n{delimiter}\n"
    assert shell_severity(source) == Severity.MEDIUM
    assert shell_severity(source + "source vendor/demo.sh\n") == Severity.HIGH


@pytest.mark.parametrize("suffix", [".py", ".pyc", *EXTENSION_SUFFIXES])
@pytest.mark.parametrize("explicit_search_root", [False, True])
def test_python_bytecode_native_suffixes_resolve_in_both_branches(suffix, explicit_search_root):
    source = 'import sys\nsys.path.insert(0, "vendor")\nimport demo' if explicit_search_root else "import vendor.demo"
    skill = make_skill(
        [
            ("helper.py", "python", source),
            (f"vendor/demo{suffix}", "python" if suffix == ".py" else "binary", "inert; never load this module"),
        ],
        "Run `python helper.py`.",
    )
    finding = checks.check_bundled_dependencies(skill)[0]
    assert finding.severity == Severity.HIGH
    assert finding.metadata["entrypoint"] == "helper.py"


def test_nonascii_ansi_c_control_escape_does_not_crash():
    assert shell_severity("cat <<$'\\cß'\ninert\n") == Severity.MEDIUM


def test_windows_native_suffix_counts_as_code(monkeypatch):
    monkeypatch.setattr(checks, "_PYTHON_SUFFIXES", (".py", ".pyc", ".pyd"))
    skill = make_skill(
        [("helper.py", "python", "import vendor.demo"), ("vendor/demo.pyd", "binary", "inert")],
        "Run `python helper.py`.",
    )
    findings = checks.check_bundled_dependencies(skill)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
