# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Round-three regressions; all script fixtures are analyzed, never executed."""

import pytest

from skill_scanner.core.models import Severity
from tests.test_bundled_dependency_round2 import make_skill, shell_severity
from tests.test_self_overwrite_checks import scan


def test_deep_unrelated_python_receiver_keeps_medium_dependency_finding():
    source = "thing" + ".attr" * 500 + '.insert(0, "vendor")'
    skill = make_skill(
        [("helper.py", "python", source), ("vendor/demo.pyd", "binary", "inert")],
        "Run `python helper.py`.",
    )
    from skill_scanner.data.packs.core.python.bundled_dependency_checks import check_bundled_dependencies

    findings = check_bundled_dependencies(skill)
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "source",
    [
        "echo hi; source vendor/demo.sh",
        "echo hi && . vendor/demo.sh",
        "source vendor/demo.sh; echo hi",
        "sleep 1 & source vendor/demo.sh",
        'echo "hi; source vendor/demo.sh"; source vendor/demo.sh',
    ],
)
def test_dependency_source_in_shell_command_lists(source):
    assert shell_severity(source) == Severity.HIGH


@pytest.mark.parametrize(
    "source",
    [
        'echo "hi; source vendor/demo.sh"',
        "cat <<EOF\necho hi; source vendor/demo.sh\nEOF",
    ],
)
def test_quoted_and_heredoc_command_lists_stay_inert(source):
    assert shell_severity(source) == Severity.MEDIUM


@pytest.mark.parametrize("operator", ["==", "===", "!=", "!=="])
def test_javascript_equality_does_not_clear_alias(operator):
    source = f'let p = __filename;\nif (p {operator} "a") {{}}\nfs.rmSync(p);'
    assert [f.line_number for f in scan(source, "javascript")] == [3]


@pytest.mark.parametrize("statement", ["++count;", "--count;", "!true;"])
def test_javascript_prefix_statement_ends_initializer(statement):
    source = f"let count = 0;\nconst p = __filename\n{statement}\nfs.unlinkSync(p);"
    assert [f.line_number for f in scan(source, "javascript")] == [4]


@pytest.mark.parametrize("expression", ['__filename\n + ".bak"', "__filename\n - 1"])
def test_javascript_binary_continuations_stay_compound(expression):
    assert scan(f"const p = {expression};\nfs.unlinkSync(p);", "javascript") == []


def test_javascript_chained_initializer_work_is_bounded(monkeypatch):
    from skill_scanner.data.packs.core.python import self_overwrite_checks as checks

    source = "\n".join(f"p{i} =" for i in range(1000)) + "\n__filename;\nfs.unlinkSync(__filename);"
    parsed = checks.tokenize_javascript(source)
    assert parsed.complete

    class CountedTokens(tuple):
        reads = 0

        def __getitem__(self, index):
            self.reads += 1
            return super().__getitem__(index)

    tokens = CountedTokens(parsed.tokens)
    monkeypatch.setattr(checks, "tokenize_javascript", lambda _: type(parsed)(tokens, True, ()))
    evidence = checks._Evidence("helper.js")
    checks._javascript(source, evidence)
    assert evidence.hits == {1002: False}
    assert tokens.reads < len(tokens) * 100


def test_shell_ansi_c_escaped_quote_does_not_hide_later_removal():
    source = "printf $'it\\'s\\n'\nrm \"$0\""
    assert [f.line_number for f in scan(source, "bash")] == [2]


@pytest.mark.parametrize("body", ["Don't", 'say "hello', "text # '\""])
def test_shell_heredoc_body_cannot_poison_comment_quote_state(body):
    source = f'cat <<EOF\n{body}\nEOF\n# it\'s a comment\nrm "$0"'
    assert [f.line_number for f in scan(source, "bash")] == [5]


def test_shell_backslash_continuation_preserves_first_command_line():
    source = 'rm \\\n    "$0"'
    findings = scan(source, "bash")
    assert [f.line_number for f in findings] == [1]
    assert findings[0].snippet == source.split("\n")[0]


@pytest.mark.parametrize("separator", ["&", ";", "&&", "||", "|"])
def test_shell_background_and_command_separators(separator):
    assert len(scan(f'sleep 1 {separator} rm "$0"', "bash")) == 1


@pytest.mark.parametrize("redirect", ["&>", ">&"])
def test_shell_redirect_ampersands_are_not_command_separators(redirect):
    assert scan(f'echo hi {redirect} log rm "$0"', "bash") == []


@pytest.mark.parametrize("builtin", ["export", "declare", "local", "readonly"])
def test_shell_declaration_builtin_prefix_assignment_persists(builtin):
    source = f'self=other.sh\nself="$0" {builtin} self\nrm "$self"'
    assert [f.line_number for f in scan(source, "bash")] == [3]


@pytest.mark.parametrize("declaration", ["other", "self=other.sh"])
def test_shell_declaration_prefix_does_not_override_undeclared_or_explicit_operand(declaration):
    source = f'self=other.sh\nself="$0" export {declaration}\nrm "$self"'
    assert scan(source, "bash") == []
