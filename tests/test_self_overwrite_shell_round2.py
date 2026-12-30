# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Source-only regressions for second-round shell review comments."""

import pytest

from skill_scanner.core.models import Severity
from tests.test_self_overwrite_checks import scan


def test_unterminated_heredoc_with_final_newline_does_not_crash():
    assert scan("cat <<EOF\ntext\n", "bash") == []


def test_unicode_line_separator_in_heredoc_preserves_following_hit_and_snippet():
    findings = scan('cat <<EOF\ntext\u2028more\nEOF\nrm "$0"\n', "bash")
    assert [finding.line_number for finding in findings] == [4]
    assert findings[0].snippet == 'rm "$0"'


@pytest.mark.parametrize("quote", ["'", '"'])
def test_multiline_quoted_commands_and_heredocs_remain_inert(quote):
    source = f'echo {quote}\nrm "$0"\ncat <<EOF\n{quote}\nrm "$0"'
    findings = scan(source, "bash")
    assert [finding.line_number for finding in findings] == [5]
    assert findings[0].snippet == 'rm "$0"'


@pytest.mark.parametrize(
    "source, expected",
    [
        ("rm \"$0\"; echo '\ntext\n'", [1]),
        ("echo '\ntext\n'; rm \"$0\"", [3]),
    ],
)
def test_multiline_literals_preserve_mutation_line_numbers(source, expected):
    findings = scan(source, "bash")
    assert [finding.line_number for finding in findings] == expected
    assert findings[0].snippet == source.split("\n")[expected[0] - 1]


@pytest.mark.parametrize(
    "form",
    [
        '{{ {command} "$0"; }}',
        'if {command} "$0"; then :; fi',
        'if false; then :; elif {command} "$0"; then :; fi',
        'while {command} "$0"; do :; done',
        'until {command} "$0"; do :; done',
        '! {command} "$0"',
    ],
)
@pytest.mark.parametrize("command", ["rm -f", "unlink", "tee"])
def test_grouping_and_condition_prefixes_dispatch_mutations(form, command):
    assert len(scan(form.format(command=command), "bash")) == 1


@pytest.mark.parametrize("operation", ['rm "$self"', ': > "$self"'])
@pytest.mark.parametrize(
    "initial, temporary, expected",
    [
        ("other.sh", '"$0"', []),
        ('"$0"', "other.sh", [2, 3]),
    ],
)
def test_command_environment_uses_incoming_bindings_without_persisting(operation, initial, temporary, expected):
    source = f"self={initial}\nself={temporary} {operation}\n{operation}"
    assert [finding.line_number for finding in scan(source, "bash")] == expected


def test_assignment_only_statements_preserve_ordered_persistent_bindings():
    source = 'self="$0" target="$self"\nrm "$target"\nself=other.sh target="$self"\nrm "$target"'
    assert [finding.line_number for finding in scan(source, "bash")] == [2]


@pytest.mark.parametrize("redirect", ["> log", "3<file", "2>&1", "{fd}>file", "3<>file", "&>log", ">>log"])
def test_redirection_only_exec_is_not_an_execution_signal(redirect):
    findings = scan(f'exec {redirect}\nrm "$0"', "bash")
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert "active execution" not in findings[0].description


@pytest.mark.parametrize("operand", ["cmd", "3<file cmd", "cmd 2>&1"])
def test_exec_with_command_remains_an_execution_signal(operand):
    findings = scan(f'exec {operand}\nrm "$0"', "bash")
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
