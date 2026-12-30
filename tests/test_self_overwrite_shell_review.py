# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Source-only regressions for shell self-overwrite review findings."""

import pytest

from tests.test_self_overwrite_checks import scan


@pytest.mark.parametrize("marker", ["EOF", "'EOF'", '"EOF"'])
def test_heredoc_preserves_following_output_redirection(marker):
    findings = scan(f'cat <<{marker} > "$0"\nclean\nEOF\n', "bash")
    assert [finding.line_number for finding in findings] == [1]


@pytest.mark.parametrize(
    "prefix",
    [
        'grep x <<< "hello"',
        "n=$((1<<2))",
        "((n = 1 << 2))",
        'echo "<<EOF"',
        "echo '<<EOF'",
        r"echo \<\<EOF",
    ],
)
def test_non_heredoc_syntax_does_not_hide_later_commands(prefix):
    findings = scan(prefix + '\nrm "$0"', "bash")
    assert [finding.line_number for finding in findings] == [2]


@pytest.mark.parametrize(
    "source, expected_lines",
    [
        ('cat <<EOF\nrm "$0"\nEOF\nrm "$0"', [4]),
        ('cat <<-EOF\n\trm "$0"\n\tEOF\nrm "$0"', [4]),
        ('cat <<FIRST <<\'SECOND\'\nrm "$0"\nFIRST\nrm "$0"\nSECOND\nrm "$0"', [6]),
        ('cat <<"END-MARK"\nrm "$0"\nEND-MARK\nrm "$0"', [4]),
    ],
)
def test_actual_heredoc_bodies_remain_inert(source, expected_lines):
    assert [finding.line_number for finding in scan(source, "bash")] == expected_lines


@pytest.mark.parametrize("declaration", ["local", "declare", "declare -r", "export"])
def test_declaration_commands_record_source_aliases(declaration):
    findings = scan(f'{declaration} self="$0"\nrm "$self"', "bash")
    assert [finding.line_number for finding in findings] == [2]


@pytest.mark.parametrize("declaration", ["local", "declare", "export"])
def test_declaration_alias_reassignment_is_ordered(declaration):
    source = f'{declaration} self="$0" target="$self"\nrm "$target"\n{declaration} self=other.sh\nrm "$self"'
    assert [finding.line_number for finding in scan(source, "bash")] == [2]


@pytest.mark.parametrize(
    "source",
    [
        'x=1 > "$0"',
        'x= > "$0"',
        'X=1 rm "$0"',
        'X= rm "$0"',
        'X=1 Y=2 rm "$0"',
        'self="$0" target="$self"; rm "$target"',
    ],
)
def test_assignment_prefix_preserves_commands_and_redirects(source):
    assert len(scan(source, "bash")) == 1


def test_empty_assignment_does_not_consume_command_as_alias():
    assert scan('self= loader.sh\nrm "$self"', "bash") == []


@pytest.mark.parametrize(
    "source",
    [
        'if true; then rm "$0"; fi',
        'if false; then :; else rm "$0"; fi',
        'while true; do rm "$0"; done',
        'if true; then X=1 rm "$0"; fi',
        'if true; then export self="$0"; rm "$self"; fi',
    ],
)
def test_control_words_preserve_following_simple_commands(source):
    assert len(scan(source, "bash")) == 1
