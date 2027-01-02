# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for named ``shell=True`` propagation (issue #203)."""

import ast
import json
import os
import subprocess
import sys

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.rules.patterns import SignatureScanContext
from skill_scanner.core.static_analysis import python_shell_semantics

_RULE_ID = "COMMAND_INJECTION_SHELL_TRUE"


def _matches(analyzer: StaticAnalyzer, skill) -> list:
    return [finding for finding in analyzer.analyze(skill) if finding.rule_id == _RULE_ID]


def _nested_suite_source(body: list[str], depth: int) -> str:
    lines = ["import subprocess"]
    lines.extend(f"{'    ' * level}if True:" for level in range(depth))
    indentation = "    " * depth
    lines.extend(f"{indentation}{line}" for line in body)
    return "\n".join(lines) + "\n"


def test_named_true_shell_flag_is_detected_with_canonical_rule(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

command = f'python a.py'
a = True
result = subprocess.run(
    command,
    shell=a,
    capture_output=True,
    text=True,
)
"""
        }
    )

    matches = _matches(StaticAnalyzer(use_yara=False), skill)

    assert len(matches) == 1
    assert matches[0].metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true"
    assert matches[0].metadata["signature_context"] == "code"
    assert matches[0].metadata["signature_polarity"] == "active"


@pytest.mark.parametrize("value", [True, 1, "yes"])
@pytest.mark.parametrize("in_function", [False, True], ids=["module", "function"])
def test_named_shell_flag_with_dynamic_command(make_skill, value, in_function):
    prefix = "def launch(x):\n" if in_function else ""
    indent = "    " if in_function else ""
    source = f"import subprocess\n{prefix}{indent}f = {value!r}\n{indent}subprocess.run(x, shell=f)\n"
    matches = _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))

    assert len(matches) == 1
    assert matches[0].metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true"
    assert matches[0].line_number == (4 if in_function else 3)


@pytest.mark.parametrize("flag", [True, 1])
@pytest.mark.parametrize("reimport", [False, True])
def test_inert_loop_rebinds_the_name_not_the_module(make_skill, flag, reimport):
    restore = "import subprocess" if reimport else ""
    source = f"""import subprocess
for subprocess in [1]:
    pass
{restore}
f = {flag!r}
subprocess.run(x, shell=f)
"""
    matches = _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))

    assert [match.line_number for match in matches] == ([6] if reimport else [])


def test_loop_mutation_survives_subprocess_reimport(make_skill):
    source = """import subprocess
for item in [1]:
    subprocess.run = fake
import subprocess
f = 1
subprocess.run(x, shell=f)
"""
    assert not _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))


@pytest.mark.parametrize("flag,expected", [("f", "f"), ("True", "True"), ("1", "<truthy literal>")])
def test_shell_evidence_distinguishes_names_and_literals(flag, expected):
    source = f"import subprocess\nf = 1\nsubprocess.run(x, shell={flag})\n"
    (candidate,) = python_shell_semantics.find_python_shell_candidates(source)

    assert candidate.evidence == f"subprocess.run(..., shell={expected})"
    assert candidate.rule_id == _RULE_ID


def test_unsupported_constant_and_nested_non_numeric_sign_are_unknown():
    # A folded tuple can be represented by a Constant rather than an ast.Tuple.
    assert python_shell_semantics._truth_binding(ast.Constant(value=(1,)), {}) is None
    assert python_shell_semantics._truth_binding(ast.parse("[-'yes']", mode="eval").body, {}) is None


def test_negations_leave_room_for_the_operand_in_the_expression_budget(monkeypatch):
    monkeypatch.setattr(python_shell_semantics, "MAX_PYTHON_SHELL_EAGER_EXPR_NODES", 3)
    within = ast.parse("not not 1", mode="eval").body
    over = ast.parse("not not not 0", mode="eval").body
    assert python_shell_semantics._exact_bool(within, {}) is True
    assert python_shell_semantics._truth_binding(over, {}) is None


@pytest.mark.parametrize("method", ["run", "check_call", "check_output"])
@pytest.mark.parametrize("value", [1, "yes", [1], (1,), {1}, {"a": 1}, -1])
def test_truthy_shell_flag_is_detected_for_supported_subprocess_methods(make_skill, method, value):
    skill = make_skill(
        {
            "scripts/main.py": f"""
import subprocess

enabled = {value!r}
subprocess.{method}(["echo", "ok"], shell=enabled)
"""
        }
    )

    matches = _matches(StaticAnalyzer(use_yara=False), skill)

    assert len(matches) == 1
    assert matches[0].metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true"


@pytest.mark.parametrize(
    "value",
    [1, "yes", [1], [[1]], [-1], (1,), (-1,), {1}, {-1}, {"a": 1}, {"a": [1]}, {"a": -1}, -1],
)
def test_direct_truthy_shell_literals_are_detected(make_skill, value):
    skill = make_skill({"scripts/main.py": f"import subprocess\nsubprocess.run(['echo'], shell={value!r})\n"})

    assert len(_matches(StaticAnalyzer(use_yara=False), skill)) == 1


@pytest.mark.parametrize(
    "flag,expected_lines",
    [("-0", [4]), ("-1", [3, 4]), ("[+1]", [3, 4]), ("{1}", [3, 4]), ("{'a': 1}", [3, 4]), ("-obj", [])],
)
def test_shell_literal_preserves_the_next_named_flag(make_skill, flag, expected_lines):
    source = (
        "import subprocess\nenabled = 1\n"
        f"subprocess.run(['echo'], shell={flag})\n"
        "subprocess.run(['echo'], shell=enabled)\n"
    )
    matches = _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))

    assert sorted(match.line_number for match in matches) == expected_lines


def test_named_nested_truthy_shell_literal_is_detected(make_skill):
    source = "import subprocess\nenabled = [[1]]\nsubprocess.run(['echo'], shell=enabled)\n"

    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))) == 1


@pytest.mark.parametrize("value", ["[-1]", "(-1,)", "{-1}", "{'a': -1}"])
def test_named_signed_nested_truthy_shell_literal_is_detected(make_skill, value):
    source = f"import subprocess\nenabled = {value}\nsubprocess.run(['echo'], shell=enabled)\n"

    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))) == 1


@pytest.mark.parametrize("method", ["run", "check_call", "check_output"])
@pytest.mark.parametrize("value", [1, True])
@pytest.mark.parametrize("scope", ["function", "method"])
def test_direct_truthy_shell_literal_is_detected_in_function_scope(make_skill, method, value, scope):
    if scope == "function":
        body = f"def launch():\n    import subprocess\n    subprocess.{method}(['echo'], shell={value!r})\n"
    else:
        body = (
            f"class Runner:\n    def launch(self):\n        import subprocess\n"
            f"        subprocess.{method}(['echo'], shell={value!r})\n"
        )

    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": body}))) == 1


def test_unresolved_shadowed_subprocess_is_not_a_literal_finding(make_skill):
    source = "def launch(subprocess):\n    subprocess.run(['echo'], shell=1)\n"

    assert not _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))


def test_unresolved_shadowed_subprocess_is_not_a_named_finding(make_skill):
    source = "def launch():\n    subprocess = object()\n    enabled = 1\n    subprocess.run(['echo'], shell=enabled)\n"

    assert not _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))


def test_user_objects_in_command_container_invalidate_shell_facts(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": "import subprocess\nenabled = True\ncommand = [path_obj]\n"
            "subprocess.run(command)\nsubprocess.run(['echo'], shell=enabled)\n"
        }
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


@pytest.mark.parametrize("flag,expected", [(1, 0), (True, 1)])
def test_only_exact_boolean_matches_true_singleton(make_skill, flag, expected):
    skill = make_skill(
        {
            "scripts/main.py": f"import subprocess\nenabled = {flag!r}\nmatch enabled:\n"
            "    case True:\n        subprocess.run(['echo'], shell=enabled)\n    case _:\n        pass\n"
        }
    )

    assert len(_matches(StaticAnalyzer(use_yara=False), skill)) == expected


@pytest.mark.parametrize("arguments,expected", [("cmd=x", 1), ("cmd=x, f=0", 0)])
def test_lambda_keyword_only_default_and_required_parameter(make_skill, arguments, expected):
    source = f"import subprocess\n(lambda *, cmd, f=1: subprocess.run(cmd, shell=f))({arguments})\n"
    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))) == expected


@pytest.mark.parametrize(
    ("initial", "later", "expected"),
    [
        ("[1]", "enabled.clear()", 0),
        ("{1}", "enabled.clear()", 0),
        ("{'a': 1}", "enabled.clear()", 0),
        ("[1]", "(enabled := [])", 1),
        ("1", "(enabled := 0)", 1),
        ("[1]", "mutate()", 0),
    ],
)
def test_captured_shell_value_respects_later_keyword_effects(make_skill, initial, later, expected):
    source = f"import subprocess\nenabled = {initial}\nsubprocess.run(['echo'], shell=enabled, cwd={later})\n"
    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))) == expected


@pytest.mark.parametrize(
    ("initial", "later", "expected"),
    [("1", "0", 1), ("0", "1", 0)],
)
@pytest.mark.parametrize("parameter", ["default", "positional", "keyword"])
def test_lambda_captures_values_before_later_rebinding(make_skill, initial, later, expected, parameter):
    body = "subprocess.run(['echo'], shell=f)"
    if parameter == "default":
        call = f"(lambda f=enabled, g=0: {body})(g=(enabled := {later}))"
    elif parameter == "positional":
        call = f"(lambda f, g: {body})(enabled, (enabled := {later}))"
    else:
        call = f"(lambda f, g: {body})(f=enabled, g=(enabled := {later}))"
    source = f"import subprocess\nenabled = {initial}\n{call}\n"
    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))) == expected


@pytest.mark.parametrize("later", ["enabled.clear()", "mutate()"])
def test_lambda_discards_mutable_default_after_later_effect(make_skill, later):
    source = (
        f"import subprocess\nenabled = [1]\n(lambda f=enabled, g=0: subprocess.run(['echo'], shell=f))(g={later})\n"
    )
    assert not _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))


def test_effectful_direct_shell_container_is_not_a_definite_literal(make_skill):
    source = "import subprocess\nsubprocess.run(['echo'], shell=[mutate()])\n"
    assert not _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))


@pytest.mark.parametrize("initial", [True, False])
@pytest.mark.parametrize("call_form", ["positional", "keyword", "default"])
def test_lambda_walrus_capture_uses_evaluated_value(make_skill, initial, call_form):
    if call_form == "positional":
        call = "(lambda f: subprocess.run(['echo'], shell=f))((enabled := not enabled))"
    elif call_form == "keyword":
        call = "(lambda f: subprocess.run(['echo'], shell=f))(f=(enabled := not enabled))"
    else:
        call = "(lambda f=(enabled := not enabled): subprocess.run(['echo'], shell=f))()"
    source = f"import subprocess\nenabled = {initial!r}\n{call}\n"
    expected = int(not initial)

    assert len(_matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))) == expected


def test_unknown_truth_test_clears_live_shell_binding(make_skill):
    source = (
        "class Mutator:\n"
        "    def __bool__(self):\n"
        "        return False\n"
        "obj = Mutator()\n"
        "import subprocess\n"
        "enabled = [1]\n"
        "subprocess.run(['echo'], text=not obj, shell=enabled)\n"
    )

    assert not _matches(StaticAnalyzer(use_yara=False), make_skill({"scripts/main.py": source}))


def test_cli_rejects_a_truthy_named_shell_flag(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: shell-test\ndescription: A shell test.\n---\n# Shell test\n", encoding="utf-8"
    )
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "main.py").write_text(
        "import subprocess\nenabled = 1\nsubprocess.run(['echo'], shell=enabled)\n", encoding="utf-8"
    )

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "skill_scanner.cli.cli",
            "scan",
            str(tmp_path),
            "--format",
            "json",
            "--fail-on-findings",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "LITELLM_LOCAL_MODEL_COST_MAP": "True"},
    )

    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert report["is_safe"] is False
    assert any(finding["rule_id"] == _RULE_ID and finding["severity"] == "HIGH" for finding in report["findings"])


def test_named_flag_retains_literal_rule_identity(make_skill):
    named = make_skill(
        {
            "scripts/main.py": """
import subprocess
enabled = True
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )
    literal = make_skill(
        {
            "scripts/main.py": """
import subprocess
unused = None
subprocess.run(["echo", "ok"], shell=True)
"""
        }
    )
    analyzer = StaticAnalyzer(use_yara=False)

    named_match = _matches(analyzer, named)[0]
    literal_match = _matches(analyzer, literal)[0]

    assert (
        named_match.rule_id,
        named_match.category,
        named_match.severity,
        named_match.title,
        named_match.remediation,
    ) == (
        literal_match.rule_id,
        literal_match.category,
        literal_match.severity,
        literal_match.title,
        literal_match.remediation,
    )


@pytest.mark.parametrize("method", ["run", "call", "Popen"])
def test_alias_chain_in_straight_line_function_is_detected(make_skill, method):
    skill = make_skill(
        {
            "scripts/main.py": f"""
import subprocess

def launch(command):
    first = True
    second = first
    subprocess.{method}(command, shell=second)
"""
        }
    )

    assert len(_matches(StaticAnalyzer(use_yara=False), skill)) == 1


def test_inert_assignments_do_not_erase_exact_boolean(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
command = ["echo", "ok"]
subprocess.run(command, shell=enabled)
"""
        }
    )

    assert len(_matches(StaticAnalyzer(use_yara=False), skill)) == 1


@pytest.mark.parametrize(
    "body",
    [
        "enabled = False",
        "enabled = []",
        "enabled = None",
        "other = True",
        "enabled = True\nenabled = unknown",
        "enabled = True\nmutate()",
        "enabled = False\nif condition:\n    enabled = True",
        "enabled = True\nif condition:\n    pass",
    ],
)
def test_unknown_or_compound_flow_does_not_add_finding(make_skill, body):
    skill = make_skill(
        {
            "scripts/main.py": f"""
import subprocess

{body}
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


def test_assignment_after_call_does_not_flow_backwards(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

subprocess.run(["echo", "ok"], shell=enabled)
enabled = True
"""
        }
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


@pytest.mark.parametrize("assignment", ["enabled = False\nenabled = True", "enabled: bool = True"])
def test_latest_exact_true_assignment_is_detected(make_skill, assignment):
    skill = make_skill(
        {
            "scripts/main.py": f"""
import subprocess

{assignment}
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )

    assert len(_matches(StaticAnalyzer(use_yara=False), skill)) == 1


def test_module_binding_is_not_inherited_by_delayed_function(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
def launch(command):
    subprocess.run(command, shell=enabled)
"""
        }
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


def test_class_method_uses_fresh_local_bindings(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = False
class Runner:
    def launch(self, command):
        enabled = True
        subprocess.run(command, shell=enabled)
"""
        }
    )

    assert len(_matches(StaticAnalyzer(use_yara=False), skill)) == 1


def test_multiline_named_flag_is_detected_at_call_line(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
subprocess.run(
    ["echo", "ok"],
    shell=enabled,
)
"""
        }
    )

    matches = _matches(StaticAnalyzer(use_yara=False), skill)
    assert len(matches) == 1
    assert matches[0].line_number == 5


@pytest.mark.parametrize("method", ["call", "run", "Popen"])
@pytest.mark.parametrize("depth", [1, 4, 6], ids=["shallow", "deep", "deeper"])
def test_indented_multiline_regex_overlap_keeps_one_semantic_finding(make_skill, method, depth):
    source = _nested_suite_source(
        [
            "enabled = True",
            f"subprocess.{method}(",
            "    # shell=True is a regex decoy; the executed value is the name below.",
            '    ["echo", "ok"],',
            "    shell=enabled,",
            ")",
        ],
        depth,
    )
    skill = make_skill({"scripts/main.py": source})

    matches = _matches(StaticAnalyzer(use_yara=False), skill)

    assert len(matches) == 1
    assert matches[0].metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true"


def test_multiline_scan_content_offsets_are_stripped_line_relative():
    indentation = " " * 20
    source = f"{indentation}subprocess.run(\n{indentation}    shell=True,\n{indentation})\n"
    analyzer = StaticAnalyzer(use_yara=False)
    rule = next(rule for rule in analyzer.rule_loader.get_rules_for_file_type("python") if rule.id == _RULE_ID)

    matches = rule.scan_content(source, "scripts/main.py", scan_context=SignatureScanContext(source))

    assert len(matches) == 1
    assert matches[0]["match_start"] == 0
    assert matches[0]["match_end"] == len("subprocess.run(")


def test_deep_multiline_overlap_keeps_distinct_shell_sinks(make_skill):
    source = _nested_suite_source(
        [
            "enabled = True",
            "subprocess.run(",
            "    # shell=True is a regex decoy.",
            '    ["first"],',
            "    shell=enabled,",
            ")",
            "subprocess.call(",
            "    # shell=True is another regex decoy.",
            '    ["second"],',
            "    shell=enabled,",
            ")",
            "subprocess.Popen(",
            '    ["third"],',
            "    shell=True,",
            ")",
        ],
        6,
    )
    skill = make_skill({"scripts/main.py": source})

    matches = _matches(StaticAnalyzer(use_yara=False), skill)

    assert len(matches) == 3
    assert len({match.id for match in matches}) == 3
    assert sum(match.metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true" for match in matches) == 2


def test_split_line_subprocess_attribute_is_ignored(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
subprocess \\
    .run(["echo", "ok"], shell=enabled)
"""
        }
    )

    # An Attribute spanning physical lines has no honest single-line evidence
    # span for the signature adapter.  Decline it instead of misreporting the
    # receiver line or slicing AST byte offsets against the wrong line.
    assert not _matches(StaticAnalyzer(use_yara=False), skill)


def test_effectful_command_argument_cannot_mutate_flag_before_lookup(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
subprocess.run(change_enabled(), shell=enabled)
"""
        }
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


@pytest.mark.parametrize("expression", ["{attacker}", "{attacker: 'value'}"])
def test_hashing_container_is_a_side_effect_boundary(make_skill, expression):
    skill = make_skill(
        {
            "scripts/main.py": f"""
import subprocess

enabled = True
options = {expression}
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


def test_effectful_annotation_is_a_boundary(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
annotation: mutate() = 1
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )

    matches = _matches(StaticAnalyzer(use_yara=False), skill)
    if sys.version_info >= (3, 14):
        assert len(matches) == 1
        assert matches[0].metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true"
    else:
        assert not matches


def test_literal_true_remains_a_single_regex_finding(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

subprocess.run(["echo", "ok"], shell=True)
"""
        }
    )

    matches = _matches(StaticAnalyzer(use_yara=False), skill)
    assert len(matches) == 1
    assert matches[0].metadata["matched_pattern"] != "python_ast:named_shell_flag_is_true"


def test_literal_and_named_call_on_one_line_keep_distinct_occurrences(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
subprocess.run("first", shell=True); subprocess.run("second", shell=enabled)
"""
        }
    )

    analyzer = StaticAnalyzer(use_yara=False)
    analyzer.policy.rule_scoping.dedupe_duplicate_findings = False
    matches = _matches(analyzer, skill)

    assert len(matches) == 2
    assert len({match.id for match in matches}) == 2
    assert {match.metadata["matched_pattern"] == "python_ast:named_shell_flag_is_true" for match in matches} == {
        False,
        True,
    }
    assert len({match.metadata["signature_match_start"] for match in matches}) == 2


def test_example_path_uses_shared_signature_context(make_skill):
    skill = make_skill(
        {
            "examples/demo.py": """
import subprocess

enabled = True
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )

    # The final precision gate may suppress illustrative findings, but the
    # signature phase must classify AST evidence exactly like regex evidence.
    matches = [
        finding for finding in StaticAnalyzer(use_yara=False)._scan_scripts(skill) if finding.rule_id == _RULE_ID
    ]

    assert len(matches) == 1
    assert matches[0].metadata["signature_context"] == "example"
    assert matches[0].metadata["signature_polarity"] == "illustrative"


def test_unicode_prefix_uses_character_offsets(make_skill):
    line = 'π = 1; enabled = True; subprocess.run(["echo"], shell=enabled)'
    skill = make_skill({"scripts/main.py": line})

    matches = _matches(StaticAnalyzer(use_yara=False), skill)

    assert len(matches) == 1
    assert matches[0].metadata["signature_match_start"] == line.index("subprocess")
    assert matches[0].metadata["signature_match_end"] == line.index("subprocess") + len("subprocess.run")


def test_attacker_sized_identifier_is_not_copied_into_evidence(make_skill):
    identifier = "enabled_" + ("x" * 256)
    skill = make_skill(
        {"scripts/main.py": (f'import subprocess\n{identifier} = True\nsubprocess.run(["echo"], shell={identifier})\n')}
    )

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


def test_named_shell_rule_can_still_be_disabled(make_skill):
    skill = make_skill(
        {
            "scripts/main.py": """
import subprocess

enabled = True
subprocess.run(["echo", "ok"], shell=enabled)
"""
        }
    )

    analyzer = StaticAnalyzer(use_yara=False, disabled_rules={_RULE_ID})
    assert not _matches(analyzer, skill)


@pytest.mark.parametrize("source", ["def broken(:\n", "enabled = True\x00\nsubprocess.run('x', shell=enabled)\n"])
def test_malformed_or_null_python_is_ignored_safely(make_skill, source):
    skill = make_skill({"scripts/main.py": source})

    assert not _matches(StaticAnalyzer(use_yara=False), skill)


@pytest.mark.parametrize(
    ("line_index", "start", "end"),
    [(-1, 0, 1), (1, 0, 1), (0, -1, 1), (0, 2, 1), (0, 0, 99)],
)
def test_signature_context_rejects_invalid_syntax_match_spans(line_index, start, end):
    context = SignatureScanContext("x")

    assert context.classify_match(line_index, "scripts/main.py", match_start=start, match_end=end) == (
        "unknown",
        "unknown",
    )


@pytest.mark.parametrize(
    ("source", "found"),
    [
        (
            "def outer(cmd):\n    import subprocess\n    def inner():\n        enabled = True\n"
            "        subprocess.run(cmd, shell=enabled)\n    inner()\n",
            True,
        ),
        (
            "import subprocess\ndef outer(cmd, subprocess):\n    def inner():\n        enabled = True\n"
            "        subprocess.run(cmd, shell=enabled)\n    inner()\n",
            False,
        ),
        (
            "def outer(cmd):\n    import subprocess\n    subprocess = fake\n    def inner():\n        enabled = True\n"
            "        subprocess.run(cmd, shell=enabled)\n    inner()\n",
            False,
        ),
        (
            "import subprocess\nprint('ready')\nimport subprocess\nenabled = True\n"
            "subprocess.run('echo ready', shell=enabled)\n",
            True,
        ),
        (
            "import subprocess\nprint('ready')\nsubprocess.run = fake\nimport subprocess\nenabled = True\n"
            "subprocess.run('echo ready', shell=enabled)\n",
            False,
        ),
    ],
    ids=["enclosing-import", "enclosing-parameter", "enclosing-replacement", "repeated-import", "replaced-api"],
)
def test_importing_the_module_is_not_a_replacement_of_it(make_skill, source, found):
    skill = make_skill({"scripts/main.py": source})

    assert bool(_matches(StaticAnalyzer(use_yara=False), skill)) is found
