# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Source-only regressions for JavaScript self-overwrite review findings."""

import time

import pytest

from skill_scanner.core.models import Severity
from tests.test_self_overwrite_checks import scan


@pytest.mark.parametrize(
    "nested",
    [
        'function helper() { const p = "output.js"; }',
        'function helper() { p = "output.js"; }',
        '{ const p = "output.js"; }',
        'const helper = () => { const p = "output.js"; };',
    ],
)
def test_nested_alias_does_not_replace_outer_binding(nested):
    assert scan(f"const p = __filename; {nested} fs.unlinkSync(p);", "javascript")


@pytest.mark.parametrize(
    "function",
    [
        "function save(p) { fs.unlinkSync(p); }",
        "const save = function(p) { fs.unlinkSync(p); };",
        "const save = (p) => { fs.unlinkSync(p); };",
        "const save = p => { fs.unlinkSync(p); };",
        "const save = p => fs.unlinkSync(p);",
    ],
)
def test_function_parameters_shadow_outer_alias(function):
    assert scan(f'const p = __filename; {function} save("output.js");', "javascript") == []


def test_nested_self_alias_does_not_leak_outward():
    assert scan("function helper() { const p = __filename; } fs.unlinkSync(p);", "javascript") == []


def test_block_assignment_updates_outer_alias():
    assert scan('let p = __filename; { p = "output.js"; } fs.unlinkSync(p);', "javascript") == []


def test_nested_scope_still_detects_self_mutation():
    assert scan("const p = __filename; function helper() { fs.unlinkSync(p); }", "javascript")


@pytest.mark.parametrize("declaration", ["function exec() {}", "function* exec() {}", "function eval() {}"])
def test_function_declaration_is_not_an_execution_signal(declaration):
    findings = scan(f"{declaration} fs.unlinkSync(__filename);", "javascript")
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM


@pytest.mark.parametrize("prefix", ["function", "function*", "async function"])
def test_function_declaration_is_not_a_mutation(prefix):
    assert scan(f"{prefix} writeFileSync(__filename, data) {{ return data; }}", "javascript") == []


def test_declared_function_actual_call_remains_a_signal():
    findings = scan('function exec() {} exec("inert"); fs.unlinkSync(__filename);', "javascript")
    assert findings[0].severity == Severity.HIGH


@pytest.mark.parametrize("method", ["f", "unlinkSync"])
def test_deeply_nested_arguments_have_bounded_work(method):
    source = f"{method}(" * 4000 + "0" + ")" * 4000 + "; fs.unlinkSync(__filename);"
    started = time.perf_counter()
    findings = scan(source, "javascript")
    elapsed = time.perf_counter() - started
    assert len(findings) == 1
    # The old repeated range scanning takes several seconds on this 12K-token
    # fixture. Cached bounds finish in milliseconds; leave ample CI headroom.
    assert elapsed < 1.5


@pytest.mark.parametrize(
    "match",
    [
        "/a/.exec(text);",
        "const pattern = /a/; pattern.exec(text);",
        'const pattern = new RegExp("a"); pattern.exec(text);',
        'const pattern = RegExp("a"); const alias = pattern; alias.exec(text);',
        "matcher.exec(text);",
    ],
)
def test_regex_or_unknown_exec_receiver_is_not_process_execution(match):
    findings = scan(f"{match} fs.unlinkSync(__filename);", "javascript")
    assert findings[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "execution",
    [
        'exec("inert");',
        'const cp = require("child_process"); cp.exec("inert");',
        'const processRunner = require("node:child_process"); processRunner.exec("inert");',
        'require("child_process").exec("inert");',
        'import * as runner from "node:child_process"; runner.exec("inert");',
        'import runner from "child_process"; runner.exec("inert");',
    ],
)
def test_real_process_exec_preserves_high_severity(execution):
    findings = scan(f"{execution} fs.unlinkSync(__filename);", "javascript")
    assert findings[0].severity == Severity.HIGH


@pytest.mark.parametrize("method", ["open", "openSync"])
@pytest.mark.parametrize("mode", ["r", "r+", "rs+", "a", "a+"])
def test_access_only_open_is_not_mutation(method, mode):
    assert scan(f'fs.{method}(__filename, "{mode}");', "javascript") == []


@pytest.mark.parametrize("operation", ['fs.writeSync(fd, "clean");', "fs.ftruncateSync(fd, 0);"])
def test_update_descriptor_actual_mutation_is_detected(operation):
    assert scan(f'const fd = fs.openSync(__filename, "r+"); {operation}', "javascript")


def test_update_descriptor_read_only_use_is_silent():
    assert (
        scan('const fd = fs.openSync(__filename, "r+"); fs.readSync(fd, buffer); fs.closeSync(fd);', "javascript") == []
    )


def test_shadowed_update_descriptor_is_silent():
    assert (
        scan('const fd = fs.openSync(__filename, "r+"); function save(fd) { fs.writeSync(fd, "clean"); }', "javascript")
        == []
    )


@pytest.mark.parametrize(
    "source",
    [
        "function save(__filename) { fs.unlinkSync(__filename); }",
        "function save(process) { fs.unlinkSync(process.argv[1]); }",
        "const p = __filename; function save() { let p; fs.unlinkSync(p); }",
        "const p = __filename; { let p; fs.unlinkSync(p); }",
        "const p = __filename; function save(p): void { fs.unlinkSync(p); }",
    ],
)
def test_special_paths_uninitialized_locals_and_typed_parameters_shadow(source):
    assert scan(source, "typescript") == []


def test_function_parameter_scope_restores_outer_alias():
    assert scan("const p = __filename; function save(p) { fs.unlinkSync(p); } fs.unlinkSync(p);", "javascript")


def test_var_binding_is_function_scoped_not_block_scoped():
    assert scan("function save() { { var p = __filename; } fs.unlinkSync(p); }", "javascript")


@pytest.mark.parametrize("params", ["other = p", "other: p", "{p: other}"])
def test_parameter_references_and_property_keys_do_not_shadow_outer_alias(params):
    assert scan(f"const p = __filename; function save({params}) {{ fs.unlinkSync(p); }}", "typescript")
