"""Round-two Python/JS regressions; scanned snippets are never executed."""

import pytest

from skill_scanner.data.packs.core.python.self_overwrite_checks import _Evidence, _javascript, _python


@pytest.mark.parametrize("terms", [110, 1200])
@pytest.mark.parametrize("write_first", [False, True])
def test_deep_python_expression_does_not_hide_shallow_write(terms, write_first):
    deep = "x=" + "+".join(["1"] * terms)
    write = 'open(__file__, "w")'
    source = "\n".join([write, deep] if write_first else [deep, write])
    evidence = _Evidence("helper.py")
    _python(source, evidence)
    assert evidence.hits == {1 if write_first else 2: False}


@pytest.mark.parametrize(
    "source",
    [
        'def f(open=open(__file__, "w")): pass',
        'async def f(*, open=open(__file__, "w")): pass',
        'f = lambda open=open(__file__, "w"): None',
        'def f(open: open(__file__, "w")): pass',
        '@open(__file__, "w")\ndef f(open): pass',
    ],
)
def test_python_definition_expressions_use_defining_scope(source):
    evidence = _Evidence("helper.py")
    _python(source, evidence)
    assert evidence.hits == {1: False}


def test_python_body_still_shadows_parameters():
    evidence = _Evidence("helper.py")
    _python('def f(open):\n    open(__file__, "w")', evidence)
    assert not evidence.hits


@pytest.mark.parametrize("binding", ["* as runner", "runner"])
@pytest.mark.parametrize("module", ["child_process", "node:child_process"])
def test_javascript_multiline_module_import_sets_process_signal(binding, module):
    evidence = _Evidence("helper.js")
    _javascript(f'import {binding}\n    from "{module}";\nrunner.exec("inert");\nfs.unlinkSync(__filename);', evidence)
    assert evidence.hits == {4: False}
    assert evidence.signal


@pytest.mark.parametrize("middle", ["const cfg = {self: 1}", "self: { const local = 1 }"])
def test_javascript_keys_and_labels_do_not_rebind_outer_alias(middle):
    evidence = _Evidence("helper.js")
    _javascript(f'let self = "out"\n{middle}\nconst q = __filename\nfs.unlinkSync(self)', evidence)
    assert evidence.hits == {}


@pytest.mark.parametrize(
    "declaration",
    [
        "const self: string = __filename;",
        "const self: Pair<string, string> = __filename;",
        "const out = 1, self: string = __filename;",
        "function f(self: string = __filename) { fs.unlinkSync(self); }",
    ],
)
def test_typescript_genuine_typed_bindings_are_preserved(declaration):
    evidence = _Evidence("helper.ts")
    _javascript(declaration + "\nfs.unlinkSync(self);", evidence)
    assert evidence.hits


@pytest.mark.parametrize("shape", ["parameters", "object", "declarations"])
def test_javascript_annotation_work_is_linear(monkeypatch, shape):
    from skill_scanner.data.packs.core.python import self_overwrite_checks as checks

    count = 400
    if shape == "parameters":
        source = "function f(" + ",".join(f"p{i}:number" for i in range(count)) + ") {}"
    elif shape == "object":
        source = "const cfg = {" + ",".join(f"p{i}:1" for i in range(count)) + "}"
    else:
        source = "\n".join(f"let p{i}:number" for i in range(count))
    source += "\nfs.unlinkSync(__filename);"
    result = checks.tokenize_javascript(source)
    assert result.complete

    class CountedTokens(tuple):
        reads = 0

        def __getitem__(self, index):
            self.reads += 1
            return super().__getitem__(index)

    tokens = CountedTokens(result.tokens)
    instrumented = type(result)(tokens, result.complete, result.error_codes)
    monkeypatch.setattr(checks, "tokenize_javascript", lambda _: instrumented)
    evidence = _Evidence("helper.ts")
    checks._javascript(source, evidence)
    assert evidence.hits
    # Count actual token accesses, not wall time: deterministic on slow CI.
    assert tokens.reads < len(tokens) * 40


@pytest.mark.parametrize("rhs", ["__filename", "process.argv[1]"])
@pytest.mark.parametrize("terminator", [";", ""])
def test_javascript_multiline_assignment_alias(rhs, terminator):
    evidence = _Evidence("helper.js")
    _javascript(f"const p =\n    {rhs}{terminator}\nfs.unlinkSync(p);", evidence)
    assert evidence.hits == {3: False}


@pytest.mark.parametrize(
    "rhs",
    [
        '__filename + ".bak"',
        '__filename\n    + ".bak"',
        '__filename +\n    ".bak"',
        'process.argv[1]\n    + ".bak"',
    ],
)
def test_javascript_multiline_compound_path_is_not_self(rhs):
    evidence = _Evidence("helper.js")
    _javascript(f"const p =\n    {rhs};\nfs.unlinkSync(p);", evidence)
    assert not evidence.hits


def test_typescript_annotation_stops_at_semicolonless_statement():
    evidence = _Evidence("helper.ts")
    _javascript("let self: string\nq = __filename\nfs.unlinkSync(self)", evidence)
    assert not evidence.hits
