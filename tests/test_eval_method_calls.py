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

"""COMMAND_INJECTION_EVAL flags the eval builtin, not methods or definitions named eval."""

from pathlib import Path

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.loader import SkillLoader

_SKILL_MD = "---\nname: repro-skill\ndescription: Repro for a method named eval flagged as the builtin.\n---\n\n# Repro\n\nRun it.\n"


def _eval_lines(tmp_path: Path, filename: str, source: str) -> list[int | None]:
    skill_dir = tmp_path / "skill"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(_SKILL_MD)
    (skill_dir / "scripts" / filename).write_text(source)
    skill = SkillLoader().load_skill(skill_dir)
    return sorted(
        f.line_number
        for f in StaticAnalyzer().analyze(skill)
        if f.rule_id == "COMMAND_INJECTION_EVAL" and f.file_path == f"scripts/{filename}"
    )


def test_python_method_named_eval_is_not_flagged(tmp_path: Path) -> None:
    source = (
        "class Evaluator:\n"
        "    def eval(self, expression: str) -> int:\n"
        '        a, b = expression.split("+")\n'
        "        return int(a) + int(b)\n"
        "\n"
        'print(Evaluator().eval("1+1"))\n'
    )

    assert _eval_lines(tmp_path, "run.py", source) == []


def test_javascript_method_named_eval_is_still_flagged(tmp_path: Path) -> None:
    # In JavaScript any receiver can be the global object (self in web workers, an alias),
    # so .eval( stays flagged there; only Python excludes methods and definitions named eval.
    source = "const compiler = makeCompiler();\ncompiler.eval('1+1');\n"

    assert _eval_lines(tmp_path, "run.js", source) == [2]


def test_builtin_eval_is_still_flagged(tmp_path: Path) -> None:
    assert _eval_lines(tmp_path / "a", "run.py", "def run(x):\n    return eval(x)\n") == [2]


def test_eval_through_global_objects_is_still_flagged(tmp_path: Path) -> None:
    assert _eval_lines(tmp_path / "b", "run.py", "import builtins\nbuiltins.eval(x)\n") == [2]
    assert _eval_lines(tmp_path / "c", "run.js", "const y = userInput;\nglobalThis.eval(y);\n") == [2]
    assert _eval_lines(tmp_path / "d", "run.js", "const y = userInput;\nwindow.eval(y);\n") == [2]
    assert _eval_lines(tmp_path / "e", "run.js", "const y = userInput;\neval(y);\n") == [2]


@pytest.mark.parametrize(
    ("filename", "source", "expected"),
    [
        ("run.js", "const u = userInput;\nself.eval(u);\n", [2]),
        ("run.js", "const u = userInput;\nthis.eval(u);\n", [2]),
        ("run.js", "const u = userInput;\nparent.eval(u);\n", [2]),
        ("run.js", "const u = userInput;\nframes.eval(u);\n", [2]),
        ("run.js", "const u = userInput;\nconst w = window; w.eval(u);\n", [2]),
        ("run.js", "const u = userInput;\nglobalThis\n  .eval(u);\n", [3]),
        ("run.ts", "const u: string = userInput;\nself.eval(u);\n", [2]),
    ],
)
def test_javascript_eval_through_any_receiver_is_flagged(
    tmp_path: Path, filename: str, source: str, expected: list[int]
) -> None:
    # No receiver allowlist can cover aliases, so .eval( stays flagged outside Python.
    assert _eval_lines(tmp_path, filename, source) == expected


def test_python_eval_definition_with_extra_spaces_or_async_is_not_flagged(tmp_path: Path) -> None:
    assert _eval_lines(tmp_path / "a", "run.py", "def  eval(x):\n    return x\n") == []
    assert _eval_lines(tmp_path / "b", "run.py", "async def eval(x):\n    return x\n") == []


def test_python_method_call_named_eval_is_not_flagged_but_builtins_is(tmp_path: Path) -> None:
    assert _eval_lines(tmp_path / "a", "run.py", "result = compiler.eval(user_input)\n") == []
    assert _eval_lines(tmp_path / "b", "run.py", "__builtins__.eval(x)\n") == [1]


def test_python_builtin_eval_after_comment_ending_in_period_is_flagged(tmp_path: Path) -> None:
    source = "def run(x):\n    # Evaluate the input.\n    return eval(x)\n"
    assert _eval_lines(tmp_path, "run.py", source) == [3]


def test_python_method_eval_and_builtin_eval_on_same_line_is_flagged(tmp_path: Path) -> None:
    source = "compiler.eval(x); eval(x)\n"
    assert _eval_lines(tmp_path, "run.py", source) == [1]


def test_python_method_eval_in_script_referenced_from_skill_md_is_not_flagged(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skill"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: repro-skill\n"
        "description: Repro for a referenced Python script with a method named eval.\n"
        "---\n\n"
        "# Repro\n\n"
        "See [helper](scripts/helper.py) for compilation.\n"
    )
    (skill_dir / "scripts" / "helper.py").write_text(
        "def compile_doc(compiler, expr):\n    return compiler.eval(expr)\n"
    )
    skill = SkillLoader().load_skill(skill_dir)
    eval_findings = [f for f in StaticAnalyzer().analyze(skill) if f.rule_id == "COMMAND_INJECTION_EVAL"]
    assert eval_findings == []


def test_python_typst_compiler_eval_class_method_is_not_flagged(tmp_path: Path) -> None:
    source = "import typst\nresult = typst.Compiler.eval(expr)\nCompiler.eval(expr)\n"
    assert _eval_lines(tmp_path, "run.py", source) == []


def test_unparseable_python_falls_back_to_regex_filter(tmp_path: Path) -> None:
    method_only = "def broken(:\n    compiler.eval(x)\n"
    assert _eval_lines(tmp_path / "a", "run.py", method_only) == []

    mixed_line = "def broken(:\n    compiler.eval(x); eval(x)\n"
    assert _eval_lines(tmp_path / "b", "run.py", mixed_line) == [2]

    after_comment = "def broken(:\n    # Evaluate the input.\n    eval(x)\n"
    assert _eval_lines(tmp_path / "c", "run.py", after_comment) == [3]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import builtins as b\nb.eval(x)\n", [2]),
        ("import builtins\nb = builtins\nb.eval(x)\n", [3]),
        ("b = __builtins__\nb.eval(x)\n", [2]),
        ("import sys\nsys.modules['built' + 'ins'].eval(x)\n", [2]),
        ("__import__('built' + 'ins').eval(x)\n", [1]),
        ("from importlib import import_module\nimport_module('built' + 'ins').eval(x)\n", [2]),
        ("runner.eval = eval\nrunner.eval(x)\n", [2]),
        ("import builtins as b\nb.eval(x)\nprint 'python 2'\n", [2]),
    ],
)
def test_python_builtin_eval_through_an_alias_is_flagged(tmp_path: Path, source: str, expected: list[int]) -> None:
    assert _eval_lines(tmp_path, "run.py", source) == expected


def test_python_method_eval_next_to_the_word_eval_is_not_flagged(tmp_path: Path) -> None:
    source = "import torch\n\n# Switch to eval mode.\nmodel.eval()  # eval\n"
    assert _eval_lines(tmp_path, "run.py", source) == []


@pytest.mark.parametrize(
    ("source", "count"),
    [
        ('import importlib as il\nb = getattr(il, "import_" + "module")("built" + "ins")\nb.eval(user_input)\n', 1),
        ('import importlib as il\nread = getattr\nb = read(il, name)("built" + "ins")\nb.eval(user_input)\n', 1),
        ('import importlib.metadata\nmode = getattr(model, "mode", None)\nmodel.eval(user_input)\n', 0),
        ("import torch\nvalue = getattr(model, name)\nmodel.eval(user_input)\n", 0),
    ],
    ids=["computed-name", "renamed-getattr", "plain-getattr", "no-importlib"],
)
def test_receiver_that_can_be_the_builtins_module_is_reported(make_skill, source, count):
    findings = StaticAnalyzer(use_yara=False).analyze(make_skill({"scripts/main.py": source}))

    assert len([finding for finding in findings if finding.rule_id == "COMMAND_INJECTION_EVAL"]) == count
