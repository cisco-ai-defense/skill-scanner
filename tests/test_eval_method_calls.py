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


def test_javascript_method_named_eval_is_not_flagged(tmp_path: Path) -> None:
    # The method definition ``eval(x) { ... }`` is left as is; only the call is checked here.
    source = "const compiler = makeCompiler();\ncompiler.eval('1+1');\n"

    assert _eval_lines(tmp_path, "run.js", source) == []


def test_builtin_eval_is_still_flagged(tmp_path: Path) -> None:
    assert _eval_lines(tmp_path / "a", "run.py", "def run(x):\n    return eval(x)\n") == [2]


def test_eval_through_global_objects_is_still_flagged(tmp_path: Path) -> None:
    assert _eval_lines(tmp_path / "b", "run.py", "import builtins\nbuiltins.eval(x)\n") == [2]
    assert _eval_lines(tmp_path / "c", "run.js", "const y = userInput;\nglobalThis.eval(y);\n") == [2]
    assert _eval_lines(tmp_path / "d", "run.js", "const y = userInput;\nwindow.eval(y);\n") == [2]
    assert _eval_lines(tmp_path / "e", "run.js", "const y = userInput;\neval(y);\n") == [2]
