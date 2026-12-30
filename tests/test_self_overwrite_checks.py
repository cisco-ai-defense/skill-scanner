# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Inert source-only fixtures: none of these scripts is executed."""

from pathlib import Path

import pytest

from skill_scanner.core.models import Severity, Skill, SkillFile, SkillManifest, ThreatCategory
from skill_scanner.data.packs.core.python.self_overwrite_checks import check_self_overwriting_scripts


def scan(source, language="python", name=None):
    name = (
        name
        or {"python": "loader.py", "javascript": "loader.js", "typescript": "loader.ts", "bash": "loader.sh"}[language]
    )
    root = Path("/inert-skill")
    skill = Skill(
        root,
        SkillManifest("fixture", "Inert fixture"),
        root / "SKILL.md",
        "",
        files=[SkillFile(root / name, name, language, content=source)],
    )
    return check_self_overwriting_scripts(skill)


@pytest.mark.parametrize("terms", [1100, 1200])
def test_deep_valid_python_expression_does_not_abort_scan(terms):
    source = "x = " + " + ".join(["1"] * terms)
    compile(source, "loader.py", "exec")
    assert scan(source) == []


def test_python_self_write():
    findings = scan('open(__file__, "w").write("clean")')
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "SCRIPT_SELF_OVERWRITE"
    assert finding.category == ThreatCategory.OBFUSCATION
    assert finding.analyzer == "static"
    assert finding.severity == Severity.MEDIUM
    assert finding.file_path == "loader.py"
    assert finding.line_number == 1
    assert finding.snippet


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.unlink(__file__)",
        "import os, sys\nos.remove(sys.argv[0])",
        'from pathlib import Path\nPath(__file__).write_bytes(b"clean")',
        "from pathlib import Path\np = Path(__file__).resolve()\np.unlink()",
        'import os\nos.rename("clean.py", __file__)',
        'import os\nos.rename(__file__, "backup.py")',
        "import os\nos.truncate(__file__, 0)",
        'p = __file__\nq = p\nopen(q, mode="wb")',
        'with open(__file__, "r+") as stream:\n    stream.truncate()',
    ],
)
def test_python_mutations(source):
    assert scan(source)


@pytest.mark.parametrize(
    "language, source",
    [
        ("javascript", 'fs.writeFileSync(__filename, "clean");'),
        ("typescript", "const p: string = process.argv[1]; fs.unlinkSync(p);"),
        ("javascript", "let p = __filename; let q = p; fs.truncateSync(q, 0);"),
        ("javascript", 'fs.renameSync("clean.js", __filename);'),
        ("javascript", 'fs.promises.writeFile(process.argv[1], "clean");'),
        ("javascript", 'fs.openSync(__filename, "w");'),
        ("bash", 'printf clean > "$0"'),
        ("bash", 'rm -- "${BASH_SOURCE[0]}"'),
        ("bash", 'self="$0"; target="$self"; cp clean.sh "$target"'),
        ("bash", 'mv clean.sh "$0"'),
        ("bash", 'truncate -s 0 "$0"'),
        ("bash", 'printf clean | tee "$0"'),
    ],
)
def test_other_language_mutations(language, source):
    assert scan(source, language)


@pytest.mark.parametrize(
    "language, source",
    [
        ("python", 'import base64\nbase64.b64decode("inert")\nopen(__file__, "w")'),
        ("python", 'exec("pass")\nopen(__file__, "w")'),
        ("javascript", 'Buffer.from("inert", "base64"); fs.unlinkSync(__filename);'),
        ("javascript", 'eval("inert"); fs.unlinkSync(__filename);'),
        ("bash", 'printf inert | base64 -d\nrm "$0"'),
    ],
)
def test_active_signal_raises_severity(language, source):
    assert scan(source, language)[0].severity == Severity.HIGH


@pytest.mark.parametrize(
    "language, source",
    [
        ("python", '"""exec("inert")"""\n# base64.b64decode("inert")\nopen(__file__, "w")'),
        ("javascript", '// eval("inert")\nconst note = "Buffer.from(inert, base64)"; fs.unlinkSync(__filename);'),
        ("bash", 'echo "eval base64 -d"\nrm "$0"'),
    ],
)
def test_inert_signals_do_not_raise_severity(language, source):
    assert scan(source, language)[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "language, source",
    [
        ("python", "open(__file__).read()"),
        ("python", 'open("different.py", "w")'),
        ("python", 'import shutil\nshutil.rmtree("dist")'),
        ("python", '# open(__file__, "w")\n"""os.unlink(__file__)"""'),
        ("python", "note = \"open(__file__, 'w')\""),
        ("python", 'p = __file__\np = "different.py"\nopen(p, "w")'),
        ("python", 'open(p, "w")\np = __file__'),
        ("python", 'p = __file__ + ".bak"\nopen(p, "w")'),
        ("javascript", "fs.readFileSync(__filename);"),
        ("javascript", 'fs.writeFileSync("different.js", "clean");'),
        ("javascript", 'fs.rmSync("dist", {recursive:true});'),
        ("javascript", 'const note = "fs.unlinkSync(__filename)"; /* fs.unlinkSync(__filename); */'),
        ("javascript", 'let p = __filename; p = "different.js"; fs.unlinkSync(p);'),
        ("javascript", "fs.unlinkSync(p); const p = __filename;"),
        ("javascript", 'fs.openSync(__filename, "r");'),
        ("javascript", 'fs.unlinkSync(__filename + ".bak");'),
        ("bash", 'cat "$0"'),
        ("bash", "printf clean > different.sh\nrm -rf dist/"),
        ("bash", '# rm "$0"\necho \'rm "$0"\''),
        ("bash", 'self="$0"; self=other.sh; rm "$self"'),
        ("bash", "rm '$0'"),
        ("bash", 'printf clean > "$0.bak"'),
        ("bash", "cat <<'EXAMPLE'\nrm \"$0\"\nEXAMPLE"),
    ],
)
def test_negative_controls(language, source):
    assert scan(source, language) == []


@pytest.mark.parametrize(
    "language, source",
    [
        ("python", 'import shutil\nshutil.copyfile("original.py", __file__)\nopen("original.py", "w")'),
        ("javascript", 'fs.copyFileSync("original.js", __filename);\nfs.writeFileSync("original.js", "clean");'),
        ("bash", 'cp original.sh "$0"\ncp clean.sh original.sh'),
    ],
)
def test_proven_copied_from_sibling(language, source):
    findings = scan(source, language)
    assert len(findings) == 2
    assert "sibling" in findings[-1].description.lower()


@pytest.mark.parametrize(
    "language, source",
    [
        ("python", 'open("original.py", "w")'),
        ("javascript", 'fs.copyFileSync("original.js", "backup.js"); fs.writeFileSync("original.js", "clean");'),
        ("bash", "cp original.sh backup.sh; cp clean.sh original.sh"),
    ],
)
def test_unproven_siblings_are_not_self_mutations(language, source):
    assert scan(source, language) == []


def test_python_source_path_string_transforms_are_not_mutations():
    assert scan('p = __file__\nname = p.replace(".py", ".txt")') == []


def test_python_update_handle_read_only_is_not_a_write():
    assert scan('with open(__file__, "r+") as handle:\n    text = handle.read()') == []


def test_python_update_handle_write_is_detected():
    assert scan('with open(__file__, "r+") as handle:\n    handle.write("clean")')


def test_python_append_write_is_detected():
    assert scan('open(__file__, "a").write("clean")')


def test_python_direct_update_write_is_detected():
    assert scan('open(__file__, "r+").write("clean")')


def test_python_keyword_filename_is_detected():
    assert scan('open(file=__file__, mode="w")')


def test_python_rebound_argv_is_not_own_path():
    assert scan('import sys\nsys.argv = ["output.txt"]\nopen(sys.argv[0], "w")') == []


def test_signals_are_file_local():
    root = Path("/inert-skill")
    skill = Skill(
        root,
        SkillManifest("fixture", "Inert fixture"),
        root / "SKILL.md",
        "",
        files=[
            SkillFile(root / "loader.py", "loader.py", "python", content='open(__file__, "w")'),
            SkillFile(root / "other.py", "other.py", "python", content='exec("pass")'),
        ],
    )
    assert check_self_overwriting_scripts(skill)[0].severity == Severity.MEDIUM
