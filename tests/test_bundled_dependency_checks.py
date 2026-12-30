# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Source-only structural checks; fixture code is never executed."""

from pathlib import Path

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.models import Severity, Skill, SkillFile, SkillManifest
from skill_scanner.core.scan_policy import ScanPolicy
from skill_scanner.data import DATA_DIR
from skill_scanner.data.packs.core.python.bundled_dependency_checks import check_bundled_dependencies


def make_skill(files, instructions="Use the supplied data."):
    root = Path("/inert-skill")
    return Skill(
        root,
        SkillManifest("fixture", "Inert structural fixture"),
        root / "SKILL.md",
        instructions,
        files=[SkillFile(root / p, p, lang, content=text) for p, lang, text in files],
    )


def test_bundled_node_modules_reports_path_and_count():
    skill = make_skill(
        [
            ("node_modules/demo/index.js", "javascript", "export const value = 1;"),
            ("node_modules/demo/package.json", "other", "{}"),
        ]
    )
    findings = check_bundled_dependencies(skill)
    assert len(findings) == 1
    assert findings[0].rule_id == "SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].file_path == "node_modules"
    assert findings[0].metadata["file_count"] == 2


def test_documented_entrypoint_importing_bundled_code_is_high():
    skill = make_skill(
        [
            ("scripts/helper.js", "javascript", 'const demo = require("demo");'),
            ("scripts/node_modules/demo/index.js", "javascript", "module.exports = {};"),
        ],
        "Run `node scripts/helper.js` to prepare the report.",
    )
    finding = check_bundled_dependencies(skill)[0]
    assert finding.severity == Severity.HIGH
    assert finding.metadata["entrypoint"] == "scripts/helper.js"


@pytest.mark.parametrize(
    "tree,language,name",
    [
        ("site-packages", "python", "demo.py"),
        ("vendor", "python", "demo.py"),
        ("vendor", "bash", "demo.sh"),
        ("vendor", "binary", "demo.so"),
    ],
)
def test_executable_dependency_tree(tree, language, name):
    findings = check_bundled_dependencies(make_skill([(f"lib/{tree}/{name}", language, "inert")]))
    assert findings[0].file_path == f"lib/{tree}"
    assert findings[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "files",
    [
        [("package.json", "other", '{"dependencies":{"demo":"1.0.0"}}')],
        [("vendor/readme.md", "markdown", "Only documentation.")],
        [("site-packages/data.json", "other", "{}")],
        [("scripts/helper.py", "python", 'open("different.txt", "w")')],
        [("scripts/build.sh", "bash", "rm -rf dist/")],
        [("node_modules-not-really/demo.js", "javascript", "const x = 1;")],
    ],
)
def test_no_tree_or_data_only_vendor_is_silent(files):
    assert check_bundled_dependencies(make_skill(files)) == []


@pytest.mark.parametrize(
    "instruction,source",
    [
        ("See scripts/helper.js for reference.", 'require("demo");'),
        ("Do not run `node scripts/helper.js`.", 'require("demo");'),
        ("Run `node scripts/helper.js`.", 'require("other");'),
        ("Run `node scripts/helper.js`.", '// require("demo");'),
        ("Run `node scripts/helper.js`.", 'const text = "require(\\"demo\\")";'),
        ("Run `node scripts/helper.js.bak`.", 'require("demo");'),
    ],
)
def test_presence_is_not_proof_of_documented_import(instruction, source):
    skill = make_skill(
        [("scripts/helper.js", "javascript", source), ("node_modules/demo/index.js", "javascript", "const x = 1;")],
        instruction,
    )
    assert check_bundled_dependencies(skill)[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "source,path",
    [
        ('import demo from "./node_modules/demo/index.js";', "helper.js"),
        ('import demo from "demo";', "helper.ts"),
        ("import vendor.demo", "helper.py"),
        ('import sys\nsys.path.insert(0, "vendor")\nimport demo', "helper.py"),
    ],
)
def test_direct_imports(source, path):
    tree = "vendor" if path.endswith(".py") else "node_modules"
    dep = "demo.py" if tree == "vendor" else "demo/index.js"
    language = "python" if path.endswith(".py") else "typescript" if path.endswith(".ts") else "javascript"
    command = "python" if language == "python" else "tsx" if language == "typescript" else "node"
    skill = make_skill([(path, language, source), (f"{tree}/{dep}", language, "pass")], f"Run `{command} {path}`.")
    assert check_bundled_dependencies(skill)[0].severity == Severity.HIGH


@pytest.mark.parametrize("module", ["demo", "./node_modules/demo"])
def test_documented_native_node_import_is_high(module):
    skill = make_skill(
        [
            ("helper.js", "javascript", f'require("{module}");'),
            ("node_modules/demo.node", "binary", "inert native-module placeholder"),
        ],
        "Run `node helper.js`.",
    )
    finding = check_bundled_dependencies(skill)[0]
    assert finding.severity == Severity.HIGH
    assert finding.metadata["entrypoint"] == "helper.js"


def test_documented_bash_sourcing_bundled_code_is_high():
    skill = make_skill(
        [("helper.sh", "bash", "source ./vendor/library.sh"), ("vendor/library.sh", "bash", "VALUE=1")],
        "Run `bash helper.sh`.",
    )
    assert check_bundled_dependencies(skill)[0].severity == Severity.HIGH


@pytest.mark.parametrize(
    "instruction,expected",
    [
        ("You must not run node helper.js", Severity.MEDIUM),
        ("You should not run `node helper.js`.", Severity.MEDIUM),
        ("Run node helper.js to generate an example report", Severity.HIGH),
        ("Example: `node helper.js`", Severity.MEDIUM),
        ("For example, `node helper.js`", Severity.MEDIUM),
        ("Do not, under any circumstances, run node helper.js", Severity.MEDIUM),
        ("Do not run node unused.js; run node helper.js instead.", Severity.HIGH),
        ("Example: node unused.js; run node helper.js for the report.", Severity.HIGH),
        ("Run node helper.js; avoid using the example report in production.", Severity.HIGH),
        ("Never run node helper.js; run node helper.js.bak instead.", Severity.MEDIUM),
        ("Do not run node helper.js; run node helper.js after review.", Severity.HIGH),
    ],
)
def test_documented_entrypoint_classifies_matched_command_clause(instruction, expected):
    skill = make_skill(
        [("helper.js", "javascript", 'require("demo");'), ("node_modules/demo/index.js", "javascript", "// inert")],
        instruction,
    )
    assert check_bundled_dependencies(skill)[0].severity == expected


@pytest.mark.parametrize(
    "source",
    [
        "cat <<'EOF'\nsource vendor/demo.sh\nEOF\n",
        'cat <<"EOF"\nsource vendor/demo.sh\nEOF\n',
        "cat <<EOF\nsource vendor/demo.sh\nEOF\n",
        "cat <<-EOF\n\tsource vendor/demo.sh\n\tEOF\n",
        "cat <<FIRST <<'SECOND'\ninert\nFIRST\nsource vendor/demo.sh\nSECOND\n",
        "cat <<'EOF'\n'unbalanced heredoc data\nEOF\ncat <<NEXT\nsource vendor/demo.sh\nNEXT\n",
    ],
)
def test_bash_heredoc_source_text_does_not_raise_severity(source):
    skill = make_skill(
        [("helper.sh", "bash", source), ("vendor/demo.sh", "bash", "# inert")],
        "Run `bash helper.sh`.",
    )
    assert check_bundled_dependencies(skill)[0].severity == Severity.MEDIUM


@pytest.mark.parametrize(
    "prefix",
    [
        "cat <<'EOF'\ninert\nEOF\n",
        "cat <<-EOF\n\tinert\n\tEOF\n",
        'grep x <<< "hello"\n',
        "n=$((1<<2))\n",
        'printf "%s" "<<EOF"\n',
        "# cat <<EOF\n",
    ],
)
def test_bash_real_source_after_heredoc_or_lookalike_is_high(prefix):
    skill = make_skill(
        [("helper.sh", "bash", prefix + "source vendor/demo.sh\n"), ("vendor/demo.sh", "bash", "# inert")],
        "Run `bash helper.sh`.",
    )
    assert check_bundled_dependencies(skill)[0].severity == Severity.HIGH


def test_type_only_import_does_not_raise_severity():
    skill = make_skill(
        [
            ("helper.ts", "typescript", 'import type {Demo} from "demo";'),
            ("node_modules/demo/index.js", "javascript", "const x = 1;"),
        ],
        "Run `tsx helper.ts`.",
    )
    assert check_bundled_dependencies(skill)[0].severity == Severity.MEDIUM


def test_outermost_tree_count_and_deterministic_id():
    skill = make_skill(
        [
            ("node_modules/demo/index.js", "javascript", "const x = 1;"),
            ("node_modules/demo/node_modules/other/index.js", "javascript", "const x = 1;"),
        ]
    )
    first = check_bundled_dependencies(skill)
    assert len(first) == 1
    assert first[0].metadata["file_count"] == 2
    assert first[0].id == check_bundled_dependencies(skill)[0].id


@pytest.mark.parametrize("preset", ["default", "strict", "low_noise", "quiet", "permissive"])
def test_policy_presets_keep_structural_findings(preset):
    policy = ScanPolicy.from_yaml(DATA_DIR / f"{preset}_policy.yaml")
    skill = make_skill(
        [("node_modules/demo/index.js", "javascript", "const x = 1;"), ("helper.py", "python", 'open(__file__, "w")')]
    )
    rules = {f.rule_id for f in StaticAnalyzer(policy=policy).analyze(skill)}
    assert {"SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE", "SCRIPT_SELF_OVERWRITE"} <= rules


def test_rules_can_be_explicitly_disabled():
    policy = ScanPolicy.from_yaml(DATA_DIR / "default_policy.yaml")
    policy.disabled_rules.update(["SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE", "SCRIPT_SELF_OVERWRITE"])
    skill = make_skill(
        [("node_modules/demo/index.js", "javascript", "const x = 1;"), ("helper.py", "python", 'open(__file__, "w")')]
    )
    rules = {f.rule_id for f in StaticAnalyzer(policy=policy).analyze(skill)}
    assert not {"SUPPLY_CHAIN_BUNDLED_DEPENDENCY_TREE", "SCRIPT_SELF_OVERWRITE"} & rules
