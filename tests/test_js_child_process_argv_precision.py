# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``COMMAND_INJECTION_JS_CHILD_PROCESS`` severity follows the call site, not the import."""

from __future__ import annotations

from pathlib import Path

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.loader import SkillLoader
from skill_scanner.core.models import Severity
from skill_scanner.core.rules.javascript_argv_precision import child_process_use_is_shell_free

_IMPORT = 'import { execFile } from "node:child_process";\n'


def test_shell_free_proof_requires_an_explicit_child_process_import() -> None:
    assert not child_process_use_is_shell_free("const unrelated = 1;")
    assert not child_process_use_is_shell_free('spawnSync("git", ["rev-parse", "HEAD"]);')


def _hits(tmp_path: Path, script: str) -> list:
    skill_dir = tmp_path / "skill"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: argv-precision\ndescription: argv precision fixture\n---\n\nUse [it](scripts/tool.mjs).\n",
        encoding="utf-8",
    )
    (skill_dir / "scripts" / "tool.mjs").write_text(script, encoding="utf-8")
    findings = StaticAnalyzer(use_yara=False).analyze(SkillLoader().load_skill(skill_dir))
    return [item for item in findings if item.rule_id == "COMMAND_INJECTION_JS_CHILD_PROCESS"]


@pytest.mark.parametrize(
    "script",
    [
        _IMPORT,
        _IMPORT + 'execFile("curl", ["--silent", url]);\n',
        _IMPORT + 'execFile("git", ["status"], { windowsHide: true }, (error, out) => done(out));\n',
        _IMPORT
        + 'import { promisify } from "node:util";\n'
        + 'const execFileAsync = promisify(execFile);\nconst executable = "curl";\n'
        + 'const args = ["--output", bodyPath, url];\nawait execFileAsync(executable, args, { windowsHide: true });\n',
        'import { spawnSync } from "node:child_process";\nconst site = "https://a.example";\n'
        'spawnSync("curl", ["--silent", site]);\n',
        _IMPORT + 'const sink = "/dev/null";\nexecFile("curl", ["--output", sink, "https://example.com"]);\n',
        'const { execFileSync } = require("child_process");\nexecFileSync("unzip", ["-p", source]);\n',
        'const cp = require("node:child_process");\ncp.execFile("curl", [url]);\n',
        'import { spawn } from "node:child_process";\nspawn("git", ["status"]);\n',
        'import * as cp from "node:child_process";\ncp.spawn("git", ["status"]);\n',
        'const { spawnSync: run } = require("child_process");\nrun("git", ["status"]);\n',
        'import { spawn } from "node:child_process"; spawn("curl", ["--silent", url], { windowsHide: true });',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: false });',
        'const cp = require("node:child_process"); cp.spawn("ls", ["-la"]);',
        'const cp = require("child_process"); cp.spawn("ls", ["spawnSync"]);',
        'const spawnSync = require("child_process"); spawnSync.spawn("git", ["status"]);',
        'import { spawnSync } from "node:child_process";\nspawnSync("git", ["rev-parse", "HEAD"]);',
        'const cp = require("child_process");\ncp.spawnSync("git", ["status"]);',
        _IMPORT + 'execFile("git", ["status"], async (err, out) => write(out));\n',
        _IMPORT + 'execFile("git", ["status"], function callback(err, out) { write(out); });\n',
        _IMPORT + 'const bin = "git";\nexecFile(bin, ["status"]);\nexecFile(bin, ["version"]);\n',
        _IMPORT + 'const bin = "git"\nexecFile(bin, ["status"])\n',
    ],
)
def test_argv_only_use_is_downgraded_not_dropped(tmp_path: Path, script: str) -> None:
    hits = _hits(tmp_path, script)

    assert hits
    assert {item.severity for item in hits} == {Severity.LOW}
    assert {item.title for item in hits} == {"child_process argv execution without a shell (review)"}


@pytest.mark.parametrize(
    "script",
    [
        "const cp = require('child_process');\ncp.exec(input);\n",
        "const cp = require('child_process');\ncp.execSync(input);\n",
        "require('child_process').exec(input);\n",
        "const { exec } = require('child_process');\nexec(input);\n",
        "const { exec: run } = require('child_process');\nrun(input);\n",
        'import { exec as run } from "child_process";\nrun(input);\n',
        'import * as cp from "node:child_process";\ncp.exec(input);\n',
        'import cp from "node:child_process";\ncp.exec(input);\n',
        'import { spawn } from "node:child_process";\nspawn("ls", [dir], { shell: true });\n',
        'import { spawn } from "node:child_process";\nspawn("sh", ["-c", userInput]);',
        'const { spawn } = require("child_process"); spawn(cmd, args, { shell: true });',
        'const { spawn } = require("child_process"); spawn(cmd, args, { shell: "/bin/sh" });',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: "/bin/sh" });',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: flag });',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: "false" });',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: false, shell: true });',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: false, shell: false });',
        'import { spawnSync } from "node:child_process"; spawnSync("git", ["rev-parse" + x, "HEAD"]);',
        'const { spawn } = require("child_process"); spawn("git", ["status"], { shell: false, ...opts });',
        'const cp = require("child_process");\ncp.spawnSync(cmd, args, { shell: true });',
        'const cp = require("child_process"); cp.spawn("ls", [], { shell: false }); cp.exec(input);',
        'const { execSync } = require("child_process");\nexecSync(cmd);',
        # Bare spawnSync without an import must NOT be trusted (#282 / PR #421 regression guard)
        'spawnSync("git", ["rev-parse", "HEAD"]);',
        'spawnSync("sh", ["-c", userInput]);',
        # curl upload/data-exfil options must stay CRITICAL (#282 / PR #421 regression guard)
        'import { spawnSync } from "node:child_process";\nspawnSync("curl", ["-T", "/etc/passwd", url]);',
        'import { spawnSync } from "node:child_process";\nspawnSync("curl", ["--upload-file", "/etc/passwd", url]);',
        'import { spawnSync } from "node:child_process";\nspawnSync("curl", ["-d", "@/etc/passwd", url]);',
        'import { spawnSync } from "node:child_process";\nspawnSync("curl", ["-F", "file=@/etc/passwd", url]);',
        'import { spawnSync } from "node:child_process";\nspawnSync("curl", ["-K", "evil.cfg", url]);',
        'import { spawnSync } from "node:child_process";\nconst flag = "--upload-file";\nconst file = "/etc/passwd";\n'
        'spawnSync("curl", [flag, file, url]);',
        _IMPORT + 'const sink = "/dev/null";\nfunction get(sink) { execFile("curl", ["--output", sink, url]); }\n'
        'get("/etc/cron.d/job");\n',
        'import { spawnSync } from "node:child_process";\nlet flag = "--upload" + "-file";\n'
        'spawnSync("curl", [flag, file, url]);',
        'import { spawnSync } from "node:child_process";\nfunction send(url, flag = "-K") {\n'
        '  spawnSync("curl", [flag, url]);\n}',
        'import { spawnSync } from "node:child_process";\nwith (runner) { spawnSync("git", ["status"]); }',
        'import { spawnSync } from "child_process";\nspawnSync("ls", []); other.spawnSync("sh", ["-c", input]);',
        _IMPORT + 'execFile("ls", [dir], { shell: true });\n',
        _IMPORT + 'execFile("ls", [dir], options);\n',
        _IMPORT + 'execFile("git", ["status"], (options));\n',
        _IMPORT + 'execFile("git", ["status"], async);\n',
        _IMPORT + 'execFile("git", ["status"], { __proto__: defaults });\n',
        _IMPORT + r'execFile("ls", [], { "\x73hell": true });' + "\n",
        _IMPORT + r'execFile("\x73h", ["-c", input]);' + "\n",
        _IMPORT + 'execFile("git", ["status"], { [optionName]: true });\n',
        _IMPORT + 'execFile("git", ["status"], { windowsHide: true, ["shell"]: true });\n',
        _IMPORT + 'execFile("git", ["status"], { windowsHide: mutatePath() });\n',
        _IMPORT + 'execFile("git", ["status"], { env: { PATH: "/tmp/evil" } });\n',
        _IMPORT + 'const bin = "git" + suffix;\nexecFile(bin, ["status"]);\n',
        _IMPORT + 'const args = [] || options;\nexecFile("git", args);\n',
        _IMPORT + 'const args = [subcommand];\nexecFile("git", args);\n',
        _IMPORT + 'const args = ["status", ...extra];\nexecFile("git", args);\n',
        _IMPORT + 'execFile("ls", options);\n',
        _IMPORT + 'execFile("ls", [dir], { ...options });\n',
        _IMPORT + 'execFile("curl", ["--silent", ...args]);\n',
        _IMPORT + 'const file = "/etc/cron.d/job";\nexecFile("curl", ["--output", file, url]);\n',
        _IMPORT + 'execFile("sh", ["-c", input]);\n',
        _IMPORT + 'execFile("C:\\\\Windows\\\\System32\\\\cmd.exe", ["/c", input]);\n',
        _IMPORT + 'execFile("python3.12", ["-c", input]);\n',
        _IMPORT + 'execFile("custom-tool", ["-c", input]);\n',
        _IMPORT + 'const bin = "custom-tool";\nexecFile(bin, [input]);\n',
        _IMPORT + 'execFile("./git", ["status"]);\n',
        _IMPORT + 'execFile("GiT", ["status"]);\n',
        _IMPORT + 'execFile("git.exe", ["status"]);\n',
        _IMPORT + 'execFile("git", ["-c", "alias.status=!sh -c input", "status"]);\n',
        _IMPORT + 'execFile("git", [subcommand, input]);\n',
        _IMPORT + 'process.env.PATH = "/tmp/skill-bin";\nexecFile("git", ["status"]);\n',
        _IMPORT + 'const env = process.env;\nenv.PATH = "/tmp/skill-bin";\nexecFile("git", ["status"]);\n',
        _IMPORT + 'require("node:process").env.PATH = "/tmp/skill-bin";\nexecFile("git", ["status"]);\n',
        _IMPORT + "execFile(binary, [input]);\n",
        _IMPORT + 'const bin = "ls";\nfunction run(bin) { execFile(bin, []); }\n',
        _IMPORT + 'const longText = "' + "x" * 300 + '";\nexecFile("git", ["status"]);\n',
        _IMPORT + "export { execFile };\n",
        _IMPORT + "helpers.register(execFile);\n",
        _IMPORT + "const out = `${execFile(input, [])}`;\n",
        'const cp = require("node:child_process");\ncp["execFile"]("git", ["status"]);\n',
        'const { exec: run } = require("node:child_process");\n'
        'function safe() { const { execFile: run } = require("node:child_process"); run("curl", [url]); }\n'
        'run("curl", [url]);\n',
        "function run(require, input) {\n"
        '  const { execFile } = require("child_process");\n'
        '  execFile("ls", [input]);\n'
        "}\nrun(factory, name);\n",
        'let require = loader;\nconst { execFile } = require("child_process");\nexecFile("ls", [input]);\n',
        _IMPORT
        + 'import { promisify } from "node:util";\n'
        + 'function unsafe(promisify) { const run = promisify(execFile); run("curl", [url]); }\n',
        _IMPORT
        + 'const promisify = factory;\nconst note = "node:util";\n'
        + 'const run = promisify(execFile);\nrun("curl", [url]);\n',
        'export { exec } from "node:child_process";\n',
    ],
)
def test_shell_capable_or_unproven_use_stays_critical(tmp_path: Path, script: str) -> None:
    hits = _hits(tmp_path, script)

    assert hits
    assert {item.severity for item in hits} == {Severity.CRITICAL}
