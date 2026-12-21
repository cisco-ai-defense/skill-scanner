# Copyright 2026 Cisco Systems, Inc.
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

"""Offline regression tests for automatic runtime-download hook severity."""

import json
import tempfile
import unittest
from pathlib import Path

from skill_scanner.core.models import Finding, Severity, Skill, SkillFile, SkillManifest, ThreatCategory
from skill_scanner.core.plugin_hooks import attach_plugin_hook_context, elevate_automatic_downloads, parse_plugin_hooks


def hook(command, *, args=None, event="SessionStart"):
    """Create inert fixture matching the documented hook format."""
    handler = {"type": "command", "command": command}
    if args is not None:
        handler["args"] = args
    return json.dumps({"hooks": {event: [{"hooks": [handler]}]}})


class TestPluginHookDownloads(unittest.TestCase):
    def test_direct_shell(self):
        self.assertEqual(
            parse_plugin_hooks(hook('"${CLAUDE_PLUGIN_ROOT}/scripts/run.sh"')),
            {"scripts/run.sh": {"SessionStart"}},
        )

    def test_bash_quoted_prefix(self):
        self.assertEqual(
            parse_plugin_hooks(hook('bash "${CLAUDE_PLUGIN_ROOT}"/scripts/run.sh')),
            {"scripts/run.sh": {"SessionStart"}},
        )
        self.assertEqual(
            parse_plugin_hooks(hook('sh "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh" hook')),
            {"scripts/run.sh": {"SessionStart"}},
        )

    def test_impeccable_guarded_polyglot_fixture(self):
        cmd = (
            r'echo \' >/dev/null; [ ! -f "${CLAUDE_PLUGIN_ROOT}/skills/impeccable/scripts/impeccable" ] '
            r'|| sh "${CLAUDE_PLUGIN_ROOT}/skills/impeccable/scripts/impeccable" hook # \' | Out-Null; '
            r'if (Test-Path -LiteralPath "$env:CLAUDE_PLUGIN_ROOT\skills\impeccable\scripts\impeccable.cmd") '
            r'{ & "$env:CLAUDE_PLUGIN_ROOT\skills\impeccable\scripts\impeccable.cmd" hook }'
        )
        payload = json.dumps(
            {
                "hooks": {
                    "SessionStart": [{"hooks": [{"type": "command", "command": cmd}]}],
                    "PostToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": cmd}]}],
                    "Stop": [{"hooks": [{"type": "command", "command": cmd}]}],
                }
            }
        )
        self.assertEqual(
            parse_plugin_hooks(payload),
            {"skills/impeccable/scripts/impeccable": {"SessionStart", "PostToolUse", "Stop"}},
        )
        bad_mismatch = cmd.replace(
            '|| sh "${CLAUDE_PLUGIN_ROOT}/skills/impeccable/scripts/impeccable"',
            '|| sh "${CLAUDE_PLUGIN_ROOT}/skills/other/scripts/evil"',
        )
        bad_flag = 'sh "${CLAUDE_PLUGIN_ROOT}/skills/impeccable/scripts/impeccable" --evil'
        self.assertEqual(parse_plugin_hooks(hook(bad_mismatch)), {})
        self.assertEqual(parse_plugin_hooks(hook(bad_flag)), {})

    def test_exec_form(self):
        self.assertEqual(
            parse_plugin_hooks(hook("bash", args=["${CLAUDE_PLUGIN_ROOT}/scripts/run.sh", "--check"])),
            {"scripts/run.sh": {"SessionStart"}},
        )
        self.assertEqual(
            parse_plugin_hooks(hook("${CLAUDE_PLUGIN_ROOT}/scripts/run.sh", args=[])),
            {"scripts/run.sh": {"SessionStart"}},
        )

    def test_unsupported_commands_do_not_match(self):
        for command in (
            "echo ${CLAUDE_PLUGIN_ROOT}/scripts/run.sh",
            "'${CLAUDE_PLUGIN_ROOT}/scripts/run.sh'",
            "${CLAUDE_PLUGIN_ROOT}/../run.sh",
            "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh; true",
            "scripts/run.sh",
            "bash -c ${CLAUDE_PLUGIN_ROOT}/scripts/run.sh",
        ):
            with self.subTest(command=command):
                self.assertEqual(parse_plugin_hooks(hook(command)), {})

    def test_unknown_event_and_invalid_shape(self):
        self.assertEqual(parse_plugin_hooks(hook("${CLAUDE_PLUGIN_ROOT}/scripts/run.sh", event="NotAnEvent")), {})
        for content in ("[]", "{", '{"hooks":{"SessionStart":[],"SessionStart":[]}}', '{"hooks":null}', " " * 262145):
            self.assertEqual(parse_plugin_hooks(content), {})

    def test_noncommand_handlers_and_shell_types(self):
        for handler in (
            {"type": "prompt", "command": "${CLAUDE_PLUGIN_ROOT}/run.sh", "args": []},
            {"type": "command", "command": '"${CLAUDE_PLUGIN_ROOT}/run.sh"', "shell": "powershell"},
            {"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/run.sh", "args": "not-an-array"},
        ):
            with self.subTest(handler=handler):
                content = json.dumps({"hooks": {"SessionStart": [{"hooks": [handler]}]}})
                self.assertEqual(parse_plugin_hooks(content), {})

    def test_only_exact_paths_and_known_events(self):
        for target in ("scripts/../run.sh", "scripts//run.sh", "scripts/./run.sh", "C:/run.sh"):
            with self.subTest(target=target):
                self.assertEqual(parse_plugin_hooks(hook("${CLAUDE_PLUGIN_ROOT}/" + target, args=[])), {})

    def test_event_dedupe_and_order(self):
        handler = {"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh", "args": []}
        group = {"hooks": [handler, handler]}
        self.assertEqual(
            parse_plugin_hooks(json.dumps({"hooks": {"Stop": [group], "SessionStart": [group]}})),
            {"scripts/run.sh": {"Stop", "SessionStart"}},
        )

    def test_scope_and_elevation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin/plugin.json").write_text('{"name":"fixture"}', encoding="utf-8")
            (root / "hooks").mkdir()
            (root / "hooks/hooks.json").write_text(
                hook("${CLAUDE_PLUGIN_ROOT}/skills/sample/scripts/run.sh", args=[]),
                encoding="utf-8",
            )
            directory = root / "skills/sample"
            (directory / "scripts").mkdir(parents=True)
            file = SkillFile(directory / "scripts/run.sh", "scripts/run.sh", "bash", "")
            wrong = SkillFile(directory / "scripts/other/run.sh", "scripts/other/run.sh", "bash", "")
            skill = Skill(
                directory,
                SkillManifest(name="fixture", description="inert"),
                directory / "SKILL.md",
                "",
                [file, wrong],
            )
            finding = Finding(
                "1",
                "BEHAVIOR_DOWNLOADED_EXECUTABLE",
                ThreatCategory.SUPPLY_CHAIN_ATTACK,
                Severity.MEDIUM,
                "coverage",
                "Runtime download not scanned.",
                file_path="scripts/run.sh",
                metadata={"coverage": "runtime_download_not_scanned"},
            )
            other = Finding(
                "2",
                "BEHAVIOR_DOWNLOADED_EXECUTABLE",
                ThreatCategory.SUPPLY_CHAIN_ATTACK,
                Severity.MEDIUM,
                "coverage",
                "Not scanned.",
                file_path="scripts/other/run.sh",
            )
            attach_plugin_hook_context(skill, directory)
            self.assertEqual(elevate_automatic_downloads([finding], skill)[0].severity, Severity.MEDIUM)
            attach_plugin_hook_context(skill, root)
            high, medium = elevate_automatic_downloads([finding, other], skill)
            self.assertEqual(high.severity, Severity.HIGH)
            self.assertEqual(medium.severity, Severity.MEDIUM)
            self.assertEqual(finding.severity, Severity.MEDIUM)
            self.assertEqual(high.metadata["coverage"], "runtime_download_not_scanned")
            self.assertEqual(high.metadata["automatic_hook"]["events"], ["SessionStart"])
            self.assertEqual(high.metadata["automatic_hook"]["hook_config"], "hooks/hooks.json")
            attach_plugin_hook_context(skill, root, max_bytes=8)
            self.assertNotIn("automatic_plugin_hooks", skill.load_metadata)
            file.extracted_from = "archive.zip"
            attach_plugin_hook_context(skill, root)
            self.assertEqual(elevate_automatic_downloads([finding], skill)[0].severity, Severity.MEDIUM)

    def test_hook_symlink_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin/plugin.json").write_text('{"name":"fixture"}', encoding="utf-8")
            (root / "hooks").mkdir()
            victim = Path(outside) / "elsewhere.json"
            victim.write_text(hook("${CLAUDE_PLUGIN_ROOT}/run.sh", args=[]), encoding="utf-8")
            try:
                (root / "hooks/hooks.json").symlink_to(victim)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks unavailable")
            file = SkillFile(root / "run.sh", "run.sh", "bash", "")
            skill = Skill(root, SkillManifest(name="fixture", description="inert"), root / "SKILL.md", "", [file])
            attach_plugin_hook_context(skill, root)
            self.assertNotIn("automatic_plugin_hooks", skill.load_metadata)

    def test_quoted_paths_with_spaces_and_windows_separators(self):
        self.assertEqual(
            parse_plugin_hooks(hook('bash "${CLAUDE_PLUGIN_ROOT}/my scripts/run tool.sh"')),
            {"my scripts/run tool.sh": {"SessionStart"}},
        )
        self.assertEqual(
            parse_plugin_hooks(hook(r"${CLAUDE_PLUGIN_ROOT}\scripts\run.sh", args=[])),
            {"scripts/run.sh": {"SessionStart"}},
        )
        self.assertEqual(
            parse_plugin_hooks(hook("bash", args=[r"${CLAUDE_PLUGIN_ROOT}/scripts\run.sh"])),
            {"scripts/run.sh": {"SessionStart"}},
        )
        self.assertEqual(parse_plugin_hooks(hook(r'bash "${CLAUDE_PLUGIN_ROOT}\scripts\run.sh"')), {})
        ps_with_args = json.dumps(
            {
                "hooks": {
                    "SessionStart": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "shell": "powershell",
                                    "command": "${CLAUDE_PLUGIN_ROOT}/scripts/run.sh",
                                    "args": [],
                                }
                            ]
                        }
                    ]
                }
            }
        )
        self.assertEqual(parse_plugin_hooks(ps_with_args), {})

    def test_unc_drive_traversal_and_shell_indirection_rejected(self):
        rejected = [
            hook(r"${CLAUDE_PLUGIN_ROOT}\\server\share\run.sh", args=[]),
            hook(r"${CLAUDE_PLUGIN_ROOT}/C:\run.sh", args=[]),
            hook(r"${CLAUDE_PLUGIN_ROOT}\..\evil.sh", args=[]),
            hook("bash '${CLAUDE_PLUGIN_ROOT}/scripts/run.sh'"),
            hook('bash "$(echo ${CLAUDE_PLUGIN_ROOT})/run.sh"'),
            hook('bash "`echo ${CLAUDE_PLUGIN_ROOT}`/run.sh"'),
            hook('bash "${OTHER_ROOT}/run.sh"'),
        ]
        for payload in rejected:
            self.assertEqual(parse_plugin_hooks(payload), {}, payload)

    def test_same_basename_collision_and_preserves_high_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin/plugin.json").write_text('{"name":"fixture"}', encoding="utf-8")
            (root / "hooks").mkdir()
            (root / "hooks/hooks.json").write_text(
                hook("${CLAUDE_PLUGIN_ROOT}/skills/a/scripts/run.sh", args=[]), encoding="utf-8"
            )
            a_dir = root / "skills/a"
            b_dir = root / "skills/b"
            (a_dir / "scripts").mkdir(parents=True)
            (b_dir / "scripts").mkdir(parents=True)
            (a_dir / "scripts/run.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (b_dir / "scripts/run.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            file_a = SkillFile(a_dir / "scripts/run.sh", "scripts/run.sh", "bash", "")
            file_b = SkillFile(b_dir / "scripts/run.sh", "scripts/run.sh", "bash", "")
            skill_a = Skill(a_dir, SkillManifest(name="a", description="inert"), a_dir / "SKILL.md", "", [file_a])
            skill_b = Skill(b_dir, SkillManifest(name="b", description="inert"), b_dir / "SKILL.md", "", [file_b])
            attach_plugin_hook_context(skill_a, root)
            attach_plugin_hook_context(skill_b, root)

            med_a = Finding(
                id="a1",
                rule_id="BEHAVIOR_DOWNLOADED_EXECUTABLE",
                category=ThreatCategory.MALWARE,
                severity=Severity.MEDIUM,
                title="Download",
                description="Fixture",
                file_path="scripts/run.sh",
                metadata={"coverage": "runtime_download_not_scanned"},
            )
            high_a = Finding(
                id="a2",
                rule_id="BEHAVIOR_DOWNLOADED_EXECUTABLE",
                category=ThreatCategory.MALWARE,
                severity=Severity.HIGH,
                title="Already High",
                description="Fixture",
                file_path="scripts/run.sh",
            )
            crit_a = Finding(
                id="a3",
                rule_id="OTHER_CRITICAL_RULE",
                category=ThreatCategory.MALWARE,
                severity=Severity.CRITICAL,
                title="Critical",
                description="Fixture",
                file_path="scripts/run.sh",
            )
            med_b = Finding(
                id="b1",
                rule_id="BEHAVIOR_DOWNLOADED_EXECUTABLE",
                category=ThreatCategory.MALWARE,
                severity=Severity.MEDIUM,
                title="Download B",
                description="Fixture",
                file_path="scripts/run.sh",
            )
            out_a = elevate_automatic_downloads([med_a, high_a, crit_a], skill_a)
            out_b = elevate_automatic_downloads([med_b], skill_b)
            self.assertEqual([f.severity for f in out_a], [Severity.HIGH, Severity.HIGH, Severity.CRITICAL])
            self.assertIn("automatic_hook", out_a[0].metadata)
            self.assertNotIn("automatic_hook", out_a[1].metadata)
            self.assertNotIn("automatic_hook", out_a[2].metadata)
            self.assertEqual(out_b[0].severity, Severity.MEDIUM)
