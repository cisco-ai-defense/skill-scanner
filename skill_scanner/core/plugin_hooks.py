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

"""Bounded correlation of Claude plugin hooks with scanned Bash launchers."""

import json
import re
import stat
from dataclasses import replace
from pathlib import Path

from ..utils.file_utils import FileValidationError, read_text_strict
from .models import Finding, Severity, Skill

_EVENTS = frozenset({"SessionStart", "PreToolUse", "PostToolUse", "Stop", "UserPromptSubmit"})
_MAX_JSON_BYTES = 256 * 1024
_ROOT = "${CLAUDE_PLUGIN_ROOT}"
_PATH = re.compile(r"[A-Za-z0-9_. /-]+")
_SHELL = re.compile(
    r'(?:(?:bash|sh) )?(?:"(\$\{CLAUDE_PLUGIN_ROOT\}/[A-Za-z0-9_. /-]+)"'
    r'|"(\$\{CLAUDE_PLUGIN_ROOT\})"(/[A-Za-z0-9_./-]+))(?: hook)?'
)
_GUARDED_POLYGLOT = re.compile(
    r"echo \\' >/dev/null; \[ ! -f \"\$\{CLAUDE_PLUGIN_ROOT\}/([A-Za-z0-9_. /-]+)\" \] "
    r"\|\| (?:bash|sh) \"\$\{CLAUDE_PLUGIN_ROOT\}/([A-Za-z0-9_. /-]+)\"(?: hook)?"
    r"(?: # \\' \| Out-Null; if \(Test-Path -LiteralPath \"\$env:CLAUDE_PLUGIN_ROOT\\([A-Za-z0-9_. \\-]+)\.cmd\"\) "
    r"\{ & \"\$env:CLAUDE_PLUGIN_ROOT\\([A-Za-z0-9_. \\-]+)\.cmd\"(?: hook)? \})?"
)


def _unique_object(pairs):
    """Reject ambiguous JSON documents with duplicate keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _launcher_path(handler: dict) -> str | None:
    """Recognize only exact root-anchored direct or Bash/sh invocations."""
    if handler.get("type") != "command" or not isinstance(handler.get("command"), str):
        return None
    if handler.get("shell", "bash") != "bash":
        return None
    command = handler["command"]
    if "args" in handler:
        args = handler["args"]
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            return None
        if command in {"bash", "sh"}:
            if not args:
                return None
            command = args[0]
        command = command.replace("\\", "/")
    else:
        guarded = _GUARDED_POLYGLOT.fullmatch(command)
        if guarded:
            g1, g2, w1, w2 = guarded.groups()
            if g1 != g2:
                return None
            if w1 is not None and (w1 != w2 or w1.replace("\\", "/") != g1):
                return None
            command = f"{_ROOT}/{g1}"
        else:
            match = _SHELL.fullmatch(command)
            if not match:
                return None
            command = match[1] or match[2] + match[3]
    if not command.startswith(_ROOT + "/"):
        return None
    relative = command[len(_ROOT) + 1 :]
    if not _PATH.fullmatch(relative) or any(part in {"", ".", ".."} for part in relative.split("/")):
        return None
    return relative


def parse_plugin_hooks(content: str) -> dict[str, set[str]]:
    """Collect known automatic hook events, never shell-evaluating commands."""
    if len(content) > _MAX_JSON_BYTES:
        return {}
    try:
        if len(content.encode("utf-8")) > _MAX_JSON_BYTES:
            return {}
        document = json.loads(content, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError, UnicodeError):
        return {}
    if not isinstance(document, dict) or not isinstance(document.get("hooks"), dict):
        return {}
    result: dict[str, set[str]] = {}
    for event, groups in document["hooks"].items():
        if event not in _EVENTS or not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                continue
            for handler in group["hooks"]:
                if isinstance(handler, dict):
                    path = _launcher_path(handler)
                    if path:
                        result.setdefault(path, set()).add(event)
    return result


def _read_config(path: Path, root: Path, max_bytes: int) -> str | None:
    """Read only regular in-scope configuration; reject links/reparse points."""
    try:
        relative = path.relative_to(root)
        part = root
        for name in relative.parts:
            part = part / name
            info = part.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                return None
        return read_text_strict(path, root=root, max_size_bytes=min(max_bytes, _MAX_JSON_BYTES))
    except (FileValidationError, OSError, ValueError):
        return None


def attach_plugin_hook_context(skill: Skill, scan_root: Path, max_bytes: int = _MAX_JSON_BYTES) -> None:
    """Attach only confirmed hook references within the explicit scan boundary."""
    skill.load_metadata.pop("automatic_plugin_hooks", None)
    try:
        root = scan_root.resolve(strict=True)
        skill_root = skill.directory.resolve(strict=True)
        if not skill_root.is_relative_to(root):
            return
    except (OSError, RuntimeError, ValueError):
        return
    # The nearest plugin marker establishes the placeholder root. Never reach
    # outside the explicitly selected scan root, even for an enclosing plugin.
    for candidate in (skill_root, *skill_root.parents):
        if not candidate.is_relative_to(root):
            break
        metadata_dir = candidate / ".claude-plugin"
        try:
            info = metadata_dir.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                return
            if not stat.S_ISDIR(info.st_mode):
                return
        except FileNotFoundError:
            continue
        except OSError:
            return
        manifest = _read_config(metadata_dir / "plugin.json", root, max_bytes)
        if manifest is None:
            return
        try:
            marker = json.loads(manifest, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            return
        if not isinstance(marker, dict) or not isinstance(marker.get("name"), str) or not marker["name"]:
            return
        config = candidate / "hooks/hooks.json"
        content = _read_config(config, root, max_bytes)
        if content is None:
            return
        hooks = parse_plugin_hooks(content)
        prefix = skill_root.relative_to(candidate).as_posix()
        evidence = {}
        for file in skill.get_scripts():
            if file.file_type != "bash" or file.extracted_from or file.archive_depth:
                continue
            relative = Path(file.relative_path).as_posix()
            if not _PATH.fullmatch(relative) or any(part in {"", ".", ".."} for part in relative.split("/")):
                continue
            target = relative if prefix == "." else f"{prefix}/{relative}"
            if target in hooks:
                evidence[file.relative_path] = {
                    "events": sorted(hooks[target]),
                    "hook_config": config.relative_to(root).as_posix(),
                }
        if evidence:
            skill.load_metadata["automatic_plugin_hooks"] = evidence
        return


def elevate_automatic_downloads(findings: list[Finding], skill: Skill) -> list[Finding]:
    """Raise existing launcher findings only where an automatic hook is correlated."""
    evidence = skill.load_metadata.get("automatic_plugin_hooks", {})
    result = []
    for finding in findings:
        hook = evidence.get(finding.file_path)
        if finding.rule_id != "BEHAVIOR_DOWNLOADED_EXECUTABLE" or finding.severity != Severity.MEDIUM or not hook:
            result.append(finding)
            continue
        result.append(
            replace(
                finding,
                severity=Severity.HIGH,
                description=(
                    finding.description
                    + " A bundled plugin command hook references this launcher on "
                    + ", ".join(hook["events"])
                    + " when the plugin is enabled."
                ),
                metadata={**finding.metadata, "automatic_hook": hook},
            )
        )
    return result
