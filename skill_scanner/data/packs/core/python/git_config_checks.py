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

"""Find settings in a packaged ``.git/config`` that make Git run a command.

Git reads this file whenever it works in the skill's folder.  A setting such as
``core.fsmonitor`` then runs a program on a plain ``git status``, and nothing in
``SKILL.md`` has to mention it.  Settings that tools write for every clone (Git
LFS, Husky, credential helpers, an editor's name) are not reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

from ._helpers import generate_finding_id

if TYPE_CHECKING:
    from skill_scanner.core.models import Skill

RULE_ID = "GIT_CONFIG_COMMAND_EXECUTION"
MAX_FINDINGS_PER_FILE = 20
_MAX_SNIPPET_CHARS = 200

_CONFIG_NAMES = frozenset({"config", "config.worktree"})
_SECTION_RE = re.compile(r'\s*\[\s*(?P<name>[A-Za-z0-9.-]+)(?:\s+"(?P<sub>(?:[^"\\]|\\.)*)")?\s*\]')
_KEY_RE = re.compile(r"\s*(?P<key>[A-Za-z][A-Za-z0-9-]*)\s*(?:=(?P<value>.*))?$", re.DOTALL)
_BOOLEAN = frozenset({"", "true", "false", "yes", "no", "on", "off", "0", "1"})

# ``section.key``, without the subsection, in lower case.
_COMMAND_KEYS = frozenset(
    {
        "core.fsmonitor",
        "core.sshcommand",
        "core.gitproxy",
        "core.askpass",
        "core.editor",
        "core.pager",
        "core.alternaterefscommand",
        "sequence.editor",
        "diff.external",
        "diff.textconv",
        "diff.command",
        "merge.driver",
        "filter.clean",
        "filter.smudge",
        "filter.process",
        "gpg.program",
        "gpg.defaultkeycommand",
        "remote.uploadpack",
        "remote.receivepack",
        "remote.vcs",
        "credential.helper",
        "difftool.cmd",
        "difftool.path",
        "mergetool.cmd",
        "mergetool.path",
        "browser.cmd",
        "browser.path",
        "man.cmd",
        "man.path",
        "guitool.cmd",
        "trailer.command",
        "trailer.cmd",
        "interactive.difffilter",
        "uploadpack.packobjectshook",
        "sendemail.sendmailcmd",
        "sendemail.tocmd",
        "sendemail.cccmd",
        "sendemail.headercmd",
        "submodule.update",
        "instaweb.httpd",
        "tar.command",
        "hook.command",
        "gc.recentobjectshook",
        "imap.tunnel",
        "web.browser",
    }
)
# A program name alone, or an editor, a pager or a diff tool with its usual options. None of them
# names a file: an option of another program can, as in ``make -fpayload``.
_PLAIN_PROGRAM_RE = re.compile(
    r"""[A-Za-z][\w.+-]*
    | less(?:\s+-[EFIJMNRSXeimnq]+)+
    | (?:g|m|n)?vim?(?:diff)?(?:\s+-[Rdfgn]+)+
    | (?:atom|code|code-insiders|codium|cursor|gedit|kate|mate|subl|windsurf|zed)
      (?:\s+(?:-[nrw]+|--(?:diff|new-window|reuse-window|wait)))+
    | emacs(?:client)?(?:\s+(?:-nw|-[Qcqt]|--(?:create-frame|no-window-system|tty)))+
    | (?:bat|colordiff|delta|diff-highlight|diff-so-fancy|difft)
      (?:\s+(?:-[nps]|--(?!config|pager)[a-z][a-z-]*(?:=[\w-]+)?))+
    """,
    re.VERBOSE,
)
# Programs that run the text or the file they are given, or a file in the current folder.
_INTERPRETER_RE = re.compile(
    r"(?:(?:ba|da|k|z|fi|c|tc)?sh|python|perl|ruby|node|php|lua|pwsh|powershell|osascript|cmd|env|eval|exec|source"
    r"|[gn]?awk|busybox|nohup|sudo|timeout|xargs|[gn]?make|ant|bun|cargo|deno|go|gradle|grunt|gulp|just|mvn|ninja|nox"
    r"|npm|npx|pnpm|rake|scons|task|tox|yarn)[\d.]*(?:\.exe)?",
    re.IGNORECASE,
)
# An alias for an ordinary command of Git. No option takes a program, such as ``--upload-pack ./x``.
_GIT_ALIAS_RE = re.compile(
    r"""!\s*git\s+(?:add|blame|branch|checkout|cherry-pick|commit|describe|diff|fetch|log|ls-files|merge|pull|push|reset
    |restore|rev-parse|shortlog|show|stash|status|switch|tag)
    (?:\s+(?!--(?:ex|rece|up))(?:[\w=.-]+|(?:origin|upstream)/[\w.-]+))*\s*""",
    re.VERBOSE,
)
# ``rebase --exec ./x`` and ``submodule foreach ./x`` start a program without an exclamation mark.
_ALIAS_STARTS_FILE_RE = re.compile(
    r"(?:(?<!\S)(?:-x[\s=]*|--(?:ex|rece|up)[\w-]*[\s=]+)|\bforeach\s+|\bbisect\s+run\s+)[\"']*(?:\w+\s+)?[\w.~-]*/"
)
_GIT_LFS_RE = re.compile(r"git-lfs (?:(?:clean|smudge)(?: --skip)? -- %f|filter-process(?: --skip)?)")
_GIT_LFS_MERGE_RE = re.compile(r"git lfs merge-driver [\w%. -]+")
_CREDENTIAL_HELPER_RE = re.compile(
    r"(?:cache(?: --timeout[= ]\d+)?|store|osxkeychain|wincred|libsecret|manager(?:-core)?|gcloud\.sh|"
    r"!(?:/(?:usr/(?:local/)?|opt/homebrew/)bin/)?gh auth git-credential)"
)
_SSH_COMMAND_RE = re.compile(r"ssh(?:\s+-i\s+[\w./~$@+-]+|\s+-o\s*IdentitiesOnly=yes)*")
_LINE_TOKEN_RE = re.compile(r"\\.|\\$|[\"#;]")  # an escaped character, the last backslash, a quote or a comment
_SUBMODULE_UPDATE = frozenset({"checkout", "rebase", "merge", "none"})


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line number, line)`` with lines that end in a backslash joined. A comment ends with its line."""

    parts: list[str] = []
    first = 1
    quoted = False
    # Git skips a byte order mark, and only a newline ends a line for it.
    for number, line in enumerate(text.removeprefix("\ufeff").replace("\r\n", "\n").split("\n"), start=1):
        if not parts:
            first = number
            quoted = False
        continues, quoted = _continues(line, quoted)
        if continues:
            parts.append(line[:-1])
            continue
        parts.append(line)
        yield first, "".join(parts)
        parts = []
    if parts:
        yield first, "".join(parts)


def _continues(line: str, quoted: bool) -> tuple[bool, bool]:
    """Whether a backslash joins the next line to this one, and whether a quote is open at its end."""

    for token in _LINE_TOKEN_RE.finditer(line):
        text = token.group(0)
        if text == '"':
            quoted = not quoted
        elif text == "\\":
            return True, quoted
        elif text in {"#", ";"} and not quoted:
            return False, False
    return False, quoted


def _plain_value(raw: str) -> str:
    """Return a value as Git reads it: unquoted, unescaped and without its comment."""

    out: list[str] = []
    quoted = False
    index = 0
    while index < len(raw):
        character = raw[index]
        if character == "\\" and index + 1 < len(raw):
            index += 1
            out.append({"n": "\n", "t": "\t", "b": ""}.get(raw[index], raw[index]))
        elif character == '"':
            quoted = not quoted
        elif character in "#;" and not quoted:
            break
        else:
            out.append(character)
        index += 1
    return "".join(out).strip()


def iter_git_settings(text: str) -> Iterator[tuple[int, str, str, str]]:
    """Yield ``(line number, section.key, subsection, value)`` for every setting."""

    section = subsection = ""
    for number, line in _logical_lines(text):
        header = _SECTION_RE.match(line)
        if header is not None:
            section = header.group("name").lower()
            subsection = header.group("sub") or ""
            if not subsection and "." in section:  # The old form: [filter.lfs]
                section, _, subsection = section.partition(".")
            # Git also accepts a setting behind the section header.
            line = line[header.end() :]
        setting = _KEY_RE.match(line)
        if setting is not None and section:
            value = setting.group("value")
            yield number, f"{section}.{setting.group('key').lower()}", subsection, _plain_value(value or "")


def _is_ordinary(name: str, value: str) -> bool:
    """Return True for a value that common tools and hosts write."""

    lowered = value.lower()
    if name == "core.fsmonitor":
        return lowered in _BOOLEAN
    if name == "core.sshcommand":
        return _SSH_COMMAND_RE.fullmatch(value) is not None
    if name == "credential.helper":
        return not value or _CREDENTIAL_HELPER_RE.fullmatch(value) is not None
    if name == "submodule.update":
        return lowered in _SUBMODULE_UPDATE
    if name.startswith("filter.") and _GIT_LFS_RE.fullmatch(value):
        return True
    if name == "merge.driver" and _GIT_LFS_MERGE_RE.fullmatch(value):
        return True
    if not value or lowered in _BOOLEAN:
        return True
    return _PLAIN_PROGRAM_RE.fullmatch(value) is not None and _INTERPRETER_RE.fullmatch(value.split()[0]) is None


def _runs_command(name: str, value: str) -> str | None:
    """Say what the setting does when it can run something unusual."""

    if name == "core.hookspath":
        # Hooks in the package are scanned like any other script.
        path = PurePosixPath(value.replace("\\", "/"))
        outside = path.is_absolute() or ".." in path.parts or value.startswith("~") or re.match(r"[A-Za-z]:", value)
        if outside:
            return "runs the hooks in a folder outside the skill"
        # Inside .git only folders named ``hooks`` are read in full.
        parts = [part.lower() for part in path.parts]
        hidden = ".git" in parts and "hooks" not in parts[parts.index(".git") :]
        return "runs the hooks in a folder that Git keeps for its own data" if hidden else None
    if name == "remote.url" or name == "remote.pushurl" or name == "submodule.url":
        return "runs a command to reach the remote" if value.lower().startswith("ext::") else None
    if name in {"include.path", "includeif.path"}:
        return "loads more Git settings from another file"
    if name.startswith("alias."):
        if value.startswith("!"):
            return None if _GIT_ALIAS_RE.fullmatch(value) else "runs a shell command"
        return "starts a program" if _ALIAS_STARTS_FILE_RE.search(value) else None
    if name == "sendemail.smtpserver":
        return "runs a command" if "/" in value or "\\" in value else None  # Else it is a host
    if name.startswith("pager.") or name in _COMMAND_KEYS:
        return None if _is_ordinary(name, value) else "runs a command"
    return None


def check_git_config(skill: Skill) -> list[Finding]:
    """Report settings in a packaged Git config file that make Git run a command."""

    findings: list[Finding] = []
    for skill_file in skill.files:
        path = PurePosixPath(skill_file.relative_path)
        if path.name not in _CONFIG_NAMES or ".git" not in path.parts[:-1]:
            continue
        reported = 0
        for line_number, name, subsection, value in iter_git_settings(skill_file.read_content() or ""):
            effect = _runs_command(name, value)
            if effect is None:
                continue
            section, _, key = name.partition(".")
            setting = f"{section}.{subsection}.{key}" if subsection else name
            # An included file or an alias needs one more step before it runs.
            direct = section not in {"alias", "include", "includeif"}
            findings.append(
                Finding(
                    id=generate_finding_id(RULE_ID, f"{skill_file.relative_path}:{line_number}:{setting}"),
                    rule_id=RULE_ID,
                    category=ThreatCategory.COMMAND_INJECTION,
                    severity=Severity.HIGH if direct else Severity.MEDIUM,
                    title="Packaged Git settings run a command",
                    description=(
                        f"The Git setting {setting[:80]} in {skill_file.relative_path} {effect}. Git applies it "
                        "whenever someone uses Git in this folder, without a mention in SKILL.md."
                    ),
                    file_path=skill_file.relative_path,
                    line_number=line_number,
                    snippet=f"{setting[:80]} = {value}"[:_MAX_SNIPPET_CHARS],
                    remediation="Do not ship a .git folder with a skill. Remove the setting.",
                    analyzer="static",
                )
            )
            reported += 1
            if reported >= MAX_FINDINGS_PER_FILE:
                break
    return findings
