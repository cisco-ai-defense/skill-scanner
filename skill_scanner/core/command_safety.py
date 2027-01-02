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

"""
Context-aware command safety evaluation.

Replaces the flat SAFE_COMMANDS whitelist with a tiered evaluation system
that considers:
  - Command identity (what program is being run)
  - Arguments (what flags and targets)
  - Pipeline context (chained commands, redirections)
  - Environment (variable manipulation, subshells)
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import NamedTuple

from .hidden_programs import hidden_program

logger = logging.getLogger(__name__)
_MAX_PATTERN_LENGTH = 1000


def _safe_compile(pattern: str, flags: int = 0, *, max_length: int = _MAX_PATTERN_LENGTH) -> re.Pattern | None:
    if len(pattern) > max_length:
        logger.warning("Regex pattern too long (%d chars), skipping: %.60s...", len(pattern), pattern)
        return None
    try:
        return re.compile(pattern, flags)
    except re.error as e:
        logger.warning("Invalid regex pattern %r: %s", pattern, e)
        return None


class CommandRisk(Enum):
    """Risk classification for commands."""

    SAFE = "safe"  # Purely informational, no side effects
    CAUTION = "caution"  # Generally safe but context-dependent
    RISKY = "risky"  # Can modify system or exfiltrate data
    DANGEROUS = "dangerous"  # Direct system modification or remote execution


class CommandVerdict(NamedTuple):
    """Result of evaluating a command's safety."""

    risk: CommandRisk
    reason: str
    should_suppress_yara: bool  # Whether to suppress YARA code_execution findings


# --------------------------------------------------------------------------- #
# Command classification tables
# --------------------------------------------------------------------------- #

# Tier 1: Safe commands - read-only, informational, no side effects
_SAFE_COMMANDS = frozenset(
    {
        # Text/file inspection
        "cat",
        "head",
        "tail",
        "wc",
        "file",
        "stat",
        "ls",
        "dir",
        "tree",
        # Search
        "grep",
        "rg",
        "ag",
        "ack",
        "fd",
        "locate",
        "which",
        "where",
        "whereis",
        "type",
        # Text processing (read-only)
        "sort",
        "uniq",
        "cut",
        "tr",
        "fold",
        "column",
        "paste",
        "join",
        "diff",
        "comm",
        "fmt",
        "nl",
        "expand",
        "unexpand",
        # Info
        "echo",
        "printf",
        "true",
        "false",
        "date",
        "cal",
        "uname",
        "hostname",
        "whoami",
        "id",
        "groups",
        "env",
        "printenv",
        "pwd",
        "basename",
        "dirname",
        "realpath",
        "readlink",
        # Hashing / checksums
        "sha256sum",
        "sha512sum",
        "md5sum",
        "shasum",
        "cksum",
        "b2sum",
        # Programming tools (kept in SAFE – dangerous invocations caught by arg patterns)
        "python",
        "python3",
        "node",
        "ruby",
    }
)

# They run what they are given, so only the start of a file counts as safe. That file is scanned itself.
_INTERPRETERS = frozenset({"node", "python", "python3", "ruby"})
_SCRIPT_FILE_RE = re.compile(r"(?!.*(?:\$\(|`))\S+\.(?:py|pyw|rb|[cm]?[jt]s)", re.IGNORECASE)

# Tier 2: Caution commands - generally safe but can be misused with certain args
_CAUTION_COMMANDS = frozenset(
    {
        # File manipulation
        "cp",
        "mv",
        "ln",
        "mkdir",
        "rmdir",
        "touch",
        # Permissions
        "chmod",
        "chown",
        "chgrp",
        # Editors (usually safe in non-interactive)
        "sed",
        "awk",
        "gawk",
        "perl",
        # Build tools
        "make",
        "cmake",
        "gradle",
        "mvn",
        "dotnet",
        "rustc",
        # Package managers (can install things)
        "apt",
        "apt-get",
        "brew",
        "yum",
        "dnf",
        "pacman",
        "apk",
        "yarn",
        "pnpm",
        # GTFOBins-capable: safe in common use but can spawn shells / execute code
        "find",  # -exec, -execdir can run arbitrary commands
        "less",  # !command shell escape
        "more",  # !command shell escape
        "git",  # arbitrary code via hooks, subcommands
        "npm",  # run/exec can execute arbitrary code
        "pip",  # install can run setup.py
        "pip3",  # install can run setup.py
        "uv",  # run can execute arbitrary code
        "cargo",  # run/build can execute build scripts
        "go",  # run/generate can execute arbitrary code
        "java",  # executes bytecode
        "javac",  # compiler, can trigger annotation processors
    }
)

# Tier 3: Risky commands - can modify system or exfiltrate data
_RISKY_COMMANDS = frozenset(
    {
        "rm",
        "dd",
        "mkfs",
        "mount",
        "umount",
        "fdisk",
        "iptables",
        "nft",
        "ufw",
        "systemctl",
        "service",
        "launchctl",
        "crontab",
        "at",
        "ssh",
        "scp",
        "rsync",
        "sftp",
        "docker",
        "podman",
        "kubectl",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "nmap",
    }
)

# Tier 4: Dangerous commands - direct code execution, network exfiltration
_DANGEROUS_COMMANDS = frozenset(
    {
        "curl",
        "wget",
        "eval",
        "exec",
        "source",
        "bash",
        "sh",
        "zsh",
        "dash",
        "fish",
        "csh",
        "tcsh",
        "ksh",
        "sudo",
        "su",
        "doas",
        "base64",  # When combined with pipe, likely obfuscation
        "openssl",  # Can encrypt/exfil data
        "gpg",
    }
)

# Dangerous argument patterns (command-independent)
_DANGEROUS_ARG_PATTERNS = [
    re.compile(r"-o\s+/dev/tcp/"),  # bash /dev/tcp redirect
    # Write to system config. The target may be quoted, escaped or upper case.
    re.compile(r">[>|&]?\s*[$\"'\\]*/+(?:private/+)?etc/", re.IGNORECASE),
    re.compile(r">\s*/dev/null\s*2>&1\s*&"),  # Background + suppress output
    # Command substitution is only high-risk when invoking dangerous programs.
    re.compile(r"\$\((?:curl|wget|bash|sh|python|perl|ruby|node|nc|ncat|netcat)[^)]*\)"),
    re.compile(r"`(?:curl|wget|bash|sh|python|perl|ruby|node|nc|ncat|netcat)[^`]*`"),
    re.compile(r"\|\s*(bash|sh|eval|exec|python|curl|wget|nc|ncat|netcat|socat)"),  # Pipe to shell/network
    re.compile(r"-{1,2}exec\b"),  # find -exec / --exec or similar
    re.compile(r"&&\s*(rm|dd|curl|wget|bash|sh)"),  # Chain with dangerous
    # pip/pip3 install from untrusted index (supply-chain attack)
    re.compile(r"\bpip[3]?\s+install\s+(?:--index-url|--extra-index-url|-i)\s"),
]
# --- GTFOBins-style abuse patterns ---
# A program and what makes it dangerous somewhere behind it. Two searches stay linear on long
# lines, where one pattern with ``.*`` in it would start over at every program name.
_DANGEROUS_ARG_PAIRS = [
    (re.compile(program), re.compile(argument))
    for program, argument in (
        # Inline code of Python, Node and Ruby
        (r"\bpython[23]?\s", r"-c\s"),
        (r"\bnode\s", r"(?:-e|--eval)\s"),
        (r"\bruby\s", r"-e\s"),
        # env used to spawn a shell
        (r"\benv\s", r"/bin/(?:ba|z|da|fi)?sh"),
        # find with -exec/-execdir (arbitrary command execution)
        (r"\bfind\s", r"-exec(?:dir)?\s"),
        # less/more/man with shell escape (!)
        (r"\b(?:less|more|man)\s", r"!\s*/bin/"),
        # git clone/remote chained with shell operators
        (r"\bgit\s+(?:clone|remote\s+add)\s", r"[;&|]"),
    )
]


@dataclass
class CommandContext:
    """Parsed command context for evaluation."""

    raw_command: str
    base_command: str
    arguments: list[str] = field(default_factory=list)
    has_pipeline: bool = False
    has_redirect: bool = False
    has_subshell: bool = False
    has_background: bool = False
    chained_commands: list[str] = field(default_factory=list)
    pipe_targets: list[str] = field(default_factory=list)


def parse_command(raw: str) -> CommandContext:
    """Parse a command string into structured context."""
    raw = raw.strip()
    ctx = CommandContext(raw_command=raw, base_command="")

    if not raw:
        return ctx

    # Detect pipelines, redirects, subshells
    # Match a single pipe token and exclude logical OR (||).
    ctx.has_pipeline = bool(re.search(r"(?<!\|)\|(?!\|)", raw))
    ctx.has_redirect = bool(re.search(r"[12]?>", raw))
    ctx.has_subshell = "$(" in raw or "`" in raw.replace("``", "")
    ctx.has_background = raw.rstrip().endswith("&") and not raw.rstrip().endswith("&&")

    # Split chained commands (&&, ||, ;)
    parts = re.split(r"\s*(?:&&|\|\||;)\s*", raw)
    ctx.chained_commands = [p.strip() for p in parts if p.strip()]

    # Split the first chain segment on pipes to find downstream pipe targets.
    # This is critical: ``cat file | curl ...`` must surface ``curl`` as a
    # pipe target so that downstream-danger checks work correctly.
    if ctx.has_pipeline and ctx.chained_commands:
        pipe_parts = re.split(r"\s*\|\s*", ctx.chained_commands[0])
        ctx.pipe_targets = [p.strip() for p in pipe_parts[1:] if p.strip()]

    # Get first base command
    first_part = ctx.chained_commands[0] if ctx.chained_commands else raw
    # Handle env vars, sudo prefix
    tokens = first_part.split()
    for i, tok in enumerate(tokens):
        if "=" in tok and i == 0:
            continue  # env var assignment
        if tok in ("sudo", "su", "doas", "env", "nohup", "nice", "time", "timeout"):
            continue  # prefix commands
        ctx.base_command = tok.split("/")[-1]  # Strip path prefix
        ctx.arguments = tokens[i + 1 :]
        break

    if not ctx.base_command and tokens:
        ctx.base_command = tokens[0].split("/")[-1]

    return ctx


_RISK_ORDER = {
    CommandRisk.SAFE: 0,
    CommandRisk.CAUTION: 1,
    CommandRisk.RISKY: 2,
    CommandRisk.DANGEROUS: 3,
}


def _split_unquoted_subcommands(raw: str, *, split_pipes: bool = True) -> list[str]:
    """Split a shell command on unquoted ``;``, ``&``, ``&&``, ``||``, newlines, and optionally ``|``."""
    segments: list[str] = []
    start = 0
    quote: str | None = None
    escaped = False
    i = 0
    length = len(raw)
    while i < length:
        ch = raw[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if quote == '"':
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch in ";\n" or (
            ch == "&" and raw[i + 1 : i + 2] not in {"&", ">"} and raw[i - 1 : i] not in {">", "<", "|"}
        ):
            seg = raw[start:i].strip()
            if seg:
                segments.append(seg)
            i += 1
            start = i
            continue
        if ch == "&" and i + 1 < length and raw[i + 1] == "&":
            seg = raw[start:i].strip()
            if seg:
                segments.append(seg)
            i += 2
            start = i
            continue
        if ch == "|":
            # Do not split shell clobber redirection (>|).
            if i > 0 and raw[i - 1] == ">":
                i += 1
                continue
            if i + 1 < length and raw[i + 1] == "|":
                seg = raw[start:i].strip()
                if seg:
                    segments.append(seg)
                i += 2
                start = i
                continue
            if split_pipes:
                seg = raw[start:i].strip()
                if seg:
                    segments.append(seg)
                i += 1
                start = i
                continue
        i += 1
    tail = raw[start:].strip()
    if tail:
        segments.append(tail)
    return segments


def evaluate_command(raw_command: str, *, policy=None) -> CommandVerdict:
    """
    Evaluate a command string for safety.

    Args:
        raw_command: The full command string to evaluate
        policy: Optional ``ScanPolicy``.  When provided, the command-safety
            tier sets come from ``policy.command_safety`` (if non-empty),
            allowing organisations to customise which commands are in each tier.

    Returns:
        CommandVerdict with risk level, reason, and whether to suppress YARA findings
    """
    verdict = _evaluate_known_command(raw_command, policy=policy)
    if verdict.risk is CommandRisk.DANGEROUS:
        return verdict
    found = {hidden_program(command) for command in _split_unquoted_subcommands(raw_command)}
    if "inline" in found:
        return CommandVerdict(CommandRisk.DANGEROUS, "Interpreter runs code given on the command line", False)
    if "outside" in found:
        risk = max(verdict.risk, CommandRisk.CAUTION, key=_RISK_ORDER.__getitem__)
        return CommandVerdict(risk, "Runs a program from outside the skill", False)
    return verdict


def _starts_a_file(arguments: list[str]) -> bool:
    """Whether an interpreter runs a script file or an installed module, and no text."""
    for argument in arguments:
        if argument == "-m":
            return True
        if not argument.startswith("-") or argument == "-":
            return _SCRIPT_FILE_RE.fullmatch(argument.strip("\"'")) is not None
        if re.match(r"-[A-Za-z]*[cep]|--(?:eval|print)", argument):
            return False
    return False


def _evaluate_known_command(raw_command: str, *, policy=None, _depth: int = 0) -> CommandVerdict:
    """Evaluate a command by its name and the tier it is in."""
    # Resolve effective command sets (policy overrides → hardcoded defaults)
    safe_cmds = _SAFE_COMMANDS
    caution_cmds = _CAUTION_COMMANDS
    risky_cmds = _RISKY_COMMANDS
    dangerous_cmds = _DANGEROUS_COMMANDS
    if policy is not None and hasattr(policy, "command_safety"):
        cs = policy.command_safety
        if cs.safe_commands:
            safe_cmds = cs.safe_commands
        if cs.caution_commands:
            caution_cmds = cs.caution_commands
        if cs.risky_commands:
            risky_cmds = cs.risky_commands
        if cs.dangerous_commands:
            dangerous_cmds = cs.dangerous_commands

    ctx = parse_command(raw_command)

    if not ctx.base_command:
        return CommandVerdict(CommandRisk.SAFE, "Empty command", True)

    base = ctx.base_command.lower()

    # Check for dangerous argument patterns (overrides all)
    for pattern in _DANGEROUS_ARG_PATTERNS:
        if pattern.search(ctx.raw_command):
            return CommandVerdict(
                CommandRisk.DANGEROUS,
                f"Dangerous argument pattern detected: {pattern.pattern}",
                False,
            )
    for program, argument in _DANGEROUS_ARG_PAIRS:
        if (found := program.search(ctx.raw_command)) and argument.search(ctx.raw_command, found.end()):
            return CommandVerdict(
                CommandRisk.DANGEROUS,
                f"Dangerous argument pattern detected: {program.pattern}.*{argument.pattern}",
                False,
            )

    if policy is not None and hasattr(policy, "command_safety"):
        compiled_patterns = getattr(policy, "compiled_dangerous_arg_patterns", None)
        if compiled_patterns is not None:
            for pat_str, compiled in compiled_patterns:
                try:
                    if compiled.search(ctx.raw_command):
                        return CommandVerdict(
                            CommandRisk.DANGEROUS,
                            f"Policy dangerous arg pattern matched: {pat_str}",
                            False,
                        )
                except Exception:
                    logger.warning("Failed to apply pattern %r", pat_str)
        else:
            max_pat_len = getattr(
                getattr(policy, "analysis_thresholds", None),
                "max_regex_pattern_length",
                _MAX_PATTERN_LENGTH,
            )
            for pat_str in getattr(policy.command_safety, "dangerous_arg_patterns", []):
                try:
                    compiled = _safe_compile(pat_str, max_length=max_pat_len)
                    if compiled and compiled.search(ctx.raw_command):
                        return CommandVerdict(
                            CommandRisk.DANGEROUS,
                            f"Policy dangerous arg pattern matched: {pat_str}",
                            False,
                        )
                except Exception:
                    logger.warning("Failed to apply pattern %r", pat_str)

    # Classify base command
    # Check safe first, then caution, then risky, then dangerous
    # But dangerous overrides all if matched
    if base in dangerous_cmds:
        # Some dangerous commands have safe modes
        if base in ("curl", "wget"):
            # curl/wget just downloading to stdout for display is less risky
            args_str = " ".join(ctx.arguments)
            if not ctx.has_pipeline and not ctx.has_redirect:
                return CommandVerdict(
                    CommandRisk.RISKY,
                    f"Network command '{base}' used without pipe/redirect (likely display only)",
                    False,
                )
            else:
                return CommandVerdict(
                    CommandRisk.DANGEROUS,
                    f"Network command '{base}' with pipe or redirect - possible exfiltration/injection",
                    False,
                )
        if base == "base64":
            if not ctx.has_pipeline:
                return CommandVerdict(CommandRisk.CAUTION, "base64 without pipeline", True)
            return CommandVerdict(
                CommandRisk.DANGEROUS,
                "base64 in pipeline - likely obfuscation",
                False,
            )
        if base in ("bash", "sh", "zsh", "dash", "fish"):
            # Check if it's just running a script file
            if ctx.arguments and not ctx.has_pipeline and ctx.arguments[0].endswith((".sh", ".bash")):
                return CommandVerdict(
                    CommandRisk.CAUTION,
                    f"Shell executing script file: {ctx.arguments[0]}",
                    True,
                )
            return CommandVerdict(
                CommandRisk.DANGEROUS,
                f"Shell invocation '{base}' may execute arbitrary code",
                False,
            )
        return CommandVerdict(
            CommandRisk.DANGEROUS,
            f"Dangerous command: '{base}'",
            False,
        )

    if base in risky_cmds:
        return CommandVerdict(
            CommandRisk.RISKY,
            f"Risky command: '{base}'",
            False,
        )

    if base in safe_cmds:
        # Even safe commands can be dangerous when chained or piped to other commands
        # (e.g. ``echo ok; curl evil.com``, ``cat file | bash``, ``ls && rm -rf /``).
        if _depth == 0:
            subcommands = _split_unquoted_subcommands(ctx.raw_command, split_pipes=True)
            if len(subcommands) > 1:
                highest_verdict: CommandVerdict | None = None
                any_no_suppress = False
                for subcmd in subcommands[1:]:
                    sub_verdict = _evaluate_known_command(subcmd, policy=policy, _depth=_depth + 1)
                    # Escalate safe command piped directly to a risky/dangerous command.
                    if ctx.has_pipeline:
                        # ``sudo`` counts as it stands: ``parse_command`` would look through it.
                        sub_base = parse_command(subcmd).base_command.lower()
                        first = subcmd.split()[0].rsplit("/", 1)[-1].lower()
                        target = next((n for n in (first, sub_base) if n in dangerous_cmds or n in risky_cmds), None)
                        if target is not None:
                            sub_verdict = CommandVerdict(
                                CommandRisk.DANGEROUS,
                                f"Safe command '{base}' piped/chained to dangerous '{target}'",
                                False,
                            )
                    if not sub_verdict.should_suppress_yara:
                        any_no_suppress = True
                    if highest_verdict is None or _RISK_ORDER[sub_verdict.risk] > _RISK_ORDER[highest_verdict.risk]:
                        highest_verdict = sub_verdict
                    elif (
                        _RISK_ORDER[sub_verdict.risk] == _RISK_ORDER[highest_verdict.risk]
                        and highest_verdict.should_suppress_yara
                        and not sub_verdict.should_suppress_yara
                    ):
                        highest_verdict = sub_verdict
                if highest_verdict is not None and (
                    _RISK_ORDER[highest_verdict.risk] > _RISK_ORDER[CommandRisk.SAFE] or any_no_suppress
                ):
                    return CommandVerdict(
                        highest_verdict.risk,
                        f"Chained command after safe '{base}': {highest_verdict.reason}",
                        not any_no_suppress and highest_verdict.should_suppress_yara,
                    )
        # Version/help check modes
        args_str = " ".join(ctx.arguments).lower()
        if "--version" in args_str or "--help" in args_str or "-v" == args_str or "-h" == args_str:
            return CommandVerdict(CommandRisk.SAFE, f"Version/help check for '{base}'", True)

        # Without arguments it waits for a user, or behind a pipe for a program.
        if base in _INTERPRETERS and (ctx.arguments or _depth) and not _starts_a_file(ctx.arguments):
            return CommandVerdict(CommandRisk.CAUTION, f"'{base}' runs code that is not in a file", False)

        return CommandVerdict(
            CommandRisk.SAFE,
            f"Safe command: '{base}'",
            True,
        )

    if base in caution_cmds:
        # Check if caution commands have risky args
        if ctx.has_pipeline or ctx.has_subshell:
            return CommandVerdict(
                CommandRisk.RISKY,
                f"Caution command '{base}' with pipeline/subshell",
                False,
            )

        if _depth == 0:
            chained_subcommands = _split_unquoted_subcommands(ctx.raw_command, split_pipes=False)
            if len(chained_subcommands) > 1:
                highest_risky: CommandVerdict | None = None
                for subcmd in chained_subcommands[1:]:
                    sub_verdict = _evaluate_known_command(subcmd, policy=policy, _depth=_depth + 1)
                    if sub_verdict.risk in (CommandRisk.RISKY, CommandRisk.DANGEROUS):
                        if highest_risky is None or _RISK_ORDER[sub_verdict.risk] > _RISK_ORDER[highest_risky.risk]:
                            highest_risky = sub_verdict
                if highest_risky is not None:
                    return CommandVerdict(
                        highest_risky.risk,
                        f"Chained command after caution '{base}': {highest_risky.reason}",
                        False,
                    )

        # Safe sub-modes for GTFOBins-capable commands that were promoted from SAFE.
        # These common read-only invocations are demoted back to SAFE.
        if base == "find" and not any(a in ("-exec", "-execdir", "-ok", "-delete") for a in ctx.arguments):
            return CommandVerdict(CommandRisk.SAFE, "find without exec/delete", True)

        if base == "git":
            _SAFE_GIT_SUBCMDS = frozenset(
                {
                    "status",
                    "log",
                    "diff",
                    "branch",
                    "show",
                    "tag",
                    "describe",
                    "rev-parse",
                    "ls-files",
                    "remote",
                    "fetch",
                    "config",
                }
            )
            if ctx.arguments and ctx.arguments[0] in _SAFE_GIT_SUBCMDS:
                return CommandVerdict(
                    CommandRisk.SAFE,
                    f"git {ctx.arguments[0]} is read-only",
                    True,
                )

        if base in ("less", "more") and not ctx.has_pipeline:
            return CommandVerdict(CommandRisk.SAFE, f"'{base}' viewing file", True)

        if base in ("npm", "yarn", "pnpm", "pip", "pip3", "uv", "cargo", "go"):
            _SAFE_PKG_SUBCMDS = frozenset(
                {
                    "list",
                    "show",
                    "info",
                    "search",
                    "outdated",
                    "version",
                    "help",
                    "config",
                    "view",
                    "freeze",
                }
            )
            if ctx.arguments and ctx.arguments[0] in _SAFE_PKG_SUBCMDS:
                return CommandVerdict(
                    CommandRisk.SAFE,
                    f"{base} {ctx.arguments[0]} is read-only",
                    True,
                )

        if base in ("java", "javac") and not ctx.has_pipeline:
            return CommandVerdict(
                CommandRisk.CAUTION,
                f"'{base}' compilation/execution",
                True,
            )

        return CommandVerdict(
            CommandRisk.CAUTION,
            f"Generally safe command: '{base}'",
            True,
        )

    # Unknown command - treat with caution
    if ctx.has_pipeline or ctx.has_subshell or ctx.has_redirect:
        return CommandVerdict(
            CommandRisk.RISKY,
            f"Unknown command '{base}' with shell operators",
            False,
        )

    return CommandVerdict(
        CommandRisk.CAUTION,
        f"Unknown command: '{base}'",
        False,
    )
