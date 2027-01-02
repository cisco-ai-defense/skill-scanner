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
Bash script taint tracker for behavioral analysis.

Performs lightweight dataflow analysis on bash scripts to detect
multi-line data flows from sensitive sources to dangerous sinks.

Tracks:
- Variable assignments from tainted sources (command substitution, env, file reads)
- Taint propagation through variable usage
- Taint sinks (curl, wget, nc, eval, exec, source)
- Pipe chains with credential data
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from typing import Any
from urllib.parse import urlsplit


class BashTaintType(Enum):
    """Types of taint that can flow through bash variables."""

    CREDENTIAL = auto()  # Credential / secret file data
    SENSITIVE_FILE = auto()  # General sensitive file read
    ENV_VAR = auto()  # Environment variable (may contain secrets)
    NETWORK_INPUT = auto()  # Data from curl/wget
    USER_INPUT = auto()  # Data from read/stdin
    COMMAND_OUTPUT = auto()  # Output of arbitrary command


@dataclass
class TaintedVariable:
    """A variable that carries tainted data."""

    name: str
    taints: set[BashTaintType]
    source_line: int
    source_snippet: str


@dataclass
class BashTaintFlow:
    """A detected taint flow from source to sink."""

    source_var: str
    source_line: int
    source_snippet: str
    sink_command: str
    sink_line: int
    sink_snippet: str
    taints: set[BashTaintType]
    severity: str  # CRITICAL, HIGH, MEDIUM


@dataclass
class BashDownloadedExecutable:
    """A downloaded file subsequently made executable or invoked."""

    url: str
    destination: str
    download_line: int
    sink_line: int
    download_index: int = 0


class _DownloadExpansionLimit(ValueError):
    """The current command exhausted its shell-value expansion budget."""


@dataclass
class _DownloadExpansion:
    """Bound retained expansions across all arguments of one command."""

    variables: dict[str, str]
    remaining: int = 65536

    def value(self, token: str) -> str:
        """Resolve one value, stopping this command when its budget is spent."""
        if self.remaining <= 0:
            raise _DownloadExpansionLimit
        value = _download_value(token, self.variables)
        self.remaining -= len(value)
        if self.remaining < 0:
            raise _DownloadExpansionLimit
        return value


def _download_value(token: str, variables: dict[str, str], *, expand: bool = True) -> str:
    """Resolve adjacent shell fragments, preserving single quotes and escapes."""
    # Expansion is bounded because the input is untrusted shell source.
    limit = 4096
    if len(token) > limit:
        return ""
    parts: list[str] = []
    quote = ""
    index = 0
    size = 0
    while index < len(token):
        char = token[index]
        if char == quote or (not quote and char in "\"'"):
            quote = "" if quote else char
            index += 1
            continue
        if char == "\\" and quote != "'" and index + 1 < len(token):
            following = token[index + 1]
            if not quote or following in '\\$`"\n':
                value = following
                index += 2
            else:
                value = char
                index += 1
        elif expand and quote != "'" and (match := _VAR_REF.match(token, index)):
            value = variables.get(match[2], "${" + match[2] + "}")
            index = match.end()
        else:
            value = char
            index += 1
        size += len(value)
        if size > limit:
            return ""
        parts.append(value)
    return "".join(parts)


_SHELL_REDIRECT = re.compile(r"([0-9]*)(<<<|<<-|<<|>>|>\||>&|<&|<>|>|<)|(&>>|&>)")
_CURL_VALUE_OPTIONS = frozenset(
    {
        "--proxy",
        "--preproxy",
        "--proxy1.0",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
        "--referer",
        "--header",
        "--proxy-header",
        "--user-agent",
        "--user",
        "--proxy-user",
        "--request",
        "--request-target",
        "--data",
        "--data-ascii",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--json",
        "--url-query",
        "--form",
        "--form-string",
        "--cookie",
        "--cookie-jar",
        "--config",
        "--upload-file",
        "--cert",
        "--key",
        "--cacert",
        "--capath",
        "--connect-to",
        "--resolve",
        "--doh-url",
        "--output-dir",
        "--dump-header",
        "--write-out",
        "--connect-timeout",
        "--max-time",
        "--retry",
        "--limit-rate",
        "--stderr",
        "--trace",
        "--trace-ascii",
    }
)
_CURL_SHORT_VALUES = frozenset("AbcCdDeEFHKmoPQrtTuUwXxYyz")
_WGET_VALUE_OPTIONS = frozenset(
    {
        "--referer",
        "--header",
        "--user-agent",
        "--post-data",
        "--post-file",
        "--directory-prefix",
        "--output-file",
        "--append-output",
        "--input-file",
        "--execute",
        "--user",
        "--password",
    }
)
_WGET_SHORT_VALUES = frozenset("OoaieUPTtwQ")


@dataclass
class _DownloadRedirections:
    """Separate command operands from known file-backed streams and overwritten paths."""

    args: list[str] = field(default_factory=list)
    stdin: str | None = None
    stdout: str | None = None
    truncated: set[str] = field(default_factory=set)


def _download_redirects(command: list[str], expansion: _DownloadExpansion) -> _DownloadRedirections:
    """Remove shell redirects and track descriptor snapshots in source order.

    Descriptor copies capture readable and writable capabilities at that moment.
    Truncation remains significant even if a later redirect replaces the stream.
    """
    result = _DownloadRedirections()
    unknown = (None, None)
    descriptors: dict[str, tuple[str | None, str | None]] = {}
    index = 0
    while index < len(command):
        redirect = _SHELL_REDIRECT.fullmatch(command[index])
        if redirect is None:
            result.args.append(command[index])
            index += 1
            continue
        if index + 1 >= len(command):
            result.args = []
            return result
        fd, operator, both = redirect.groups()
        fd = (fd or ("0" if operator and operator.startswith("<") else "1")).lstrip("0") or "0"
        if operator in {"<<", "<<-", "<<<"}:
            descriptors[fd] = unknown
        else:
            target = expansion.value(command[index + 1])
            if both or operator in {">", ">>", ">|", "<", "<>"}:
                path = posixpath.normpath(target) if target else None
                readable = path if operator in {"<", "<>"} else None
                writable = path if operator != "<" else None
                descriptors[fd] = (readable, writable)
                if path and (both == "&>" or operator in {">", ">|"}):
                    result.truncated.add(path)
                if both:
                    descriptors["2"] = descriptors[fd]
            elif operator in {">&", "<&"}:
                source = target.removesuffix("-")
                if source.isascii() and source.isdigit():
                    source = source.lstrip("0") or "0"
                    descriptors[fd] = descriptors.get(source, unknown)
                    if target.endswith("-"):
                        descriptors[source] = unknown
                elif operator == ">&" and not redirect[1] and target != "-":
                    # Bash's unnumbered >&file redirects both output streams.
                    path = posixpath.normpath(target) if target else None
                    descriptors["1"] = descriptors["2"] = (None, path)
                    if path:
                        result.truncated.add(path)
                else:
                    descriptors[fd] = unknown
        index += 2
    result.stdin = descriptors.get("0", unknown)[0]
    result.stdout = descriptors.get("1", unknown)[1]
    return result


def _download_target(
    command: list[str], expansion: _DownloadExpansion, stdout: str | None = None
) -> tuple[str, str] | None:
    """Prefer explicit downloader output over a stdout redirection."""
    name = expansion.value(command[0]).rsplit("/", 1)[-1]
    if name not in {"curl", "wget", "fetch"}:
        return None
    short_option = "O" if name == "wget" else "o"
    long_option = "--output-document" if name == "wget" else "--output"
    explicit = None
    url = None
    index = 1
    output_mode = "stdout" if name == "curl" else "default"
    output_selectors = 0
    output_directory = None
    server_name = False
    options_done = False
    value_options = _CURL_VALUE_OPTIONS if name == "curl" else _WGET_VALUE_OPTIONS if name == "wget" else frozenset()
    short_values = _CURL_SHORT_VALUES if name == "curl" else _WGET_SHORT_VALUES if name == "wget" else {"o"}
    while index < len(command):
        token = expansion.value(command[index])
        if not options_done and token == "--":
            options_done = True
        elif not options_done and token.startswith("--"):
            option, separator, operand = token.partition("=")
            if option == long_option or option in value_options or (name == "curl" and option == "--url"):
                if not separator:
                    if index + 1 >= len(command):
                        return None
                    index += 1
                    operand = expansion.value(command[index])
                if option == long_option:
                    explicit = operand
                    output_mode = "explicit"
                    output_selectors += 1
                elif name == "curl" and option == "--output-dir":
                    output_directory = operand
                elif name == "curl" and option == "--url":
                    if url is not None or not operand.startswith(("https://", "http://")):
                        return None
                    url = operand
            elif name == "curl" and option in {"--remote-name", "--remote-name-all", "--out-null", "--no-remote-name"}:
                output_mode = (
                    "discard" if option == "--out-null" else "stdout" if option == "--no-remote-name" else "remote"
                )
                output_selectors += 1
            elif name == "curl" and option == "--remote-header-name":
                server_name = True
        elif not options_done and token.startswith("-"):
            for offset, flag in enumerate(token[1:], 1):
                if name == "curl" and flag == "O":
                    output_mode = "remote"
                    output_selectors += 1
                if name == "curl" and flag == "J":
                    server_name = True
                if flag not in short_values:
                    continue
                operand = token[offset + 1 :]
                if not operand:
                    if index + 1 >= len(command):
                        return None
                    operand = expansion.value(command[index + 1])
                    index += 1
                if flag == short_option:
                    explicit = operand
                    output_mode = "explicit"
                    output_selectors += 1
                break
        else:
            if token.startswith(("https://", "http://")):
                if url is not None:
                    return None
                url = token
        index += 1
    if url is None or (name == "curl" and output_selectors > 1):
        return None
    if output_mode == "remote":
        if server_name or any(char in url for char in "{}[]"):
            return None
        try:
            destination = posixpath.basename(urlsplit(url).path)
        except ValueError:
            return None
        if destination in {"", ".", "..", "-"}:
            return None
    else:
        destination = explicit if output_mode == "explicit" else "-" if output_mode == "stdout" else None
    if destination == "-":
        destination = stdout
    elif destination and output_directory:
        # Curl prefixes its directory even when the output operand starts with '/'.
        destination = f"{output_directory}/{destination}"
    if not destination or destination == "-":
        return None
    return url, posixpath.normpath(destination)


def _shell_script_operand(args: list[str], expansion: _DownloadExpansion) -> tuple[list[str], bool]:
    """Return the raw script operand or indicate that the shell reads commands from stdin."""
    index = 0
    reads_stdin = False
    while index < len(args):
        option = expansion.value(args[index])
        if option in {"--", "-"}:
            operands = args[index + 1 : index + 2]
            return ([], True) if reads_stdin else (operands, not operands)
        if option in {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}:
            if index + 1 >= len(args):
                return [], False
            index += 2
            continue
        if option.startswith(("-", "+")):
            if not option.startswith("--"):
                flags = option[1:]
                if "c" in flags:
                    return [], False
                if "s" in flags:
                    reads_stdin = True
                if flags.endswith(("o", "O")):
                    if index + 1 >= len(args):
                        return [], False
                    index += 1
            index += 1
            continue
        return ([], True) if reads_stdin else (args[index : index + 1], False)
    return [], True


def _chmod_sets_execute(mode: str) -> bool:
    """Apply symbolic execute-bit changes in order to a fresh non-executable file."""
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return bool(int(mode, 8) & 0o111)
    bits = 0
    classes = {"u": 4, "g": 2, "o": 1}
    for clause in mode.split(","):
        match = re.fullmatch(r"([ugoa]*)([+=-].*)", clause)
        if not match:
            return False
        who, changes = match.groups()
        selected = 7 if not who or "a" in who else sum(classes[c] for c in set(who))
        end = 0
        for change in re.finditer(r"([+=-])([ugo]|[rwxXst]*)", changes):
            if change.start() != end:
                return False
            operator, permissions = change.groups()
            executable = "x" in permissions or ("X" in permissions and bool(bits))
            executable = executable or any(bits & classes[c] for c in permissions if c in classes)
            requested = selected if executable else 0
            if operator == "+":
                bits |= requested
            elif operator == "-":
                bits &= ~requested
            else:
                bits = (bits & ~selected) | requested
            end = change.end()
        if end != len(changes):
            return False
    return bool(bits)


def _download_sink(command: list[str], expansion: _DownloadExpansion, stdin: str | None = None) -> list[str]:
    """Recognize explicit execute modes and supported invocation forms."""
    name = expansion.value(command[0]).rsplit("/", 1)[-1]
    args = command[1:]
    reads_stdin = False
    if name == "chmod":
        index = 0
        while index < len(args):
            option = expansion.value(args[index])
            if option == "--":
                index += 1
                break
            if not option.startswith("-") or (len(option) > 1 and option[1] in "rwxXstugo"):
                break
            if option in {
                "--recursive",
                "--changes",
                "--silent",
                "--quiet",
                "--verbose",
                "--preserve-root",
                "--no-preserve-root",
            }:
                index += 1
            elif option.startswith("-") and len(option) > 1 and all(flag in "Rcfv" for flag in option[1:]):
                index += 1
            else:
                # Reference modes and unknown options need filesystem semantics.
                return []
        if index >= len(args):
            return []
        mode = expansion.value(args[index])
        if not _chmod_sets_execute(mode):
            return []
        targets = args[index + 1 :]
    elif name == "exec":
        index = 0
        while index < len(args):
            option = expansion.value(args[index])
            if option == "--":
                index += 1
                break
            if option == "-a":
                index += 2
            elif option in {"-c", "-l", "-cl", "-lc"}:
                index += 1
            else:
                break
        args = args[index:]
        if args and expansion.value(args[0]).rsplit("/", 1)[-1] in {"bash", "sh", "zsh"}:
            targets, reads_stdin = _shell_script_operand(args[1:], expansion)
        else:
            targets = args[:1]
    elif name in {"bash", "sh", "zsh"}:
        targets, reads_stdin = _shell_script_operand(args, expansion)
    elif name in {"source", "."}:
        if args and args[0].startswith("-"):
            return []
        targets = args[:1]
    else:
        raw_name = command[0].strip("\"'")
        if not raw_name.startswith(("/", "./", "../", "$", "~")):
            return []
        targets = command[:1]
    if reads_stdin:
        return [stdin] if stdin else []
    resolved: list[str] = []
    seen: set[str] = set()
    for token in targets:
        try:
            value = expansion.value(token)
        except _DownloadExpansionLimit:
            break
        if value:
            path = posixpath.normpath(value)
            if path not in seen:
                seen.add(path)
                resolved.append(path)
    return resolved


def _download_shell_line(line: str, quote: str, in_word: bool) -> tuple[str, str, bool, bool]:
    """Strip actual comments and recognize unescaped backslash-newlines."""
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\" and quote != "'":
            if index + 1 == len(line):
                return line[:-1], quote, True, True
            in_word = True
            index += 2
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
            in_word = True
        elif char == "#" and not in_word:
            return line[:index], quote, False, False
        else:
            in_word = not (char.isspace() or char in ";&|<>")
        index += 1
    return line, quote, in_word, False


_DOWNLOAD_OPERATOR = re.compile(r"&>>|&>|(?:[0-9]+)?(?:<<-|<<<|<<|>>|>&|<&|<>|>\||[<>])|&&|\|\||[;&|]")
_DOWNLOAD_ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", re.DOTALL)


def _download_tokens(line: str) -> list[str]:
    """Keep raw shell words intact, including adjacent quotes and escapes."""
    tokens: list[str] = []
    index = 0
    while index < len(line):
        if line[index].isspace():
            index += 1
            continue
        if line[index] == "#":
            break
        if operator := _DOWNLOAD_OPERATOR.match(line, index):
            tokens.append(operator[0])
            index = operator.end()
            continue
        start = index
        quote = ""
        while index < len(line):
            char = line[index]
            if char == "\\" and quote != "'":
                if index + 1 == len(line):
                    raise ValueError("Incomplete shell escape")
                index += 2
                continue
            if quote:
                if char == quote:
                    quote = ""
            elif char in "\"'":
                quote = char
            elif char.isspace() or char in ";&|<>":
                break
            index += 1
        if quote:
            raise ValueError("Unterminated shell quote")
        tokens.append(line[start:index])
    return tokens


def _download_heredocs(tokens: list[str]) -> list[tuple[str, bool]]:
    """Recognize heredocs outside quoted words and arithmetic expansions."""
    heredocs: list[tuple[str, bool]] = []
    arithmetic_depth = 0
    for index, token in enumerate(tokens):
        if token.startswith(("'", '"')):
            continue
        if arithmetic_depth:
            arithmetic_depth = max(0, arithmetic_depth + token.count("(") - token.count(")"))
            continue
        if "((" in token:
            arithmetic = token[token.index("((") :]
            arithmetic_depth = max(0, arithmetic.count("(") - arithmetic.count(")"))
        elif re.fullmatch(r"\d*<<-?", token) and index + 1 < len(tokens):
            # Delimiters undergo quote removal, never parameter expansion.
            delimiter = _download_value(tokens[index + 1], {}, expand=False)
            heredocs.append((delimiter, token.endswith("-")))
    return heredocs


def analyze_bash_downloads(content: str) -> list[BashDownloadedExecutable]:
    """Match simple shell download destinations with later execution intent.

    This is a line-based heuristic, not a shell interpreter or a control-flow
    proof. Variables retain unresolved placeholders; no environment is read.
    """
    variables: dict[str, str] = {}
    downloads: dict[str, tuple[str, int, int]] = {}
    reported: set[int] = set()
    download_index = 0
    findings: list[BashDownloadedExecutable] = []
    pending: list[str] = []
    quote = ""
    in_word = False
    start_line = 1
    heredocs: list[tuple[str, bool]] = []
    for line_number, raw_line in enumerate(content.splitlines(), 1):
        if heredocs:
            delimiter, strip_tabs = heredocs[0]
            if (raw_line.lstrip("\t") if strip_tabs else raw_line) == delimiter:
                heredocs.pop(0)
            continue
        if not pending:
            start_line = line_number
        code, quote, in_word, continued = _download_shell_line(raw_line, quote, in_word)
        pending.append(code)
        if continued:
            continue
        if quote:
            pending.append("\n")
            continue
        line = "".join(pending)
        pending.clear()
        in_word = False
        try:
            tokens = _download_tokens(line)
        except ValueError:
            continue
        heredocs.extend(_download_heredocs(tokens))
        command: list[str] = []
        for token in [*tokens, ";"]:
            if token not in {";", "&&", "||", "|", "&"}:
                command.append(token)
                continue
            while command and command[0] in {"then", "do", "else", "command", "if", "elif", "while", "until", "!"}:
                command.pop(0)
            if not command:
                continue
            expansion = _DownloadExpansion(variables)
            try:
                redirects = _download_redirects(command, expansion)
            except _DownloadExpansionLimit:
                command = []
                continue
            for path in redirects.truncated:
                downloads.pop(path, None)
            command = redirects.args
            while command and command[0] in {"then", "do", "else", "command", "if", "elif", "while", "until", "!"}:
                command.pop(0)
            if not command:
                continue
            if command[0] == "export" and len(command) == 2:
                command = command[1:]
            if len(command) == 1 and (assignment := _DOWNLOAD_ASSIGNMENT.fullmatch(command[0])):
                variables[assignment[1]] = _download_value(assignment[2], variables)
            else:
                if command[0].strip("\"'") in {"cd", "pushd", "popd"}:
                    downloads = {path: download for path, download in downloads.items() if posixpath.isabs(path)}
                try:
                    download = _download_target(command, expansion, redirects.stdout)
                    targets = _download_sink(command, expansion, redirects.stdin)
                except _DownloadExpansionLimit:
                    command = []
                    continue
                if download:
                    url, destination = download
                    download_index += 1
                    downloads[destination] = (url, start_line, download_index)
                for destination in targets:
                    if destination not in downloads:
                        continue
                    url, download_line, identity = downloads[destination]
                    if identity in reported:
                        continue
                    findings.append(BashDownloadedExecutable(url, destination, download_line, start_line, identity))
                    reported.add(identity)
            command = []
    return findings


# Patterns that introduce taint via command substitution
_CREDENTIAL_FILE_PATTERNS = [
    re.compile(
        r"(?:cat|head|tail|less|more)\s+[^\s]*(?:\.env|\.pem|\.key|\.crt|credentials|\.ssh|\.aws|\.gnupg|\.netrc|secret|token|password)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:cat|head|tail|less|more)\s+[^\s]*/etc/(?:passwd|shadow|hosts)"),
]

_SENSITIVE_FILE_PATTERNS = [
    re.compile(r"(?:cat|head|tail|less|more)\s+"),
]

_ENV_PATTERNS = [
    re.compile(
        r"\$\{?(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIALS?|AUTH|AWS_SECRET|PRIVATE_KEY|DB_PASS)", re.IGNORECASE
    ),
    re.compile(r"printenv\s"),
]

_NETWORK_SOURCE_PATTERNS = [
    re.compile(r"(?:curl|wget)\s"),
]

# Sink patterns — commands that consume tainted data dangerously
_NETWORK_SINK_PATTERN = re.compile(r"(?:curl|wget|nc|ncat|netcat)\b")
_EXEC_SINK_PATTERN = re.compile(r"(?:eval|exec|bash|sh|zsh|source|python3?|node|ruby|perl)\b")

# Variable assignment patterns. Bash accepts the same assignment behind a
# declaration builtin, optionally with flags (``local -r NAME=...``).
_ASSIGN_PREFIX = (
    r"^(?:export\s+|(?P<declaration>(?:local|declare|typeset|readonly)\s+(?:[-+][A-Za-z]+\s+)*(?:--\s+)?))?"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)="
)
# A comment may follow the value.
_ASSIGN_END = r"(?:\s+#.*)?\s*$"
_VAR_ASSIGN_CMD_SUB = re.compile(_ASSIGN_PREFIX + r'(?P<quote>"?)\$\((?P<command>.*)\)(?P=quote)' + _ASSIGN_END)
_VAR_ASSIGN_BACKTICK = re.compile(_ASSIGN_PREFIX + r'(?P<quote>"?)`(?P<command>.*)`(?P=quote)' + _ASSIGN_END)
_VAR_ASSIGN_SIMPLE = re.compile(_ASSIGN_PREFIX + r"(?P<value>.+)$")
_ASSIGN_START = re.compile(_ASSIGN_PREFIX)
# A declaration that gives its names no value: ``local a b`` or ``declare -i n``.
_BARE_DECLARATION = re.compile(
    r"^(?P<declaration>(?:local|declare|typeset)\s+(?:[-+][A-Za-z]+\s+)*(?:--\s+)?)"
    r"(?P<names>[A-Za-z_][A-Za-z0-9_]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)*)\s*$"
)
_FUNCTION_START = re.compile(r"^(?:function\s+[\w:.-]+\s*(?:\(\s*\))?|[\w:.-]+\s*\(\s*\))\s*(?:\{.*)?$")
# A backtick behind a backslash is nested in the substitution and does not end it.
_UNESCAPED_BACKTICK = re.compile(r"(?<!\\)(?:\\\\)*`")

# Download-path expansion accepts only a plain reference with an optional
# closing brace; a brace after an unbraced name is literal shell text.
_VAR_REF = re.compile(r"\$(\{)?([A-Za-z_][A-Za-z0-9_]*)(?(1)\})")
# Taint tracking must also see parameter operators and array subscripts such
# as ${name:-default} and ${name[0]}. Match only the reference prefix so nested
# defaults can still expose their own references.
_TAINT_VAR_REF = re.compile(r"\$(\{)?([A-Za-z_][A-Za-z0-9_]*)(?(1)(?=[}:#%/+=?^,@-]|\[))")


def analyze_bash_script(content: str, file_path: str) -> list[BashTaintFlow]:
    """Analyze a bash script for taint flows from sensitive sources to sinks.

    Args:
        content: The bash script content.
        file_path: Path to the file (for reporting).

    Returns:
        List of detected taint flows.
    """
    flows: list[BashTaintFlow] = []
    tainted_vars: dict[str, TaintedVariable] = {}
    # Names a function may hold as locals. An assignment to one of them can
    # change the local and leave the enclosing value as it was.
    local_names: set[str] = set()
    function_indent: int | None = None
    open_braces = 0
    heredocs: list[tuple[str, bool]] = []

    lines = content.split("\n")

    for line_num, raw_line in enumerate(lines, 1):
        line = raw_line.strip()

        # Skip comments and empty lines
        if not line or line.startswith("#"):
            continue

        # --- Phase 1: Track variable assignments that introduce taint ---
        # The commands on a line are tracked one at a time, in the order bash
        # runs them. A sink can be any of them, so each command reads its
        # variables as they are at that point. An assignment behind another
        # command may not run: that command can open a loop, a test or a
        # function on the same line.
        referenced: list[TaintedVariable] = []
        opens_line = True
        commands = _split_commands(line)
        only_assignments = all(_ASSIGN_START.match(command) for command, _ in commands)
        for command, conditional in commands:
            start = _ASSIGN_START.match(command)
            opens_line = opens_line and bool(start)
            name = start.group("name") if start else ""
            old = tainted_vars.get(name)
            writes_a_local = (
                start is not None and name in local_names and "g" not in _declaration(start.group("declaration"))[1]
            )
            may_not_replace = conditional or not opens_line or writes_a_local
            _track_variable_assignment(command, line_num, tainted_vars, may_not_replace, only_assignments)
            local_names.update(_declared_locals(command))
            # A command can send its own variable before or after assigning it.
            own = _carried_along(old, tainted_vars[name]) if old else None
            for ref_match in _TAINT_VAR_REF.finditer(command):
                ref_name = ref_match.group(2)
                if ref_name in tainted_vars:
                    referenced.append(own if own and ref_name == name else tainted_vars[ref_name])

        # --- Phase 2: Check for tainted data reaching sinks ---
        _check_sinks(line, line_num, referenced, flows)

        # The locals end with the function. Where its end is not clear they are
        # kept, so that an assignment to a local never clears the outer value.
        indent = len(raw_line) - len(raw_line.lstrip())
        if heredocs:  # A brace in this text belongs to no function
            delimiter, strip_tabs = heredocs[0]
            if (raw_line.lstrip("\t") if strip_tabs else raw_line) == delimiter:
                heredocs.pop(0)
            continue
        if "<<" in line:
            try:
                heredocs.extend(_download_heredocs(_download_tokens(line)))
            except ValueError:
                heredocs.append(("\n", False))  # Its end is unknown, and so is that of the function
        if function_indent is None:
            if not _FUNCTION_START.match(line):
                continue
            if "{" in line and line.endswith("}"):
                local_names.clear()
                continue
            function_indent, open_braces = indent, 0
        open_braces += line.endswith("{") - line.startswith("}")
        if line.startswith("}") and open_braces == 0 and indent == function_indent:
            local_names.clear()
            function_indent = None

    return flows


def _classify_command_taint(command: str) -> set[BashTaintType]:
    """Determine what taint types a command introduces."""
    taints: set[BashTaintType] = set()

    for pat in _CREDENTIAL_FILE_PATTERNS:
        if pat.search(command):
            taints.add(BashTaintType.CREDENTIAL)
            return taints  # Credential is the strongest, return early

    for pat in _ENV_PATTERNS:
        if pat.search(command):
            taints.add(BashTaintType.ENV_VAR)

    for pat in _NETWORK_SOURCE_PATTERNS:
        if pat.search(command):
            taints.add(BashTaintType.NETWORK_INPUT)

    for pat in _SENSITIVE_FILE_PATTERNS:
        if pat.search(command):
            taints.add(BashTaintType.SENSITIVE_FILE)

    if not taints:
        taints.add(BashTaintType.COMMAND_OUTPUT)

    return taints


def _carried_along(old: TaintedVariable, new: TaintedVariable) -> TaintedVariable:
    """Give a variable what it carried before and after an assignment."""
    if _names_another_source(old.taints, new.taints):
        return replace(old, taints=old.taints | new.taints)
    return new


def _names_another_source(taints: set[BashTaintType], known: set[BashTaintType]) -> bool:
    """Tell whether ``taints`` holds a source that ``known`` lacks. Plain command output is none."""
    return not taints - {BashTaintType.COMMAND_OUTPUT} <= known


def _top_level_marks(text: str) -> Iterator[tuple[int, str]]:
    """Yield what a scan of ``text`` finds outside quotes and substitutions.

    The marks are ``;``, ``&&``, ``||``, ``|`` and ``&`` with their position,
    ``)`` for a parenthesis that closes nothing, and ``unclosed`` when a quote
    or a substitution is still open at the end.
    """
    # Each open substitution keeps its closer and the quoting around it.
    stack: list[tuple[str, bool]] = []
    quoted = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 1
        elif char == "'" and not quoted:
            index = text.find("'", index + 1)
            if index < 0:
                yield len(text), "unclosed"
                return
        elif char == '"':
            quoted = not quoted
        elif char == "`" and stack and stack[-1][0] == "`":
            quoted = stack.pop()[1]
        elif char == "`" or text.startswith(("$(", "${"), index) or (char == "(" and not quoted):
            stack.append(("`" if char == "`" else "}" if text.startswith("${", index) else ")", quoted))
            quoted = quoted and text.startswith("${", index)
            index += char == "$"
        elif char == "}" and stack and stack[-1][0] == "}":
            quoted = stack.pop()[1]
        elif char == ")" and not quoted:
            if not stack:
                yield index, ")"
            elif stack[-1][0] == ")":
                quoted = stack.pop()[1]
        elif not stack and not quoted:
            if char == "#" and (index == 0 or text[index - 1] in " \t;&"):
                return
            if char == ";":
                yield index, ";"
            elif text.startswith(("&&", "||"), index):
                yield index, char * 2
                index += 1
            elif char == "|" and text[index - 1 : index] != ">":
                yield index, "|"
            elif char == "&" and text[index - 1 : index] not in {">", "<", "|"} and text[index + 1 : index + 2] != ">":
                yield index, "&"
        index += 1
    if stack or quoted:
        yield len(text), "unclosed"


def _split_commands(line: str) -> list[tuple[str, bool]]:
    """Split a line into the commands bash runs one after another.

    Each command comes with whether it may leave its variable as it was: it
    follows ``&&`` or ``||`` and may not run, or it is a pipeline or runs in
    the background, where bash uses a subshell. A line whose quoting or
    nesting the scan cannot follow is returned whole.
    """
    marks = list(_top_level_marks(line))
    if any(mark in {")", "unclosed"} for _, mark in marks):
        return [(line, False)]
    commands: list[tuple[str, bool]] = []
    start = 0
    list_start = 0  # where the list begins that a ``&`` sends to the background
    conditional = False
    for index, mark in [*marks, (len(line), ";")]:
        if mark == "|":
            conditional = True
            continue
        if command := line[start:index].strip():
            commands.append((command, conditional))
        start = index + len(mark)
        conditional = mark in {"&&", "||"}
        if mark == "&":
            commands[list_start:] = [(command, True) for command, _ in commands[list_start:]]
        if not conditional:
            list_start = len(commands)
    return commands


def _spans_several_substitutions(match: re.Match[str]) -> bool:
    """Tell whether a greedy match ran past the first substitution on the line.

    ``A="$(x)"; B="$(y)"`` matches as one assignment whose command is
    ``x)"; B="$(y``, which closes a parenthesis it never opened.
    """
    command = match.group("command")
    if match.re is _VAR_ASSIGN_BACKTICK:
        return bool(_UNESCAPED_BACKTICK.search(command))
    return any(mark == ")" for _, mark in _top_level_marks(command))


def _declaration(text: str | None) -> tuple[str, str]:
    """Give the builtin in front of an assignment and the options it switches on."""
    words = (text or "").split()
    return (words[0] if words else ""), "".join(word[1:] for word in words[1:] if word.startswith("-"))


def _assigns_nothing(builtin: str, options: str) -> bool:
    """Tell whether the options make the builtin print variables or name functions.

    ``declare -p NAME=value`` and ``readonly -f NAME=value`` fail and leave
    ``NAME`` as it was. ``readonly -p NAME=value`` still assigns.
    """
    return bool(set(options) & set("f" if builtin == "readonly" else "fFp"))


def _makes_local(builtin: str, options: str) -> bool:
    """Tell whether a declaration inside a function makes its names local."""
    return builtin in {"local", "declare", "typeset"} and "g" not in options and not _assigns_nothing(builtin, options)


def _declared_locals(command: str) -> set[str]:
    """Name the variables a command may make local to a function."""
    match = _BARE_DECLARATION.match(command)
    names = match.group("names").split() if match else []
    if not match and (match := _ASSIGN_START.match(command)):
        names = [match.group("name")]
    return set(names) if match and _makes_local(*_declaration(match.group("declaration"))) else set()


def _record_assignment(
    match: re.Match[str],
    taints: set[BashTaintType],
    line: str,
    line_num: int,
    tainted_vars: dict[str, TaintedVariable],
    conditional: bool,
) -> None:
    """Store what an assignment gives its variable."""
    name = match.group("name")
    previous = tainted_vars.get(name)
    builtin, options = _declaration(match.group("declaration"))
    if _assigns_nothing(builtin, options):
        return
    if previous and (_makes_local(builtin, options) or conditional):
        # Inside a function local, declare and typeset make a local, and the
        # enclosing value is back once the function returns. Where a function
        # ends cannot be told line by line, so the variable keeps what it
        # carried before. So does one behind && or ||, in a pipeline or in the
        # background, which may not change it, and one that may write to a
        # local declared earlier.
        if _names_another_source(taints, previous.taints):
            # A credential read here is the source worth reporting.
            if BashTaintType.CREDENTIAL in taints - previous.taints:
                previous = replace(previous, source_line=line_num, source_snippet=line)
            tainted_vars[name] = replace(previous, taints=taints | previous.taints)
        return
    tainted_vars[name] = TaintedVariable(name=name, taints=taints, source_line=line_num, source_snippet=line)


def _track_variable_assignment(
    line: str,
    line_num: int,
    tainted_vars: dict[str, TaintedVariable],
    conditional: bool,
    only_assignments: bool,
) -> None:
    """Check if a line is a variable assignment that introduces or propagates taint."""

    # Check command substitution: VAR=$(command)
    match = _VAR_ASSIGN_CMD_SUB.match(line) or _VAR_ASSIGN_BACKTICK.match(line)
    quoted_or_declared = bool(match and (match.group("quote") or match.group("declaration")))
    if match and not (quoted_or_declared and _spans_several_substitutions(match)):
        var_name = match.group("name")
        command = match.group("command")
        taints = _classify_command_taint(command)
        if (quoted_or_declared or not only_assignments) and var_name not in tainted_vars:
            # Benign scripts use these forms, and assignments next to other
            # commands, for paths, versions and checksums, as in
            # DIR="$(cd "$(dirname "$0")" && pwd)", VERSION="$(cat VERSION)" or
            # hash=$(sha256sum "$file") || return 1. Output of an arbitrary
            # command, or a file whose name does not suggest a credential, is
            # too weak a source to start tracking a variable there.
            taints -= {BashTaintType.COMMAND_OUTPUT, BashTaintType.SENSITIVE_FILE}

        # Also propagate taints from variables used in the command
        for ref_match in _TAINT_VAR_REF.finditer(command):
            ref_name = ref_match.group(2)
            if ref_name in tainted_vars:
                taints.update(tainted_vars[ref_name].taints)

        if taints:
            _record_assignment(match, taints, line, line_num, tainted_vars, conditional)
        return

    # Check simple assignment: VAR=value (check if RHS uses tainted vars)
    match = _VAR_ASSIGN_SIMPLE.match(line)
    if match:
        rhs = match.group("value")

        propagated_taints: set[BashTaintType] = set()
        for ref_match in _TAINT_VAR_REF.finditer(rhs):
            ref_name = ref_match.group(2)
            if ref_name in tainted_vars:
                propagated_taints.update(tainted_vars[ref_name].taints)

        # Check if RHS directly references sensitive env vars
        for pat in _ENV_PATTERNS:
            if pat.search(rhs):
                propagated_taints.add(BashTaintType.ENV_VAR)

        if propagated_taints:
            _record_assignment(match, propagated_taints, line, line_num, tainted_vars, conditional)


def _check_sinks(
    line: str,
    line_num: int,
    referenced_tainted: list[TaintedVariable],
    flows: list[BashTaintFlow],
) -> None:
    """Check if a line sends the tainted variables it references to a dangerous sink."""

    if not referenced_tainted:
        return

    # Check if the line is a network sink
    is_network_sink = bool(_NETWORK_SINK_PATTERN.search(line))
    is_exec_sink = bool(_EXEC_SINK_PATTERN.search(line))

    if not is_network_sink and not is_exec_sink:
        return

    for tainted_var in referenced_tainted:
        combined_taints = tainted_var.taints

        # Determine severity
        if BashTaintType.CREDENTIAL in combined_taints and is_network_sink:
            severity = "CRITICAL"
        elif BashTaintType.SENSITIVE_FILE in combined_taints and is_network_sink:
            severity = "CRITICAL"
        elif BashTaintType.ENV_VAR in combined_taints and is_network_sink:
            severity = "HIGH"
        elif BashTaintType.NETWORK_INPUT in combined_taints and is_exec_sink:
            severity = "HIGH"
        elif is_network_sink:
            severity = "MEDIUM"
        elif is_exec_sink:
            severity = "MEDIUM"
        else:
            severity = "MEDIUM"

        sink_cmd = ""
        if is_network_sink:
            m = _NETWORK_SINK_PATTERN.search(line)
            if m:
                sink_cmd = m.group(0)
        elif is_exec_sink:
            m = _EXEC_SINK_PATTERN.search(line)
            if m:
                sink_cmd = m.group(0)

        flows.append(
            BashTaintFlow(
                source_var=tainted_var.name,
                source_line=tainted_var.source_line,
                source_snippet=tainted_var.source_snippet,
                sink_command=sink_cmd,
                sink_line=line_num,
                sink_snippet=line,
                taints=combined_taints,
                severity=severity,
            )
        )
