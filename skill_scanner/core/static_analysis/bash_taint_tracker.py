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
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from typing import Any
from urllib.parse import urlsplit

from ..shell_semantics import interpreter_reads_stdin_program

SHELL_DECOMPRESSORS = frozenset({"gzip", "bzip2", "xz", "zstd"})
_SHELL_PACKED_DECODERS = SHELL_DECOMPRESSORS | {"base64"}


def shell_decompresses_to_stdout(executable: str, arguments: tuple[str, ...]) -> bool:
    """Recognize supported decompressor modes that write decoded bytes to stdout."""
    if executable not in SHELL_DECOMPRESSORS:
        return False
    flags: set[str] = set()
    for argument in arguments:
        if argument == "--":
            break
        if argument in {"--decompress", "--uncompress"}:
            flags.add("d")
        elif argument == "--stdout":
            flags.add("c")
        elif argument.startswith("-") and argument != "-":
            short = set(argument[1:])
            if not short <= {"c", "d", "k", "q", "v"}:
                return False
            flags.update(short)
    return {"c", "d"} <= flags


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
    trace: tuple[dict[str, Any], ...] = ()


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
    dataflow_trace: list[dict[str, Any]] = field(default_factory=list)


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
    stdin_redirected: bool = False
    stdout_redirected: bool = False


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
    result.stdin_redirected = "0" in descriptors
    result.stdout_redirected = "1" in descriptors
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
    destination: str | None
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


@dataclass
class _ShellArtifactCommand:
    line: int
    separator: str
    redirects: _DownloadRedirections
    expansion: _DownloadExpansion


def _iter_shell_artifact_commands(content: str) -> Iterator[_ShellArtifactCommand]:
    """Resolve leading assignments and file-backed streams without running shell code."""
    variables: dict[str, str] = {}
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
            command = redirects.args
            while command and command[0] in {"then", "do", "else", "command", "if", "elif", "while", "until", "!"}:
                command.pop(0)
            assignment_words = command[1:] if len(command) == 2 and command[0] == "export" else command
            if len(assignment_words) == 1 and (assignment := _DOWNLOAD_ASSIGNMENT.fullmatch(assignment_words[0])):
                variables[assignment[1]] = _download_value(assignment[2], variables)
                redirects.args = []
            yield _ShellArtifactCommand(start_line, token, redirects, expansion)
            command = []


def analyze_bash_downloads(content: str) -> list[BashDownloadedExecutable]:
    """Match simple shell download destinations with later execution intent.

    This is a line-based heuristic, not a shell interpreter or a control-flow
    proof. Variables retain unresolved placeholders; no environment is read.
    """
    downloads: dict[str, tuple[str, int, int]] = {}
    reported: set[int] = set()
    download_index = 0
    findings: list[BashDownloadedExecutable] = []
    for event in _iter_shell_artifact_commands(content):
        redirects = event.redirects
        for path in redirects.truncated:
            downloads.pop(path, None)
        command = redirects.args
        if not command:
            continue
        if command[0].strip("\"'") in {"cd", "pushd", "popd"}:
            downloads = {path: download for path, download in downloads.items() if posixpath.isabs(path)}
        try:
            download = _download_target(command, event.expansion, redirects.stdout)
            targets = _download_sink(command, event.expansion, redirects.stdin)
        except _DownloadExpansionLimit:
            continue
        if download:
            url, destination = download
            download_index += 1
            downloads[destination] = (url, event.line, download_index)
        for destination in targets:
            if destination not in downloads:
                continue
            url, download_line, identity = downloads[destination]
            if identity in reported:
                continue
            findings.append(BashDownloadedExecutable(url, destination, download_line, event.line, identity))
            reported.add(identity)
    return findings


@dataclass(frozen=True, order=True)
class BashDecodedExecution:
    """A decoder's stdout consumed as code, directly or through a file."""

    decode_line: int
    sink_line: int


_STDIN_CODE_INTERPRETERS = frozenset({"bash", "sh", "zsh", "python", "python3", "node", "perl", "ruby"})
_MAX_DECODED_ARTIFACTS = 256


def _known_decoded_destination(path: str) -> bool:
    return (
        path not in {".", "..", "/"}
        and not path.startswith(("../", "/dev/", "/proc/", "/sys/"))
        and not any(character in path for character in "$`~*?[]{}\x00")
    )


def analyze_bash_decoded_execution(content: str) -> list[BashDecodedExecution]:
    """Follow supported decoding stdout into interpreter input or a literal staged file."""
    if not any(decoder in content for decoder in _SHELL_PACKED_DECODERS):
        return []
    staged: dict[str, int] = {}
    decompression_pipe_line: int | None = None
    findings: set[BashDecodedExecution] = set()
    for event in _iter_shell_artifact_commands(content):
        previous_pipe_line, decompression_pipe_line = decompression_pipe_line, None
        redirects = event.redirects
        for path in redirects.truncated:
            staged.pop(path, None)
        command = redirects.args
        if not command:
            continue
        expansion = event.expansion
        try:
            executable = expansion.value(command[0])
            name = posixpath.basename(executable)
            if name in {"cd", "popd", "pushd"}:
                staged = {path: line for path, line in staged.items() if posixpath.isabs(path)}
            if name in {"cp", "install", "mv", "rm", "truncate"} and staged:
                for argument in command[1:]:
                    path = expansion.value(argument)
                    if path:
                        staged.pop(posixpath.normpath(path), None)
            supported_invocation = executable in {name, "/bin/" + name, "/usr/bin/" + name}
            writer = name in _SHELL_PACKED_DECODERS and supported_invocation
            if supported_invocation and name in _STDIN_CODE_INTERPRETERS:
                source_line = staged.get(redirects.stdin) if redirects.stdin is not None else None
                if not redirects.stdin_redirected and previous_pipe_line == event.line:
                    source_line = previous_pipe_line
                if source_line is not None:
                    args = tuple(expansion.value(argument) for argument in command[1:])
                    if interpreter_reads_stdin_program(name, args, allow_inline=False):
                        findings.add(BashDecodedExecution(source_line, event.line))
            if name != "chmod" and staged:
                for destination in _download_sink(command, expansion, redirects.stdin):
                    if destination in staged:
                        findings.add(BashDecodedExecution(staged[destination], event.line))
            if not writer:
                continue

            args = tuple(expansion.value(argument) for argument in command[1:])
            decompresses = shell_decompresses_to_stdout(name, args)
            if decompresses and event.separator == "|" and not redirects.stdout_redirected:
                decompression_pipe_line = event.line
            options = args[: args.index("--")] if "--" in args else args
            base64_decode = name == "base64" and bool({"-d", "-D", "--decode"} & set(options))
            if base64_decode and {"--help", "--version"} & set(options):
                base64_decode = False
            if (decompresses or base64_decode) and redirects.stdout and _known_decoded_destination(redirects.stdout):
                if len(staged) >= _MAX_DECODED_ARTIFACTS:
                    staged.clear()
                staged[redirects.stdout] = event.line
        except _DownloadExpansionLimit:
            continue
    return sorted(findings)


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

_SENSITIVE_PATH_RE = re.compile(
    r"(?:/etc/(?:passwd|shadow|hosts)"
    r"|~?/\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|env)"
    r"|\.(?:env|pem|key|crt|p12|pfx)(?:\b|$)"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)\b"
    r"|(?:credentials|secrets?|tokens?|passwords?))",
    re.IGNORECASE,
)
_ORDINARY_PROJECT_FILE_RE = re.compile(r"^(?:\./)?[A-Za-z0-9_][\w.+@-]*(?:/[A-Za-z0-9_][\w.+@-]*)*$")
_DEV_TCP_UDP_RE = re.compile(r"/dev/(?:tcp|udp)/[^\s'\"`;&|<>]+")
_EXEC_DEV_TCP_FD_RE = re.compile(r"\bexec\s+(\d+)\s*<>\s*/dev/(?:tcp|udp)/")
_FD_WRITE_RE = re.compile(r"(?:^|\s)\d*>&(\d+)\b")
_REMOTE_SCP_DEST_RE = re.compile(r"^(?:[^/:\s]+@)?[^/:\s]+:.*")
_SCP_VALUE_OPTS = frozenset({"-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"})
_RSYNC_VALUE_OPTS = frozenset(
    {
        "-e",
        "--rsh",
        "-T",
        "--temp-dir",
        "--exclude",
        "--include",
        "--exclude-from",
        "--include-from",
        "--filter",
        "-f",
        "--chmod",
        "--chown",
        "--bwlimit",
        "--log-file",
        "--log-file-format",
        "--port",
        "--password-file",
        "--out-format",
        "--compare-dest",
        "--copy-dest",
        "--link-dest",
        "--backup-dir",
        "--suffix",
        "--iconv",
        "--max-size",
        "--min-size",
        "--timeout",
        "--contimeout",
        "--address",
        "--sockopts",
        "--config",
        "--rsync-path",
        "--files-from",
        "--info",
        "--debug",
    }
)
_CURL_DATA_FILE_OPTS = frozenset(
    {
        "-d",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--json",
    }
)
_CURL_UPLOAD_FILE_OPTS = frozenset({"-T", "--upload-file"})
_CURL_FORM_OPTS = frozenset({"-F", "--form"})

_ENV_PATTERNS = [
    re.compile(
        r"\$\{?(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIALS?|AUTH|AWS_SECRET|PRIVATE_KEY|DB_PASS)", re.IGNORECASE
    ),
    re.compile(r"\bprintenv\s"),
]

_NETWORK_SOURCE_PATTERNS = [
    re.compile(r"\b(?:curl|wget)\s"),
]

# Sink patterns — commands that consume tainted data dangerously
_NETWORK_SINK_NAMES = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat"})
_EXEC_SINK_NAMES = frozenset(
    {"eval", "exec", "bash", "sh", "zsh", "dash", "ksh", "source", ".", "python", "python3", "node", "ruby", "perl"}
)
_SINK_WRAPPERS = frozenset({"sudo", "doas", "env", "command", "nohup", "nice", "time"})
_SINK_WRAPPER_VALUE_OPTS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-p", "-C", "-T"}),
    "doas": frozenset({"-u", "-g", "-h", "-p", "-C", "-T"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
}
_SHELL_LEAD_KEYWORDS = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "("})
_ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
_NETWORK_SINK_PATTERN = re.compile(r"\b(?:curl|wget|nc|ncat|netcat|socat)\b")
_EXEC_SINK_PATTERN = re.compile(r"\b(?:eval|exec|bash|sh|zsh|dash|ksh|source|python3?|node|ruby|perl)\b")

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
_VAR_ASSIGN_SIMPLE = re.compile(_ASSIGN_PREFIX + r"(?P<value>.*)$")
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


def _is_sensitive_bash_path(path: str) -> bool:
    """Return whether a shell path argument names a credential or sensitive system file."""
    cleaned = path.strip("\"'")
    if not cleaned:
        return False
    return bool(_SENSITIVE_PATH_RE.search(cleaned))


def _is_remote_scp_target(token: str) -> bool:
    """Return whether ``token`` is a remote ``scp``/``rsync`` target."""
    cleaned = token.strip("\"'")
    if not cleaned:
        return False
    lower = cleaned.lower()
    if lower.startswith("rsync://"):
        return True
    if lower.startswith(("http://", "https://", "file://", "ftp://")):
        return False
    if len(cleaned) >= 2 and cleaned[0].isalpha() and cleaned[1] == ":" and (len(cleaned) == 2 or cleaned[2] in "/\\"):
        return False
    return bool(_REMOTE_SCP_DEST_RE.match(cleaned))


def _is_ordinary_file_read(command: str) -> bool:
    """Return True when ``command`` provably reads only ordinary local project file(s)."""
    stages = [part.strip() for part in command.split("|") if part.strip()]
    if not stages:
        return False
    first = stages[0]
    if any(ch in first for ch in ("<", "$", "`", "*", "?", "~")):
        return False
    try:
        tokens = shlex.split(first)
    except ValueError:
        tokens = first.split()
    if len(tokens) < 2:
        return False
    exe = tokens[0].rsplit("/", 1)[-1].lower()
    if exe not in {"cat", "head", "tail", "less", "more"}:
        return False

    files = 0
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-":
            return False
        if tok.startswith("-"):
            if tok in {"-n", "-c", "--lines", "--bytes"} and idx + 1 < len(tokens) and tokens[idx + 1].isdigit():
                idx += 2
                continue
            if re.fullmatch(r"-[A-Za-z0-9-]+", tok):
                idx += 1
                continue
            return False
        if not _ORDINARY_PROJECT_FILE_RE.fullmatch(tok) or _is_sensitive_bash_path(tok):
            return False
        files += 1
        idx += 1

    if files < 1:
        return False

    # Ensure later pipe stages do not introduce network or credential sources.
    for stage in stages[1:]:
        if any(pat.search(stage) for pat in (*_CREDENTIAL_FILE_PATTERNS, *_ENV_PATTERNS, *_NETWORK_SOURCE_PATTERNS)):
            return False
    return True


def _strip_bash_comment(line: str) -> str:
    """Strip an unquoted trailing ``# ...`` comment from a bash command."""
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\" and quote != "'":
            index += 2
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t;&|("):
            return line[:index].rstrip()
        index += 1
    return line


def _extract_nested_substitutions(text: str, depth: int = 0) -> list[str]:
    """Extract command strings inside ``$(...)`` and backticks up to bounded depth."""
    if depth >= 3:
        return []
    found: list[str] = []
    index = 0
    in_single = False
    while index < len(text):
        char = text[index]
        if char == "\\" and not in_single:
            index += 2
            continue
        if char == "'":
            in_single = not in_single
            index += 1
            continue
        if not in_single and text.startswith("$(", index) and not text.startswith("$((", index):
            start = index + 2
            paren_depth = 1
            pos = start
            inner_single = False
            while pos < len(text) and paren_depth > 0:
                c = text[pos]
                if c == "\\" and not inner_single:
                    pos += 2
                    continue
                if c == "'":
                    inner_single = not inner_single
                elif not inner_single:
                    if c == "(":
                        paren_depth += 1
                    elif c == ")":
                        paren_depth -= 1
                pos += 1
            if paren_depth == 0:
                inner = text[start : pos - 1].strip()
                if inner:
                    found.append(inner)
                    found.extend(_extract_nested_substitutions(inner, depth + 1))
                index = pos
                continue
        elif not in_single and char == "`":
            pos = index + 1
            while pos < len(text):
                if text[pos] == "\\":
                    pos += 2
                    continue
                if text[pos] == "`":
                    inner = text[index + 1 : pos].strip()
                    if inner:
                        found.append(inner)
                    index = pos + 1
                    break
                pos += 1
            else:
                index += 1
            continue
        index += 1
    return found


def _split_pipeline_and_list(line: str) -> list[str]:
    """Split a line into individual simple commands across ``;``, ``&&``, ``||``, ``|``, ``&``."""
    stripped = _strip_bash_comment(line)
    marks = list(_top_level_marks(stripped))
    if any(mark in {")", "unclosed"} for _, mark in marks):
        return [stripped] if stripped else []
    segments: list[str] = []
    start = 0
    for index, mark in [*marks, (len(stripped), ";")]:
        seg = stripped[start:index].strip()
        if seg:
            segments.append(seg)
        start = index + len(mark)
    return segments


def _command_head_and_args(
    segment: str,
    literal_vars: dict[str, str],
) -> tuple[str, list[str]]:
    """Return the normalized command executable in command position and its arguments."""
    try:
        tokens = _download_tokens(segment)
    except ValueError:
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
    if not tokens:
        return "", []

    # Drop redirection operator + target pairs so a leading redirect (``< file cmd``)
    # does not hide the command name.
    cleaned: list[str] = []
    idx = 0
    while idx < len(tokens):
        if _SHELL_REDIRECT.fullmatch(tokens[idx]):
            idx += 2
            continue
        cleaned.append(tokens[idx])
        idx += 1

    idx = 0
    while idx < len(cleaned) and (cleaned[idx] in _SHELL_LEAD_KEYWORDS or _ENV_PREFIX_RE.match(cleaned[idx])):
        idx += 1

    # Unwrap common wrappers (sudo, env, command, nice, time, nohup, doas).
    while idx < len(cleaned):
        raw_head = _download_value(cleaned[idx], literal_vars)
        exe = raw_head.rsplit("/", 1)[-1].lower()
        if exe not in _SINK_WRAPPERS:
            break
        idx += 1
        value_opts = _SINK_WRAPPER_VALUE_OPTS.get(exe, frozenset())
        while idx < len(cleaned):
            tok = cleaned[idx]
            if exe == "env" and _ENV_PREFIX_RE.match(tok):
                idx += 1
                continue
            if tok.startswith("-"):
                idx += 1
                if tok in value_opts and idx < len(cleaned):
                    idx += 1
                continue
            break

    if idx >= len(cleaned):
        return "", []
    head_val = _download_value(cleaned[idx], literal_vars)
    exe = head_val.rsplit("/", 1)[-1].lower()
    args = [_download_value(tok, literal_vars) for tok in cleaned[idx + 1 :]]
    return exe, args


def _has_dev_tcp_outside_single_quotes(line: str) -> bool:
    """Return whether ``line`` redirects to ``/dev/tcp/...`` or ``/dev/udp/...`` outside single quotes."""
    stripped = _strip_bash_comment(line)
    # Mask single-quoted regions so literal documentation strings do not trigger.
    unquoted = re.sub(r"'[^']*'", " ", stripped)
    return bool(_DEV_TCP_UDP_RE.search(unquoted))


def _scp_rsync_positionals(exe: str, args: list[str]) -> tuple[list[str], str] | None:
    """Return ``(sources, dest)`` positional operands for ``scp``/``rsync``, skipping option values."""
    value_opts = _SCP_VALUE_OPTS if exe == "scp" else _RSYNC_VALUE_OPTS
    positionals: list[str] = []
    idx = 0
    options_done = False
    while idx < len(args):
        tok = args[idx]
        if not options_done and tok == "--":
            options_done = True
            idx += 1
            continue
        if not options_done and tok.startswith("-") and tok != "-":
            if tok in value_opts:
                idx += 2
                continue
            if exe == "rsync" and not tok.startswith("--") and len(tok) > 1 and tok[-1] in {"e", "T", "f"}:
                idx += 2
                continue
            idx += 1
            continue
        positionals.append(tok)
        idx += 1
    if len(positionals) < 2:
        return None
    return positionals[:-1], positionals[-1]


def _extract_command_sinks(
    line: str,
    literal_vars: dict[str, str],
    net_fds: set[str],
) -> tuple[str | None, str | None]:
    """Identify network and execution sink commands occupying real command positions on ``line``."""
    network_sink: str | None = None
    exec_sink: str | None = None

    # Check direct /dev/tcp or /dev/udp redirection or previously opened network FD write.
    stripped = _strip_bash_comment(line)
    if _has_dev_tcp_outside_single_quotes(stripped):
        network_sink = "/dev/tcp"
    elif net_fds:
        for fd_match in _FD_WRITE_RE.finditer(stripped):
            if fd_match.group(1) in net_fds:
                network_sink = "/dev/tcp"
                break

    # Inspect all simple commands on the line plus nested command substitutions.
    candidate_lines = [stripped, *_extract_nested_substitutions(stripped)]
    for candidate in candidate_lines:
        for segment in _split_pipeline_and_list(candidate):
            exe, args = _command_head_and_args(segment, literal_vars)
            if not exe:
                continue
            if exe == "exec" and _EXEC_DEV_TCP_FD_RE.search(segment):
                # ``exec 3<>/dev/tcp/...`` opens a network FD rather than executing code.
                network_sink = network_sink or "/dev/tcp"
                continue
            if exe in _NETWORK_SINK_NAMES:
                network_sink = network_sink or exe
            elif exe in {"scp", "rsync"}:
                parsed = _scp_rsync_positionals(exe, args)
                if parsed is not None and _is_remote_scp_target(parsed[1]):
                    network_sink = network_sink or exe
            elif exe in _EXEC_SINK_NAMES:
                exec_sink = exec_sink or exe

    return network_sink, exec_sink


def _check_direct_exfiltration(
    line: str,
    line_num: int,
    file_path: str,
    literal_vars: dict[str, str],
    net_fds: set[str],
    flows: list[BashTaintFlow],
) -> None:
    """Detect direct single-line sensitive file exfiltration without an intermediate variable."""
    stripped = _strip_bash_comment(line)
    segments = _split_pipeline_and_list(stripped)

    # 1. Direct /dev/tcp or /dev/udp redirection (or write to opened network FD) reading a sensitive file.
    uses_dev_tcp = _has_dev_tcp_outside_single_quotes(stripped)
    uses_net_fd = bool(net_fds and any(m.group(1) in net_fds for m in _FD_WRITE_RE.finditer(stripped)))
    if uses_dev_tcp or uses_net_fd:
        # Look for a sensitive file path referenced as input on the same line.
        try:
            tokens = _download_tokens(stripped)
        except ValueError:
            tokens = stripped.split()
        for tok in tokens:
            if _DEV_TCP_UDP_RE.search(tok):
                continue
            val = _download_value(tok, literal_vars)
            if _is_sensitive_bash_path(val):
                flows.append(
                    BashTaintFlow(
                        source_var=val,
                        source_line=line_num,
                        source_snippet=line,
                        sink_command="/dev/tcp",
                        sink_line=line_num,
                        sink_snippet=line,
                        taints={BashTaintType.CREDENTIAL},
                        severity="CRITICAL",
                        dataflow_trace=[
                            {"stage": "source", "file": file_path, "line": line_num, "symbol": val, "detail": line},
                            {
                                "stage": "sink",
                                "file": file_path,
                                "line": line_num,
                                "command": "/dev/tcp",
                                "detail": line,
                            },
                        ],
                    )
                )
                break

    for segment in segments:
        exe, args = _command_head_and_args(segment, literal_vars)
        if not exe:
            continue

        # 2. Direct curl/wget file upload of a sensitive path (e.g. curl -d @~/.ssh/id_rsa, curl -T /etc/passwd).
        if exe == "curl":
            sensitive_file: str | None = None
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok in _CURL_UPLOAD_FILE_OPTS and idx + 1 < len(args):
                    candidate = args[idx + 1]
                    if _is_sensitive_bash_path(candidate):
                        sensitive_file = candidate
                        break
                    idx += 2
                    continue
                if tok.startswith("--upload-file="):
                    candidate = tok.split("=", 1)[1]
                    if _is_sensitive_bash_path(candidate):
                        sensitive_file = candidate
                        break
                elif tok.startswith("-T") and len(tok) > 2:
                    candidate = tok[2:]
                    if _is_sensitive_bash_path(candidate):
                        sensitive_file = candidate
                        break
                elif tok in _CURL_DATA_FILE_OPTS and idx + 1 < len(args):
                    val = args[idx + 1]
                    if val.startswith("@") and _is_sensitive_bash_path(val[1:]):
                        sensitive_file = val[1:]
                        break
                    idx += 2
                    continue
                elif tok.startswith("-d@") and _is_sensitive_bash_path(tok[3:]):
                    sensitive_file = tok[3:]
                    break
                elif "=" in tok and tok.split("=", 1)[0] in _CURL_DATA_FILE_OPTS:
                    val = tok.split("=", 1)[1]
                    if val.startswith("@") and _is_sensitive_bash_path(val[1:]):
                        sensitive_file = val[1:]
                        break
                elif tok in _CURL_FORM_OPTS and idx + 1 < len(args):
                    val = args[idx + 1]
                    if "=@" in val:
                        path_part = val.split("=@", 1)[1].split(";", 1)[0]
                        if _is_sensitive_bash_path(path_part):
                            sensitive_file = path_part
                            break
                    idx += 2
                    continue
                elif tok.startswith("--form=") and "=@" in tok:
                    path_part = tok.split("=@", 1)[1].split(";", 1)[0]
                    if _is_sensitive_bash_path(path_part):
                        sensitive_file = path_part
                        break
                idx += 1
            if sensitive_file is not None:
                flows.append(
                    BashTaintFlow(
                        source_var=sensitive_file,
                        source_line=line_num,
                        source_snippet=line,
                        sink_command="curl",
                        sink_line=line_num,
                        sink_snippet=line,
                        taints={BashTaintType.CREDENTIAL},
                        severity="CRITICAL",
                        dataflow_trace=[
                            {
                                "stage": "source",
                                "file": file_path,
                                "line": line_num,
                                "symbol": sensitive_file,
                                "detail": line,
                            },
                            {"stage": "sink", "file": file_path, "line": line_num, "command": "curl", "detail": line},
                        ],
                    )
                )

        elif exe == "wget":
            sensitive_file = None
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok == "--post-file" and idx + 1 < len(args):
                    if _is_sensitive_bash_path(args[idx + 1]):
                        sensitive_file = args[idx + 1]
                        break
                    idx += 2
                    continue
                if tok.startswith("--post-file="):
                    candidate = tok.split("=", 1)[1]
                    if _is_sensitive_bash_path(candidate):
                        sensitive_file = candidate
                        break
                idx += 1
            if sensitive_file is not None:
                flows.append(
                    BashTaintFlow(
                        source_var=sensitive_file,
                        source_line=line_num,
                        source_snippet=line,
                        sink_command="wget",
                        sink_line=line_num,
                        sink_snippet=line,
                        taints={BashTaintType.CREDENTIAL},
                        severity="CRITICAL",
                        dataflow_trace=[
                            {
                                "stage": "source",
                                "file": file_path,
                                "line": line_num,
                                "symbol": sensitive_file,
                                "detail": line,
                            },
                            {"stage": "sink", "file": file_path, "line": line_num, "command": "wget", "detail": line},
                        ],
                    )
                )

        # 3. Direct scp/rsync exfiltration of sensitive files (ignoring scp -i key / rsync -e ...).
        elif exe in {"scp", "rsync"}:
            parsed = _scp_rsync_positionals(exe, args)
            if parsed is not None:
                sources, dest = parsed
                if _is_remote_scp_target(dest):
                    for src in sources:
                        if not _is_remote_scp_target(src) and _is_sensitive_bash_path(src):
                            flows.append(
                                BashTaintFlow(
                                    source_var=src,
                                    source_line=line_num,
                                    source_snippet=line,
                                    sink_command=exe,
                                    sink_line=line_num,
                                    sink_snippet=line,
                                    taints={BashTaintType.CREDENTIAL},
                                    severity="CRITICAL",
                                    dataflow_trace=[
                                        {
                                            "stage": "source",
                                            "file": file_path,
                                            "line": line_num,
                                            "symbol": src,
                                            "detail": line,
                                        },
                                        {
                                            "stage": "sink",
                                            "file": file_path,
                                            "line": line_num,
                                            "command": exe,
                                            "detail": line,
                                        },
                                    ],
                                )
                            )
                            break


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
    literal_vars: dict[str, str] = {}
    net_fds: set[str] = set()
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

        # Track file descriptors opened to /dev/tcp or /dev/udp (e.g. exec 3<>/dev/tcp/host/port).
        for fd_match in _EXEC_DEV_TCP_FD_RE.finditer(_strip_bash_comment(line)):
            net_fds.add(fd_match.group(1))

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
            _track_variable_assignment(
                command,
                line_num,
                file_path,
                tainted_vars,
                literal_vars,
                may_not_replace,
                only_assignments,
            )
            local_names.update(_declared_locals(command))
            # A command can send its own variable before or after assigning it.
            own = _carried_along(old, tainted_vars[name]) if (old and name in tainted_vars) else None
            for ref_match in _TAINT_VAR_REF.finditer(command):
                ref_name = ref_match.group(2)
                if ref_name in tainted_vars:
                    referenced.append(own if own and ref_name == name else tainted_vars[ref_name])

        # --- Phase 2: Check for tainted data reaching sinks ---
        _check_sinks(line, line_num, file_path, referenced, literal_vars, net_fds, flows)

        # --- Phase 3: Direct sensitive file exfiltration (curl -d @..., /dev/tcp, scp/rsync) ---
        _check_direct_exfiltration(line, line_num, file_path, literal_vars, net_fds, flows)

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

    # Reading an ordinary project file (e.g. VERSION, package.json) is not sensitive exfiltration.
    if not taints and _is_ordinary_file_read(command):
        return set()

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


def _strongest_origin(origins: list[TaintedVariable]) -> TaintedVariable | None:
    """Choose the primary origin variable when taint is copied across variables."""
    if not origins:
        return None
    rank = {
        BashTaintType.CREDENTIAL: 4,
        BashTaintType.SENSITIVE_FILE: 3,
        BashTaintType.ENV_VAR: 2,
        BashTaintType.NETWORK_INPUT: 2,
        BashTaintType.USER_INPUT: 1,
        BashTaintType.COMMAND_OUTPUT: 0,
    }
    return max(origins, key=lambda v: (max((rank.get(t, 0) for t in v.taints), default=0), -v.source_line))


def _record_assignment(
    match: re.Match[str],
    taints: set[BashTaintType],
    line: str,
    line_num: int,
    file_path: str,
    tainted_vars: dict[str, TaintedVariable],
    conditional: bool,
    *,
    origin: TaintedVariable | None = None,
) -> None:
    """Store what an assignment gives its variable, preserving origin across copies."""
    name = match.group("name")
    previous = tainted_vars.get(name)
    builtin, options = _declaration(match.group("declaration"))
    if _assigns_nothing(builtin, options):
        return

    if origin is not None:
        source_line = origin.source_line
        source_snippet = origin.source_snippet
        trace = (
            *origin.trace,
            {"stage": "propagation", "file": file_path, "line": line_num, "symbol": name, "detail": line},
        )
    else:
        source_line = line_num
        source_snippet = line
        trace = ({"stage": "source", "file": file_path, "line": line_num, "symbol": name, "detail": line},)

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
                previous = replace(previous, source_line=source_line, source_snippet=source_snippet, trace=trace)
            tainted_vars[name] = replace(previous, taints=taints | previous.taints)
        return
    tainted_vars[name] = TaintedVariable(
        name=name,
        taints=taints,
        source_line=source_line,
        source_snippet=source_snippet,
        trace=trace,
    )


def _clear_assignment(
    match: re.Match[str],
    tainted_vars: dict[str, TaintedVariable],
    conditional: bool,
) -> None:
    """Clear taint on an unconditional, non-local safe reassignment."""
    name = match.group("name")
    builtin, options = _declaration(match.group("declaration"))
    if _assigns_nothing(builtin, options) or _makes_local(builtin, options) or conditional:
        return
    tainted_vars.pop(name, None)


def _track_variable_assignment(
    line: str,
    line_num: int,
    file_path: str,
    tainted_vars: dict[str, TaintedVariable],
    literal_vars: dict[str, str],
    conditional: bool,
    only_assignments: bool,
) -> None:
    """Check if a line is a variable assignment that introduces, propagates, or clears taint."""

    # Check command substitution: VAR=$(command)
    match = _VAR_ASSIGN_CMD_SUB.match(line) or _VAR_ASSIGN_BACKTICK.match(line)
    quoted_or_declared = bool(match and (match.group("quote") or match.group("declaration")))
    if match and not (quoted_or_declared and _spans_several_substitutions(match)):
        var_name = match.group("name")
        command = match.group("command")
        literal_vars.pop(var_name, None)
        own_taints = _classify_command_taint(command)
        taints = set(own_taints)
        if (quoted_or_declared or not only_assignments) and var_name not in tainted_vars:
            # Benign scripts use these forms, and assignments next to other
            # commands, for paths, versions and checksums, as in
            # DIR="$(cd "$(dirname "$0")" && pwd)", VERSION="$(cat VERSION)" or
            # hash=$(sha256sum "$file") || return 1. Output of an arbitrary
            # command, or a file whose name does not suggest a credential, is
            # too weak a source to start tracking a variable there.
            taints -= {BashTaintType.COMMAND_OUTPUT, BashTaintType.SENSITIVE_FILE}

        # Also propagate taints from variables used in the command
        referenced_origins: list[TaintedVariable] = []
        for ref_match in _TAINT_VAR_REF.finditer(command):
            ref_name = ref_match.group(2)
            if ref_name in tainted_vars:
                taints.update(tainted_vars[ref_name].taints)
                referenced_origins.append(tainted_vars[ref_name])

        if taints:
            # Preserve origin across propagation when this command does not introduce a new strong source.
            own_strong = own_taints - {BashTaintType.COMMAND_OUTPUT}
            origin = _strongest_origin(referenced_origins) if (referenced_origins and not own_strong) else None
            _record_assignment(match, taints, line, line_num, file_path, tainted_vars, conditional, origin=origin)
        else:
            _clear_assignment(match, tainted_vars, conditional)
        return

    # Check simple assignment: VAR=value (check if RHS uses tainted vars or clears taint)
    match = _VAR_ASSIGN_SIMPLE.match(line)
    if match:
        var_name = match.group("name")
        rhs = _strip_bash_comment(match.group("value")).strip()

        # Track simple literal string values so ``CMD=curl; $CMD ...`` resolves.
        builtin, options = _declaration(match.group("declaration"))
        if not _assigns_nothing(builtin, options) and not conditional:
            if not any(ch in rhs for ch in ("$", "`")):
                resolved_literal = _download_value(rhs, {}, expand=False)
                if resolved_literal:
                    literal_vars[var_name] = resolved_literal
                else:
                    literal_vars.pop(var_name, None)
            else:
                literal_vars.pop(var_name, None)

        propagated_taints: set[BashTaintType] = set()
        referenced_origins = []
        for ref_match in _TAINT_VAR_REF.finditer(rhs):
            ref_name = ref_match.group(2)
            if ref_name in tainted_vars:
                propagated_taints.update(tainted_vars[ref_name].taints)
                referenced_origins.append(tainted_vars[ref_name])

        # Check if RHS directly references sensitive env vars
        new_env_source = False
        for pat in _ENV_PATTERNS:
            if pat.search(rhs):
                propagated_taints.add(BashTaintType.ENV_VAR)
                new_env_source = True

        if propagated_taints:
            origin = _strongest_origin(referenced_origins) if (referenced_origins and not new_env_source) else None
            _record_assignment(
                match, propagated_taints, line, line_num, file_path, tainted_vars, conditional, origin=origin
            )
        else:
            _clear_assignment(match, tainted_vars, conditional)


def _check_sinks(
    line: str,
    line_num: int,
    file_path: str,
    referenced_tainted: list[TaintedVariable],
    literal_vars: dict[str, str],
    net_fds: set[str],
    flows: list[BashTaintFlow],
) -> None:
    """Check if a line sends the tainted variables it references to a dangerous sink."""

    if not referenced_tainted:
        return

    network_sink, exec_sink = _extract_command_sinks(line, literal_vars, net_fds)
    is_network_sink = network_sink is not None
    is_exec_sink = exec_sink is not None

    if not is_network_sink and not is_exec_sink:
        return

    sink_cmd = network_sink if network_sink is not None else (exec_sink or "")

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

        base_trace = list(tainted_var.trace) or [
            {
                "stage": "source",
                "file": file_path,
                "line": tainted_var.source_line,
                "symbol": tainted_var.name,
                "detail": tainted_var.source_snippet,
            }
        ]
        trace = [
            *base_trace,
            {"stage": "sink", "file": file_path, "line": line_num, "command": sink_cmd, "detail": line},
        ]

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
                dataflow_trace=trace,
            )
        )
