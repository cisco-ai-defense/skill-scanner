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
from dataclasses import dataclass, field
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

# Variable assignment patterns
_VAR_ASSIGN_CMD_SUB = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=\$\((.*)\)\s*$")
_VAR_ASSIGN_BACKTICK = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=`(.*)`\s*$")
_VAR_ASSIGN_SIMPLE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.+)$")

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

    lines = content.split("\n")

    for line_num, raw_line in enumerate(lines, 1):
        line = raw_line.strip()

        # Skip comments and empty lines
        if not line or line.startswith("#"):
            continue

        # --- Phase 1: Track variable assignments that introduce taint ---
        _track_variable_assignment(line, line_num, tainted_vars)

        # --- Phase 2: Check for tainted data reaching sinks ---
        _check_sinks(line, line_num, tainted_vars, flows)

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


def _track_variable_assignment(
    line: str,
    line_num: int,
    tainted_vars: dict[str, TaintedVariable],
) -> None:
    """Check if a line is a variable assignment that introduces or propagates taint."""

    # Check command substitution: VAR=$(command)
    match = _VAR_ASSIGN_CMD_SUB.match(line) or _VAR_ASSIGN_BACKTICK.match(line)
    if match:
        var_name = match.group(1)
        command = match.group(2)
        taints = _classify_command_taint(command)

        # Also propagate taints from variables used in the command
        for ref_match in _TAINT_VAR_REF.finditer(command):
            ref_name = ref_match.group(2)
            if ref_name in tainted_vars:
                taints.update(tainted_vars[ref_name].taints)

        tainted_vars[var_name] = TaintedVariable(
            name=var_name,
            taints=taints,
            source_line=line_num,
            source_snippet=line,
        )
        return

    # Check simple assignment: VAR=value (check if RHS uses tainted vars)
    match = _VAR_ASSIGN_SIMPLE.match(line)
    if match:
        var_name = match.group(1)
        rhs = match.group(2)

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
            tainted_vars[var_name] = TaintedVariable(
                name=var_name,
                taints=propagated_taints,
                source_line=line_num,
                source_snippet=line,
            )


def _check_sinks(
    line: str,
    line_num: int,
    tainted_vars: dict[str, TaintedVariable],
    flows: list[BashTaintFlow],
) -> None:
    """Check if a line sends tainted data to a dangerous sink."""

    # Find all variable references in this line
    referenced_tainted: list[TaintedVariable] = []
    for ref_match in _TAINT_VAR_REF.finditer(line):
        ref_name = ref_match.group(2)
        if ref_name in tainted_vars:
            referenced_tainted.append(tainted_vars[ref_name])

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
