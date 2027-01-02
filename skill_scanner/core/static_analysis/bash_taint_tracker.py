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

from ..shell_semantics import (
    command_position,
    command_text,
    inline_program_runs_stdin,
    interpreter_call,
    interpreter_family,
    is_wrapper,
)
from .fetch_command import (
    CURL_LETTERS_WITH_VALUE,
    CURL_WORDS_WITH_VALUE,
    DOWNLOADERS,
    Fetch,
    read_fetch,
)
from .shell_commands import (
    LEAD_WORDS,
    active_segments,
    lines_that_always_run,
    shadowed_commands,
    shell_segments,
    split_words,
    starts_comment,
    starts_comparison,
)

# Decompressors that need a flag, that always decompress, and that always write to stdout.
_COMPRESSION_TOOLS = frozenset({"brotli", "bzip2", "gzip", "lz4", "lzma", "pbzip2", "pigz", "xz", "zstd"})
_IN_PLACE_DECOMPRESSORS = frozenset({"bunzip2", "gunzip", "uncompress", "unlz4", "unlzma", "unpigz", "unxz", "unzstd"})
_STDOUT_DECOMPRESSORS = frozenset({"bzcat", "gzcat", "lz4cat", "lzcat", "xzcat", "zcat", "zstdcat"})
_TEXT_DECODERS = frozenset({"base32", "base64", "openssl", "xxd"})
_COMPRESSED_SUFFIXES = (".gz", ".bz2", ".xz", ".lzma", ".zst", ".br", ".lz4", ".Z", ".z")
SHELL_DECODERS = (
    _COMPRESSION_TOOLS
    | _IN_PLACE_DECOMPRESSORS
    | _STDOUT_DECOMPRESSORS
    | _TEXT_DECODERS
    | frozenset({"bsdtar", "tar", "unzip"})
)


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


_MAX_WORD_CHARS = 4096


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
    limit = _MAX_WORD_CHARS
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


@dataclass
class _DownloadRedirections:
    """Separate command operands from known file-backed streams and overwritten paths."""

    args: list[str] = field(default_factory=list)
    stdin: str | None = None
    stdout: str | None = None
    truncated: set[str] = field(default_factory=set)
    stdin_redirected: bool = False
    stdout_redirected: bool = False
    here_string: str | None = None  # the raw, unexpanded ``<<<`` word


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
            if operator == "<<<" and fd == "0":
                result.here_string = command[index + 1]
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
    """Return the one URL a command certainly downloads and the one file it certainly writes."""
    start = command_position(command)
    # Expanding a long line costs its budget, so only a download is expanded in full.
    if start >= len(command) or posixpath.basename(expansion.value(command[start])) not in DOWNLOADERS:
        return None
    fetch = read_fetch([expansion.value(word) for word in command[start:]])
    if fetch is None or fetch.unclear:
        return None
    urls = [url for url in fetch.urls if url.startswith(("https://", "http://"))]
    files = list(fetch.files)
    if fetch.prints:
        # An output option wins over a redirection of standard output.
        files.append(stdout or "")
    if len(urls) != 1 or len(files) != 1 or not files[0]:
        return None
    return urls[0], posixpath.normpath(files[0])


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
    assigned: str | None = None  # the variable a lone assignment sets
    certain: bool = False  # whether the command runs whenever the script does
    incomplete: bool = False  # whether the command was too long to read


def _mask_substitutions(line: str, masks: dict[str, str | None]) -> str:
    """Replace each outermost command or process substitution with one opaque word.

    The word keys the substituted text in ``masks``, which only ever grows, so that no
    word stands for two substitutions. Text that never closes is kept
    as it is, so one pass over the line is enough.
    """

    parts: list[str] = []
    copied = index = 0
    double_quoted = False
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            double_quoted = not double_quoted
        elif char == "'" and not double_quoted:
            closing = line.find("'", index + 1)
            if closing < 0:
                break
            index = closing
        elif char == "`":
            end = index + 1
            while end < len(line) and line[end] != "`":
                end += 2 if line[end] == "\\" else 1
            if end >= len(line):
                break
            body = line[index + 1 : end]
        elif line.startswith("$((", index):
            index += 3
            continue
        elif line.startswith("$(", index) or (not double_quoted and line.startswith("<(", index)):
            closed = _substitution_end(line, index + 2)
            if closed is None:
                break
            end = closed
            body = line[index + 2 : end]
        if char == "`" or line.startswith(("$(", "<("), index) and not (char == "<" and double_quoted):
            key = f"\x00{len(masks)}\x00"
            masks[key] = body
            parts.extend((line[copied:index], key))
            copied = index = end + 1
            continue
        index += 1
    parts.append(line[copied:])
    return "".join(parts)


def _substitution_end(line: str, start: int) -> int | None:
    """Return the position of the parenthesis that closes a substitution body."""

    contexts = ["("]
    index = start
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            if contexts[-1] == '"':
                contexts.pop()
            else:
                contexts.append('"')
        elif char == "'" and contexts[-1] != '"':
            index = line.find("'", index + 1)
            if index < 0:
                return None
        elif line.startswith("$(", index):
            contexts.append("(")
            index += 1
        elif char == "(" and contexts[-1] == "(":
            contexts.append("(")
        elif char == ")" and contexts[-1] == "(":
            contexts.pop()
            if not contexts:
                return index
        index += 1
    return None


def _iter_shell_artifact_commands(
    content: str,
    variables: dict[str, str] | None = None,
    masks: dict[str, str | None] | None = None,
) -> Iterator[_ShellArtifactCommand]:
    """Resolve leading assignments and file-backed streams without running shell code.

    With ``masks``, command and process substitutions stay whole instead of being
    split at the operators inside them.
    """
    if variables is None:
        variables = {}
    runs: list[bool] | None = None
    pending: list[str] = []
    quote = ""
    in_word = False
    start_line = 1
    heredocs: list[tuple[str, bool]] = []
    lines = content.splitlines()
    for line_number, raw_line in enumerate(lines, 1):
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
        if masks is not None and ("(" in line or "`" in line):
            line = _mask_substitutions(line, masks)
        try:
            tokens = _download_tokens(line)
        except ValueError:
            continue
        heredocs.extend(_download_heredocs(tokens))
        command: list[str] = []
        certain = True
        command_start, in_test = True, False
        for index, token in enumerate([*tokens, ";"]):
            if token not in {";", "&&", "||", "|", "&"}:
                in_test = token != "]]" if in_test else command_start and token == "[["
                command_start = command_start and token in LEAD_WORDS
                command.append(token)
                continue
            if in_test and starts_comparison(" ".join([*tokens[index : index + 5], ""])):
                command.append(token)
                continue
            command_start, in_test = True, False
            # Only plain commands between semicolons certainly run, each in the script's own shell.
            certain = certain and bool(command) and _STARTS_PLAIN_COMMAND.match(command[0]) is not None
            runs_here = certain and token not in {"|", "&"}
            certain = certain and token == ";"
            while command and command[0] in {"then", "do", "else", "command", "if", "elif", "while", "until", "!"}:
                command.pop(0)
            if not command:
                continue
            expansion = _DownloadExpansion(variables)
            try:
                redirects = _download_redirects(command, expansion)
            except _DownloadExpansionLimit:
                yield _ShellArtifactCommand(start_line, token, _DownloadRedirections(), expansion, incomplete=True)
                command = []
                continue
            command = redirects.args
            while command and command[0] in {"then", "do", "else", "command", "if", "elif", "while", "until", "!"}:
                command.pop(0)
            assigned = None
            assignment_words = command[1:] if len(command) == 2 and command[0] == "export" else command
            if len(assignment_words) == 1 and (assignment := _DOWNLOAD_ASSIGNMENT.fullmatch(assignment_words[0])):
                value = _download_value(assignment[2], variables)
                redirects.args = []
                assigned = assignment[1]
            if runs_here and (assigned or redirects.truncated or _REPLACES_FILES.intersection(redirects.args[:1])):
                if runs is None:
                    # A form feed ends a line here but not in a shell, so such text proves nothing.
                    same_lines = len(lines) == content.count("\n") + (not content.endswith("\n"))
                    runs = lines_that_always_run(content) if same_lines else [False] * len(lines)
                runs_here = runs[start_line - 1]
            else:
                runs_here = False
            if assigned is not None:
                # Substituted data stays until something certainly replaces it.
                if runs_here or "\x00" in value or "\x00" not in variables.get(assigned, ""):
                    variables[assigned] = value
            yield _ShellArtifactCommand(start_line, token, redirects, expansion, assigned, runs_here)
            command = []


_STARTS_PLAIN_COMMAND = re.compile(
    r"(?!(?:if|then|elif|else|fi|while|until|for|select|do|done|case|esac|function|coproc|time)$)[^!{}()\[]+$"
)
_REPLACES_FILES = frozenset({"cd", "cp", "install", "ln", "mv", "popd", "pushd", "rm", "truncate"})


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
        for path in redirects.truncated if event.certain else ():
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
    """Decoded or unpacked bytes that are run as code.

    ``origin`` says where the packed bytes came from: ``encoded`` text shipped in the
    skill, the ``network``, a local ``archive``, or an ``external`` value that the
    script gets from its caller or from another command.
    """

    decode_line: int
    sink_line: int
    origin: str = field(default="encoded", compare=False)


@dataclass(frozen=True)
class _ShellData:
    """Where the bytes of one stream or file came from. ``file`` is a plain local file."""

    origin: str
    line: int
    decoded: bool = False
    download: int = 0  # the line that downloaded the bytes, also once they are decoded
    stored: bool = False  # whether the bytes have been a file since

    @property
    def rank(self) -> int:
        """How much it matters to keep this when other data may replace it."""
        return 2 if self.decoded else int(self.download > 0)


def _worst(*candidates: _ShellData | None) -> _ShellData | None:
    return max(filter(None, candidates), key=lambda data: data.rank, default=None)


_MAX_NESTED_SHELL_DEPTH = 4
_MAX_NESTED_SHELL_COMMANDS = 20_000
_MAX_DECODED_EXECUTIONS = 64
_MAX_DIRECTORIES = 8
_ABSOLUTE = ("/", "~", "$", "\x00")
_MASKED_SUBSTITUTION = re.compile(r"\x00\d+\x00")
_STABLE_PATH_PART = re.compile(r"\$\{\w+\}|\x00\d+\x00|^~(?=/)")
_SYSTEM_BIN_DIRS = frozenset({"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"})
_OWN_SCRIPT_NAMES = frozenset({"$0", "${0}", "$BASH_SOURCE", "${BASH_SOURCE}", "${BASH_SOURCE[0]}"})
_STREAM_FILTERS = frozenset(
    """awk cat cut dd dos2unix envsubst fold gawk grep head iconv jq nl perl pv rev sed sort sponge tac tail tee tr uniq
    yq""".split()
)
_CLOSING_WORDS = frozenset({"}", ")", "done", "esac", "fi"})
# An inline program that loads a file as code. Reading it as data, as ``require("./x.json")`` does, is not that.
_LOADS_CODE_RE = re.compile(
    r"\b(?:exec|eval|execfile|compile|run_path|run_module|spec_from_file_location|Function|runIn\w+|system|popen|Popen"
    r"|spawn\w*|execSync|execFile\w*|check_\w+|call|run)\s*\(|\b(?:require|import|load|do)\b\s*\(?\s*['\"](?![^'\"]*\.json['\"])"
)
_DECLARATION_WORDS = frozenset({"declare", "export", "local", "readonly", "typeset"})
_FUNCTION_NAME = re.compile(r"[\w:.-]+\(\)")
_PROGRAM_PATH = re.compile(r"[\w./~-]+")


def _normal_path(path: str) -> str:
    """Shorten a path as ``normpath`` does, but keep its variable: ``$DIR/..`` is not ``.``."""
    if not path.startswith(("~", "$", "\x00")):
        return posixpath.normpath(path) if path else path
    root, slash, rest = path.partition("/")
    rest = posixpath.normpath(rest) if rest else "."
    return root if rest == "." else root + slash + rest


def _is_stable_path(path: str) -> bool:
    """Whether two equal spellings of this path name the same file."""
    rest = _STABLE_PATH_PART.sub("", path)
    return (
        path not in {".", "..", "/"}
        and not path.startswith(("/dev/", "/proc/", "/sys/"))
        and not any(character in rest for character in "$`~*?[]{}\x00")
    )


class _DecodedExecutionTracker:
    """Follow packed bytes through pipes, files, variables and substitutions to code execution.

    The pass reads commands in source order. It does not model branches, loops or
    function calls. Nested shell text shares one command budget, so self-referencing
    variables cannot multiply the work.
    """

    def __init__(self) -> None:
        self.findings: set[BashDecodedExecution] = set()
        self.downloads_run: set[tuple[int, int]] = set()
        self.streams_run: set[tuple[int, int]] = set()
        self.variables: dict[str, str] = {}
        self.masks: dict[str, str | None] = {}  # ``None`` once the text has been read
        self.outputs: dict[str, _ShellData] = {}
        self.relative_files: dict[str, _ShellData] = {}
        self.absolute_files: dict[str, _ShellData] = {}
        self.files_before_cd: dict[str, _ShellData] | None = None
        self.directories: list[str] = []  # where the script may have moved to
        self.file_names: set[str] = set()  # names of files there that matter
        self.functions: dict[str, _ShellData] = {}  # what a function prints
        self.nested_commands = 0
        self.certain = False  # whether the command at hand runs whenever the script does
        self.incomplete = False

    def run(
        self, content: str, *, depth: int = 0, line: int | None = None, stdin: _ShellData | None = None
    ) -> _ShellData | None:
        """Process shell text and return the data that matters most in what it prints."""
        if depth > _MAX_NESTED_SHELL_DEPTH:
            self.incomplete = True
            return None
        output: _ShellData | None = None
        piped = False
        # What the open groups have printed so far, each with the name of the function it belongs to.
        groups: list[tuple[str, _ShellData | None]] = [("", None)]
        for event in _iter_shell_artifact_commands(content, self.variables, self.masks):
            if len(self.findings) >= _MAX_DECODED_EXECUTIONS:
                self.incomplete = True
                return None
            if depth:
                self.nested_commands += 1
                if self.nested_commands > _MAX_NESTED_SHELL_COMMANDS:
                    self.incomplete = True
                    return None
            if piped and output is None:
                output = _ShellData("external", event.line)  # another command's output
            self.certain = event.certain and depth == 0
            try:
                if event.incomplete:
                    raise _DownloadExpansionLimit
                output = self._command(event, line or event.line, output if piped else stdin, depth)
            except _DownloadExpansionLimit:
                output = None
                self.incomplete = True
            output = self._group_output(event, groups, output)
            piped = event.separator == "|"
        return _worst(output, groups[0][1])

    @staticmethod
    def _cuts_program(argv: list[str], words: list[str]) -> bool:
        """Whether the shell text that a command runs is too long to be read."""
        if all(len(word) <= _MAX_WORD_CHARS for word in words):
            return False
        call = interpreter_call(argv)
        if call is None:
            return argv[0] == "eval" or command_text(argv) is not None
        if call.family != "shell" or call.program != "inline" or call.operand is None:
            return False
        last = len(words) if call.runs_arguments else call.operand + 1
        return any(len(word) > _MAX_WORD_CHARS for word in words[call.operand : last])

    def _group_output(
        self, event: _ShellArtifactCommand, groups: list[tuple[str, _ShellData | None]], output: _ShellData | None
    ) -> _ShellData | None:
        """Add up what ``{ ...; }``, ``( ... )`` and function bodies print, for a pipe or file behind them."""
        words = event.redirects.args
        first, last = (words[0], words[-1]) if words else ("", "")
        function = next((word.removesuffix("()") for word in words[:2] if _FUNCTION_NAME.fullmatch(word)), "")
        if first == "function" and len(words) > 1:
            function = words[1].removesuffix("()")
        if "{" in words[:3] or (first.startswith("(") and not last.endswith(")")):
            groups.append((function, None))
        closes = first if first in _CLOSING_WORDS else ")" if last.endswith(")") and "(" not in "".join(words) else ""
        if closes:
            name, printed = groups[-1]
            printed = _worst(printed, output)
            if closes in {"}", ")"} and len(groups) > 1:
                groups.pop()
            if name and printed is not None:
                self.functions[name] = printed
            if event.redirects.stdout and printed is not None:
                self._store(event.redirects.stdout, printed, replaces=False)
                return None
            output = None if event.redirects.stdout_redirected or name else printed
        if event.separator != "|" and output is not None:
            groups[-1] = (groups[-1][0], _worst(groups[-1][1], output))
        return output

    def _command(
        self, event: _ShellArtifactCommand, line: int, stdin: _ShellData | None, depth: int
    ) -> _ShellData | None:
        redirects = event.redirects
        for path in redirects.truncated:
            self._store(path, None)
        words = list(redirects.args)
        # A lone ``$`` is the prompt of a copied terminal session.
        while words and (words[0] in {"{", "(", "function", "$"} or _FUNCTION_NAME.fullmatch(words[0])):
            words.pop(0)
        if len(words) > 1 and words[1] == "()":
            words = [word for word in words[2:] if word != "{"]
        if words and (words[0].endswith(")") and "(" not in words[0]):
            words.pop(0)  # a ``case`` label
        if words and words[0].startswith("("):
            words[0] = words[0].lstrip("(")
        if words and words[-1].endswith(")") and "(" not in words[-1]:
            words[-1] = words[-1].rstrip(")")

        if redirects.stdin_redirected:
            # Without a path the input is a here-document: text in the script.
            stdin = self._file(redirects.stdin) if redirects.stdin else _ShellData("encoded", line)
            if redirects.here_string is not None:
                self._evaluate_substitutions(redirects.here_string, line, None, depth)
                stdin = self._literal_data(event.expansion.value(redirects.here_string), line)
        if event.assigned is not None:
            self._evaluate_substitutions(self.variables[event.assigned], line, stdin, depth)
            return None
        for word in words:
            self._evaluate_substitutions(word, line, stdin, depth)
        argv = [event.expansion.value(word) for word in words]
        if argv and (argv[0] in _DECLARATION_WORDS or all(_DOWNLOAD_ASSIGNMENT.fullmatch(word) for word in words)):
            for word in words:
                if assignment := _DOWNLOAD_ASSIGNMENT.fullmatch(word):
                    self.variables[assignment[1]] = event.expansion.value(assignment[2])
            return None
        start = command_position(argv)
        reads_arguments = any(posixpath.basename(word) == "xargs" for word in argv[:start])
        argv = argv[start:]
        if not argv or not argv[0]:
            return None

        if self._cuts_program(argv, words[start:]):
            self.incomplete = True
        if reads_arguments and self._runs_argument_text(argv):
            self._report(stdin, line)
        if (text := command_text(argv)) is not None:
            output = self.run(text, depth=depth + 1, line=line, stdin=stdin)
        else:
            output = self._check_execution(argv, line, stdin, depth) or self._output(argv, line, stdin)
            # A function of this name may never have been defined, so the command itself counts too.
            output = _worst(output, self.functions.get(posixpath.basename(argv[0])))
        if redirects.stdout_redirected:
            if redirects.stdout and output is not None:
                self._store(redirects.stdout, output, replaces=redirects.stdout in redirects.truncated)
            return None
        return output

    def _evaluate_substitutions(self, word: str, line: int, stdin: _ShellData | None, depth: int) -> None:
        for match in _MASKED_SUBSTITUTION.finditer(word):
            text = self.masks.get(match[0])
            if text is None:
                continue
            self.masks[match[0]] = None
            if output := self.run(text, depth=depth + 1, line=line, stdin=stdin):
                self.outputs[match[0]] = output

    def _carried(self, value: str) -> _ShellData | None:
        """Return the data a word gets from the substitutions inside it."""
        return next(
            (self.outputs[match[0]] for match in _MASKED_SUBSTITUTION.finditer(value) if match[0] in self.outputs),
            None,
        )

    def _file(self, path: str) -> _ShellData | None:
        if path in _OWN_SCRIPT_NAMES:
            return _ShellData("encoded", 0)  # bytes appended to the script itself
        if carried := self._carried(path):
            return carried  # ``<(...)``
        path = _normal_path(path)
        if path.startswith(_ABSOLUTE):
            return self.absolute_files.get(path)
        places = (self.absolute_files.get(_normal_path(posixpath.join(place, path))) for place in self.directories)
        data = self.relative_files.get(path) or next(filter(None, places), None)
        if data is None and len(self.directories) == _MAX_DIRECTORIES and posixpath.basename(path) in self.file_names:
            self.incomplete = True  # It may be in a directory that is no longer on the list
        return data

    def _store(self, path: str, data: _ShellData | None, *, replaces: bool = True) -> None:
        if not path:
            return
        path = _normal_path(path)
        if not path.startswith(_ABSOLUTE):
            self._store_in(self.relative_files, path, data, replaces)
            if not self.directories:
                return
            path = _normal_path(posixpath.join(self.directories[-1], path))
        self._store_in(self.absolute_files, path, data, replaces)
        if data is not None and data.rank and _is_stable_path(path):
            self.file_names.add(posixpath.basename(path))

    def _store_in(self, files: dict[str, _ShellData], path: str, data: _ShellData | None, replaces: bool) -> None:
        previous = files.get(path)
        if previous is not None and not (replaces and self.certain) and previous.rank > (data.rank if data else 0):
            return  # The file may still hold, or still holds, the bytes that matter
        files.pop(path, None)
        if data is not None and _is_stable_path(path):
            files[path] = replace(data, stored=True)

    def _change_directory(self, args: list[str]) -> None:
        """Set relative files aside after one plain ``cd``. A second move may lead back to them."""
        if len(args) == 1 and _is_stable_path(args[0]) and not args[0].startswith("-"):
            place = args[0]
            if not place.startswith(_ABSOLUTE) and self.directories:
                place = posixpath.join(self.directories[-1], place)
            if place.startswith(_ABSOLUTE) and place not in self.directories:
                self.directories = [*self.directories, _normal_path(place)][-_MAX_DIRECTORIES:]
        if self.files_before_cd is not None:
            if self.files_before_cd:
                self.relative_files = {**self.files_before_cd, **self.relative_files}
                self.files_before_cd = {}
        elif self.certain and len(args) == 1 and re.fullmatch(r"(?!\.)[\w.-]+(?:/(?!\.)[\w.-]+)*/?|/[\w./-]*", args[0]):
            prefix = posixpath.normpath(args[0]) + "/"
            self.files_before_cd = self.relative_files
            self.relative_files = {
                path.removeprefix(prefix): data for path, data in self.relative_files.items() if path.startswith(prefix)
            }

    def _literal_data(self, value: str, line: int) -> _ShellData:
        """Classify printed text: substituted bytes, a caller's variable, or text in the script."""
        if carried := self._carried(value):
            return carried
        return _ShellData("external" if "$" in value else "encoded", line)

    def _report(self, data: _ShellData | None, line: int) -> None:
        if data is None:
            return
        if data.decoded:
            self.findings.add(BashDecodedExecution(data.line, line, data.origin))
        if data.download:
            runs = self.downloads_run if data.stored else self.streams_run
            if len(runs) < _MAX_DECODED_EXECUTIONS:
                runs.add((data.download, line))
            elif (data.download, line) not in runs:
                self.incomplete = True

    @staticmethod
    def _runs_argument_text(argv: list[str]) -> bool:
        """Whether ``xargs`` hands its input to a program as code, as in ``xargs -I{} sh -c '{}'``."""
        call = interpreter_call(argv)
        if call is None or (call.program != "inline" and "-c" not in argv[-1:]):
            return False
        return call.operand is None or call.runs_arguments or "{}" in argv[call.operand]

    def _check_execution(self, argv: list[str], line: int, stdin: _ShellData | None, depth: int) -> _ShellData | None:
        """Report the data that a command runs as code. Returns what shell text inside it prints."""
        name = posixpath.basename(argv[0])
        if name == "eval":
            text = " ".join(argv[1:])
            carried = self._carried(text)
            self._report(carried, line)
            return self.run(text, depth=depth + 1, line=line, stdin=stdin) if carried is None else None
        if name in {"source", "."} and len(argv) > 1:
            data = stdin if argv[1] in {"/dev/stdin", "/dev/fd/0", "-"} else self._file(argv[1])
            # ``echo "$ENV_B64" | base64 -d > .env; source .env`` loads the caller's own settings.
            if data is not None and data.origin != "external":
                self._report(data, line)
            return None
        if name in {"at", "batch", "crontab"}:
            files = [self._file(word) for word in argv[1:]]
            self._report(_worst(stdin, *files), line)
            return None
        call = interpreter_call(argv)
        if call is None:
            data = self._file(argv[0]) if "/" in argv[0] or self._is_stored_name(argv[0]) else None
            # Unpacking a bundled tool and starting it is a normal install step. A script
            # interpreter that reads the unpacked bytes is not, and is handled below.
            if data is not None and data.origin != "archive":
                self._report(data, line)
            return None
        if call.program == "stdin":
            self._report(stdin, line)
        elif call.program == "file" and call.operand is not None:
            self._report(self._file(argv[call.operand]), line)
        elif call.program == "inline" and call.operand is not None:
            program = argv[call.operand]
            carried = self._carried(program)
            if carried is None and call.runs_arguments:
                carried = next(filter(None, map(self._carried, argv[call.operand + 1 :])), None)
            self._report(carried, line)
            if carried is not None:
                return None
            if call.family == "shell":
                return self.run(program, depth=depth + 1, line=line, stdin=stdin)
            if inline_program_runs_stdin(program):
                self._report(stdin, line)
            elif "exec" in program or "eval" in program or "require" in program:
                loads_code = _LOADS_CODE_RE.search(program) is not None
                for match in _PROGRAM_PATH.finditer(program):
                    data = self._file(match[0])
                    if data is not None and (data.decoded or loads_code):
                        self._report(data, line)
        return None

    @staticmethod
    def _is_stored_name(name: str) -> bool:
        return name.startswith(("$", "~", "\x00"))

    def _output(self, argv: list[str], line: int, stdin: _ShellData | None) -> _ShellData | None:
        """Apply one command's file effects and return what it writes to stdout."""
        directory, name = posixpath.split(argv[0])
        if directory and directory not in _SYSTEM_BIN_DIRS:
            return None  # a local script may share a tool's name
        args = argv[1:]
        if name in {"cd", "popd", "pushd"}:
            self._change_directory(args)
        elif name in {"rm", "truncate"}:
            for path in args:
                self._store(path, None)
        elif name in {"cp", "install", "ln", "mv"}:
            self._copy(name, args)
        elif name in {"echo", "printf"}:
            return self._literal_data(" ".join(args), line)
        elif name in _STREAM_FILTERS:
            if name in {"tee", "sponge"}:
                replaces = "-a" not in args and "--append" not in args
                for path in args:
                    if not path.startswith("-"):
                        self._store(path, stdin, replaces=replaces)
                return stdin if name == "tee" else None
            if name == "dd":
                data = _worst(stdin, *(self._file(word[3:]) for word in args if word.startswith("if=")))
                target = next((word[3:] for word in args if word.startswith("of=")), None)
                if target is None:
                    return data
                self._store(target, data)
                return None
            if data := _worst(stdin, *map(self._file, args)):
                return data
            return _ShellData("file", line) if any(not arg.startswith("-") for arg in args) else None
        elif fetch := read_fetch([name, *args]):
            return self._fetch(fetch, line)
        elif name in _TEXT_DECODERS:
            return self._decode_text(name, args, line, stdin)
        elif name in {"bsdtar", "tar", "unzip"}:
            flags = "".join(arg.lstrip("-") for arg in args[:3] if not arg.startswith("--"))
            to_stdout = "-p" in args if name == "unzip" else "x" in flags and ("O" in flags or "--to-stdout" in args)
            if to_stdout:
                return self._unpacked(next(filter(None, map(self._file, args)), None) or stdin, line)
        elif name in _COMPRESSION_TOOLS | _IN_PLACE_DECOMPRESSORS | _STDOUT_DECOMPRESSORS:
            return self._decompress(name, args, line, stdin)
        elif stdin is not None and stdin.origin == "network" and interpreter_family(name) is not None:
            return stdin  # ``curl ... | python3 -c "..."`` prints some part of it
        return None

    @staticmethod
    def _unpacked(data: _ShellData | None, line: int) -> _ShellData:
        if data is None:
            return _ShellData("archive", line, decoded=True)
        return replace(data, origin="archive" if data.origin == "file" else data.origin, line=line, decoded=True)

    def _copy(self, name: str, args: list[str]) -> None:
        operands: list[str] = []
        index = 0
        while index < len(args):
            if args[index] in {"-m", "-o", "-g", "-S", "-t"} and (name == "install" or args[index] in {"-S", "-t"}):
                index += 2
                continue
            if not args[index].startswith("-"):
                operands.append(args[index])
            index += 1
        if len(operands) < 2:
            return
        destination = operands[-1]
        copied = [(path, self._file(path)) for path in operands[:-1]]
        self._store(destination, copied[0][1] if len(copied) == 1 else None)
        for path, data in copied:
            self._store(posixpath.join(destination, posixpath.basename(path)), data)
            if name == "mv":
                self._store(path, None)

    def _fetch(self, fetch: Fetch, line: int) -> _ShellData | None:
        """Record the files of a download, or return the response that it prints."""
        data = _ShellData("network", line, download=line)
        for path in fetch.files:
            self._store(path, data)
        return data if fetch.prints else None

    def _decode_text(self, name: str, args: list[str], line: int, stdin: _ShellData | None) -> _ShellData | None:
        options = set(args[: args.index("--")] if "--" in args else args)
        if options & {"--help", "--version"}:
            return None
        if name in {"base32", "base64"}:
            decodes = bool(options & {"-d", "-D", "--decode"}) or any(
                re.fullmatch(r"-[a-zA-Z]*[dD][a-zA-Z]*", option) for option in options
            )
        elif name == "xxd":
            decodes = bool(options & {"-r", "-revert", "--revert"}) or any(
                re.fullmatch(r"-(?:r|p|ps|rp|pr)", option) and "r" in option for option in options
            )
        else:
            decodes = bool(options & {"-d", "--decrypt"}) and bool(
                options & {"base64", "enc"} or any(option.startswith("-") and "base64" in option for option in options)
            )
        if not decodes:
            return None
        external = stdin is not None and stdin.origin == "external"
        operands = [arg for arg in args if not arg.startswith("-")]
        source = _worst(stdin, *map(self._file, operands))
        data = _ShellData("external" if external else "encoded", line, decoded=True)
        if source is not None and source.download:
            data = replace(data, download=source.download, stored=source.stored)
        output = {"openssl": ("-out",), "base64": ("-o", "--output")}.get(name, ())
        for option, value in zip(args, args[1:], strict=False):
            if option in output:
                self._store(value, data)
                return None
        if name == "xxd" and len(operands) == 2:
            self._store(operands[1], data)
            return None
        return data

    def _decompress(self, name: str, args: list[str], line: int, stdin: _ShellData | None) -> _ShellData | None:
        decompresses = name not in _COMPRESSION_TOOLS
        to_stdout = name in _STDOUT_DECOMPRESSORS
        keep = False
        output = ""
        operands: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            index += 1
            if arg == "--":
                operands.extend(args[index:])
                break
            if arg in {"-o", "--output", "-S", "--suffix", "-T", "-p"}:
                if arg in {"-o", "--output"} and index < len(args):
                    output = args[index]
                index += 1
            elif arg.startswith("--"):
                if arg in {"--list", "--test", "--compress", "--help", "--version"}:
                    return None
                decompresses = decompresses or arg in {"--decompress", "--uncompress"}
                to_stdout = to_stdout or arg in {"--stdout", "--to-stdout"}
                keep = keep or arg == "--keep"
                output = arg.partition("=")[2] if arg.startswith("--output=") else output
            elif arg.startswith("-") and arg != "-":
                if set(arg) & {"l", "t", "z"}:
                    return None
                decompresses = decompresses or "d" in arg
                to_stdout = to_stdout or "c" in arg
                keep = keep or "k" in arg
            elif arg != "-":
                operands.append(arg)
        if not decompresses:
            return None
        if not operands or to_stdout or output:
            source = next(filter(None, map(self._file, operands)), None) if operands else stdin
            data = self._unpacked(source, line)
            if not output or output == "-":
                return data
            self._store(output, data)
            return None
        for path in operands:
            source = self._file(path)
            suffix = next((item for item in _COMPRESSED_SUFFIXES if path.endswith(item)), "")
            if source is None or not suffix:
                continue  # an archive shipped with the skill, unpacked in place
            self._store(path.removesuffix(suffix), self._unpacked(source, line))
            if not keep:
                self._store(path, None)
        return None


class BashDecodedExecutions(list[BashDecodedExecution]):
    """The findings of one script.

    ``downloads_run`` are downloads that are saved as they are and then run, as pairs of
    the download line and the line that runs it. ``streams_run`` are those that no file
    holds in between. ``incomplete`` is set when a limit ended the analysis early.
    """

    downloads_run: tuple[tuple[int, int], ...] = ()
    streams_run: tuple[tuple[int, int], ...] = ()
    incomplete = False


def analyze_bash_decoded_execution(content: str) -> BashDecodedExecutions:
    """Find decoded, unpacked or downloaded bytes that a script runs as code."""
    result = BashDecodedExecutions()
    if any(word in content for word in _FOLLOWED_COMMANDS):
        tracker = _DecodedExecutionTracker()
        tracker.run(content.replace("\x00", ""))
        result.extend(sorted(tracker.findings))
        result.downloads_run = tuple(sorted(tracker.downloads_run))
        result.streams_run = tuple(sorted(tracker.streams_run))
        result.incomplete = tracker.incomplete
    return result


_FOLLOWED_COMMANDS = SHELL_DECODERS | DOWNLOADERS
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
# Files that describe a project. Any other file may hold a secret, whatever its name.
_PROJECT_METADATA_FILE_RE = re.compile(
    r"^(?:\./)?(?:[A-Za-z0-9_][\w.+@-]*/)*(?P<name>(?:\.?version|changelog|readme|licen[cs]e|notice)(?:\.(?:md|txt|rst))?"
    r"|package(?:-lock)?\.json|pyproject\.toml|cargo\.toml|composer\.json|go\.mod|setup\.(?:cfg|py)"
    r"|requirements(?:[-_]\w+)?\.txt|(?:manifest|plugin|marketplace|metadata)\.json|skill\.md"
    r"|\.(?:nvmrc|node-version|python-version|ruby-version|tool-versions))$",
    re.IGNORECASE,
)
# The half of a key pair that is meant to be handed out, and templates without values.
_PUBLIC_MATERIAL_RE = re.compile(
    r"^(?!.*(?:priv|secret))(?:[\w.@+-]*\.pub|[\w.@+-]*\.(?:crt|cer)"
    r"|(?:[\w@+-]+[-_.])?(?:public|pub|cert|certificate|fullchain|chain|ca|ca[-_]?(?:bundle|cert|chain))"
    r"(?:[-_.]?key)?\.pem|\.env\.(?:example|sample|template|dist))$",
    re.IGNORECASE,
)
# Commands that leave the files they name as they are.
_LEAVES_FILES_ALONE = frozenset(
    """[ [[ basename cat cut diff echo egrep fgrep file grep head jq less ls more printf realpath rsync scp sha256sum
    shasum stat tail test wc""".split()
)
_DECLARATION_BUILTINS = frozenset({"declare", "export", "local", "readonly", "typeset"})
_DEV_TCP_UDP_RE = re.compile(r"/dev/(?:tcp|udp)/[^\s'\"`;&|<>]+")
_EXEC_DEV_TCP_FD_RE = re.compile(r"\bexec\s+(\d+)\s*<>\s*/dev/(?:tcp|udp)/")
_FD_WRITE_RE = re.compile(r"(?:^|\s)\d*>&(\d+)\b")
_REMOTE_SCP_DEST_RE = re.compile(r"^[^/:\s]++:.*")  # ``host:`` or ``user@host:``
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
# ``--data-raw`` is not among them: curl sends its ``@`` as it stands.
_CURL_DATA_FILE_OPTS = frozenset(
    {
        "-d",
        "--data",
        "--data-ascii",
        "--data-binary",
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
_SHELL_LEAD_KEYWORDS = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "("})
_ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
# The same names anywhere in a command that may run its words. ``curl.exe`` and ``/usr/bin/curl`` count.
_NETWORK_WORD_RE = re.compile(r"(?<![\w.-])(curl|wget|nc|ncat|netcat|socat)(?:\.exe)?(?![\w-]|\.\w)")
_EXEC_WORD_RE = re.compile(r"(?<![\w.-])(eval|exec|bash|sh|zsh|dash|ksh|source|python3?|node|ruby|perl)(?![\w-]|\.\w)")
# A function around a network command usually carries its name, as ``my_curl`` does.
_NETWORK_FUNCTION_RE = re.compile(r"^[\w.-]*(curl|wget|ncat|netcat|socat)$|^[\w.-]*[_.-](nc)$")
_SHELL_SCRIPT_RE = re.compile(r"(?<![\w./~${}-])[\w./~${}-]+\.(?:ba|z|k|da)?sh(?![\w.-])")
_PRINTS_COMMAND_PATH_RE = re.compile(r"^\s*(?:command\s+-v|which|type\s+-[pP])\s+([\w./-]+)(?:\s+2>\s*/dev/null)?\s*$")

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


def _is_ordinary_file_read(command: str, files: ScriptFiles) -> bool:
    """Return True when ``command`` provably reads only files that describe the project."""
    stages = [part.strip() for part in command.split("|") if part.strip()]
    if not stages:
        return False
    first = stages[0]
    if any(ch in first for ch in ("<", "$", "`", "*", "?", "~", ";", "&", "\n")):
        return False
    try:
        tokens = shlex.split(first)
    except ValueError:
        return False
    if len(tokens) < 2 or tokens[0].rsplit("/", 1)[-1].lower() not in {"cat", "head", "tail", "less", "more"}:
        return False

    found = False
    index = 1
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token.startswith("-"):
            if token in {"-n", "-c", "--lines", "--bytes"} and index < len(tokens) and tokens[index].isdigit():
                index += 1
            elif not re.fullmatch(r"-[A-Za-z0-9-]+", token):
                return False
            continue
        metadata = _PROJECT_METADATA_FILE_RE.fullmatch(token)
        if metadata is None or _is_sensitive_bash_path(token) or not files.only_read(metadata["name"]):
            return False
        found = True
    # Later pipe stages must not bring in a network or credential source.
    return found and not any(
        pattern.search(stage)
        for stage in stages[1:]
        for pattern in (*_CREDENTIAL_FILE_PATTERNS, *_ENV_PATTERNS, *_NETWORK_SOURCE_PATTERNS)
    )


class ScriptFiles:
    """Answer whether a script leaves a file as it came.

    A secret copied to ``VERSION`` or ``public.pem`` is still a secret, so the name of
    a file says something only while nothing in the script writes it.
    """

    def __init__(self, content: str) -> None:
        self._lines = content.split("\n")
        self._only_read: dict[str, bool] = {}
        self._lines_by_word: dict[str, list[int]] | None = None

    def is_public(self, path: str) -> bool:
        """Whether a literal path names public key material that the script does not write."""
        name = path.strip("\"'").rsplit("/", 1)[-1]
        return (
            _PUBLIC_MATERIAL_RE.match(name) is not None
            and not any(character in path for character in "$`*?[{")
            and self.only_read(name)
        )

    def only_read(self, name: str) -> bool:
        if name not in self._only_read:
            self._only_read[name] = all(self._reads(line, name) for line in self._lines_with(name))
        return self._only_read[name]

    def _lines_with(self, name: str) -> list[str]:
        if self._lines_by_word is None:
            self._lines_by_word = {}
            for number, line in enumerate(self._lines):
                for word in set(_FILE_NAME_RE.findall(line)):
                    self._lines_by_word.setdefault(word, []).append(number)
        return [self._lines[number] for number in self._lines_by_word.get(name, ())]

    @staticmethod
    def _reads(line: str, name: str) -> bool:
        segments, closed = shell_segments(line)
        mention = re.compile(rf"(?<![\w.$@+-])(?<!\$\{{){re.escape(name)}(?![\w.@+-]|=)")
        for segment in segments:
            for match in mention.finditer(segment.text):
                head, args = _command_head_and_args(segment.text, {})
                before = segment.text[: match.start()]
                if not closed or re.search(r"(?:>[|&]?\s*|=[\"']?)[\w./~\"'-]*$", before):
                    return False
                if head in _LEAVES_FILES_ALONE or head in _DECLARATION_BUILTINS:
                    break
                if head == "openssl" and "-pubout" in args or head == "ssh-keygen":
                    break  # These write the public half only
                return False
        return True


_FILE_NAME_RE = re.compile(r"[\w.@+-]+")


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
        elif char == "#" and starts_comment(line, index):
            return line[:index].rstrip()
        index += 1
    return line


def _command_head_and_args(
    segment: str,
    literal_vars: dict[str, str],
) -> tuple[str, list[str]]:
    """Return the normalized command executable in command position and its arguments."""
    try:
        tokens = _download_tokens(segment)
    except ValueError:
        try:
            tokens = split_words(segment)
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

    words = [_download_value(word, literal_vars) for word in cleaned[idx:]]
    words = words[command_position(words, keep=("exec",)) :]
    if not words:
        return "", []
    exe = words[0].rsplit("/", 1)[-1].lower()
    args = words[1:]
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


@dataclass(slots=True)
class _LineCommand:
    """One command of a line that does more than print or test its words."""

    name: str
    args: list[str]
    text: str


def _commands_on_line(
    line: str, literal_vars: dict[str, str], shadowed: frozenset[str], depth: int = 0
) -> list[_LineCommand]:
    """List the commands a line starts, in substitutions, behind wrappers and in quoted shell text."""
    commands: list[_LineCommand] = []
    segments, closed = shell_segments(line)
    for segment, active in zip(segments, active_segments(segments, closed, shadowed), strict=True):
        if not active:
            continue
        name, args = _command_head_and_args(segment.text, literal_vars)
        commands.append(_LineCommand(name, args, segment.text))
        if name in _NETWORK_SINK_NAMES or name in {"scp", "rsync"}:
            continue
        for index, argument in enumerate(args):
            if any(character.isspace() for character in argument):
                if depth < 2 and _SENDS_FILES_RE.search(argument):
                    commands.extend(_commands_on_line(argument, literal_vars, shadowed, depth + 1))
            elif argument.rsplit("/", 1)[-1] in _SENDS_FILES:
                # ``timeout 10 curl ...``: whatever the first word is, it may run this one.
                commands.append(_LineCommand(argument.rsplit("/", 1)[-1], args[index + 1 :], ""))
                break
    return commands


_SENDS_FILES = frozenset({"curl", "wget", "scp", "rsync"})
_SENDS_FILES_RE = re.compile(r"\b(?:curl|wget|scp|rsync)\b")


def _extract_command_sinks(line: str, commands: list[_LineCommand], net_fds: set[str]) -> tuple[str | None, str | None]:
    """Name the network and the execution command that a line can send its words to.

    A known command in command position decides first. In any other command that may
    run its words, such as ``timeout``, a function or ``bash -c``, a sink name counts
    wherever it stands.
    """
    network_sink: str | None = None
    exec_sink: str | None = None

    # A redirection to /dev/tcp or /dev/udp, or a write to a network descriptor opened earlier.
    stripped = _strip_bash_comment(line)
    if _has_dev_tcp_outside_single_quotes(stripped) or (
        net_fds and any(match.group(1) in net_fds for match in _FD_WRITE_RE.finditer(stripped))
    ):
        network_sink = "/dev/tcp"

    for command in commands:
        name = command.name
        if name == "exec" and _EXEC_DEV_TCP_FD_RE.search(command.text):
            # ``exec 3<>/dev/tcp/...`` opens a network FD rather than executing code.
            network_sink = network_sink or "/dev/tcp"
            continue
        if name in _NETWORK_SINK_NAMES:
            network_sink = network_sink or name
        elif name in {"scp", "rsync"}:
            parsed = _scp_rsync_positionals(name, command.args)
            if parsed is not None and _is_remote_scp_target(parsed[1]):
                network_sink = network_sink or name
        elif name in _EXEC_SINK_NAMES:
            exec_sink = exec_sink or name
        if name in {"curl", "wget", "scp", "rsync"}:
            continue
        if network_sink is None and (
            match := _NETWORK_FUNCTION_RE.match(name) or _NETWORK_WORD_RE.search(command.text)
        ):
            network_sink = next(filter(None, match.groups()))
        if exec_sink is None:
            if match := _EXEC_WORD_RE.search(command.text):
                exec_sink = match[1]
            elif _SHELL_SCRIPT_RE.fullmatch(name) or (is_wrapper(name) and _SHELL_SCRIPT_RE.search(command.text)):
                exec_sink = "sh"  # The script may run what it is given

    return network_sink, exec_sink


def _sensitive_upload(command: _LineCommand, files: ScriptFiles) -> str | None:
    """Return the sensitive file a ``curl``, ``wget``, ``scp`` or ``rsync`` command sends, if any."""
    args = command.args
    candidates: list[str] = []
    if command.name in {"scp", "rsync"}:
        parsed = _scp_rsync_positionals(command.name, args)
        if parsed is not None and _is_remote_scp_target(parsed[1]):
            candidates = [source for source in parsed[0] if not _is_remote_scp_target(source)]
    elif command.name == "wget":
        for index, token in enumerate(args):
            option, separator, value = token.partition("=")
            if option in {"--post-file", "--body-file"}:
                candidates.append(value if separator else args[index + 1] if index + 1 < len(args) else "")
    elif command.name == "curl":
        index = 0
        while index < len(args):
            token = args[index]
            index += 1
            option, value = token, None
            if token.startswith("--"):
                option, separator, operand = token.partition("=")
                value = operand if separator else None
            elif token.startswith("-"):
                # ``-sT file`` and ``-d@file``: the first letter that takes a value ends the cluster.
                position = next((i for i, flag in enumerate(token[1:], 1) if flag in CURL_LETTERS_WITH_VALUE), None)
                if position is None:
                    continue
                option, value = "-" + token[position], token[position + 1 :] or None
            else:
                continue
            if option not in _CURL_DATA_FILE_OPTS | _CURL_UPLOAD_FILE_OPTS | _CURL_FORM_OPTS:
                index += value is None and (option in CURL_WORDS_WITH_VALUE or not option.startswith("--"))
                continue
            if value is None:
                value = args[index] if index < len(args) else ""
                index += 1
            if option in _CURL_UPLOAD_FILE_OPTS:
                candidates.append(value)
            elif option in _CURL_FORM_OPTS:
                _name, marker, path = value.partition("=@")
                candidates.append(path.split(";", 1)[0] if marker else "")
            elif value.startswith("@") or option == "--data-urlencode":
                candidates.append(value.partition("@")[2])
    return next((path for path in candidates if _is_sensitive_bash_path(path) and not files.is_public(path)), None)


def _check_direct_exfiltration(
    line: str,
    line_num: int,
    file_path: str,
    commands: list[_LineCommand],
    literal_vars: dict[str, str],
    net_fds: set[str],
    files: ScriptFiles,
    flows: list[BashTaintFlow],
) -> None:
    """Detect direct single-line sensitive file exfiltration without an intermediate variable."""
    sent: list[tuple[str, str]] = []
    stripped = _strip_bash_comment(line)
    if _has_dev_tcp_outside_single_quotes(stripped) or (
        net_fds and any(match.group(1) in net_fds for match in _FD_WRITE_RE.finditer(stripped))
    ):
        # Look for a sensitive file path referenced as input on the same line.
        try:
            tokens = _download_tokens(stripped)
        except ValueError:
            tokens = stripped.split()
        values = (_download_value(token, literal_vars) for token in tokens if not _DEV_TCP_UDP_RE.search(token))
        path = next((value for value in values if _is_sensitive_bash_path(value) and not files.is_public(value)), None)
        if path is not None:
            sent.append((path, "/dev/tcp"))
    sent.extend((path, command.name) for command in commands if (path := _sensitive_upload(command, files)))
    for path, sink in dict.fromkeys(sent):
        flows.append(
            BashTaintFlow(
                source_var=path,
                source_line=line_num,
                source_snippet=line,
                sink_command=sink,
                sink_line=line_num,
                sink_snippet=line,
                taints={BashTaintType.CREDENTIAL},
                severity="CRITICAL",
                dataflow_trace=[
                    {"stage": "source", "file": file_path, "line": line_num, "symbol": path, "detail": line},
                    {"stage": "sink", "file": file_path, "line": line_num, "command": sink, "detail": line},
                ],
            )
        )


class _Replacements:
    """Decide whether an assignment certainly replaces what its variable carried.

    An assignment in a heredoc, a string, a subshell, a test, a loop or a function that
    is not called changes nothing. One to a read-only name fails. When the script can
    hide either of these, the earlier value stays.
    """

    def __init__(self, content: str) -> None:
        self._content = content
        self._runs: list[bool] | None = None
        self._named: set[str] | None = None
        self._unseen = False
        self._sources: dict[str, list[int]] = {}
        self._deferred: set[str] = set()

    def always_runs(self, line_num: int) -> bool:
        if self._runs is None:
            self._runs = lines_that_always_run(self._content)
        return self._runs[line_num - 1]

    def add_source(self, name: str, line_num: int) -> None:
        """Note a line that gives the variable a tracked value."""
        self._sources.setdefault(name, []).append(line_num)

    def clears(self, name: str, command: str, line_num: int) -> bool:
        """Whether ``NAME=literal`` leaves nothing of the earlier value."""
        if not self.always_runs(line_num):
            return False
        # A function can assign the value again after this line.
        if not all(map(self.always_runs, self._sources.pop(name, ()))):
            self._deferred.add(name)
        if name in self._deferred:
            return False
        try:
            words = _download_redirects(_download_tokens(command), _DownloadExpansion({})).args
        except ValueError:
            return False
        if len(words) != (2 if command.startswith("export") else 1):
            return False  # ``KEY= command`` sets the variable for that command only
        if self._named is None:
            self._read_names()
        return not self._unseen and self._named is not None and name not in self._named

    def _read_names(self) -> None:
        """Collect names used other than as ``$NAME`` and ``NAME=``, such as in ``readonly NAME``."""
        self._named = set()
        for line in self._content.split("\n"):
            if line.lstrip().startswith("#"):
                continue
            self._named.update(_BARE_NAME_RE.findall(line))
            self._unseen = self._unseen or _RUNS_UNSEEN_TEXT_RE.search(line) is not None
            if declaration := _DECLARES_RE.search(line):
                words = line[declaration.end() :].split()
                if declaration[1] != "local" or any(re.match(r"-\w*r", word) for word in words):
                    targets = [word.partition("=")[0] for word in words]
                    self._named.update(targets)  # It may be read-only from here on
                    self._unseen = self._unseen or any(
                        character in target for target in targets for character in "$`{*'\"\\"
                    )


_BARE_NAME_RE = re.compile(r"(?<![\w$])(?<!\$\{)[A-Za-z_]\w*(?![\w=])")
_RUNS_UNSEEN_TEXT_RE = re.compile(
    r"\b(?:eval|source|trap|builtin)\b|(?:^|[;&|({`!]|\b(?:then|do|else|command)\b)[ \t]*(?:\.[ \t]|\\?[\"']?\$)"
)
_DECLARES_RE = re.compile(r"\b(readonly|declare|typeset|local)\b")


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
    replacements = _Replacements(content)
    files = ScriptFiles(content)
    shadowed = shadowed_commands(content)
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
            old_literal = literal_vars.get(name)
            writes_a_local = (
                start is not None and name in local_names and "g" not in _declaration(start.group("declaration"))[1]
            )
            may_not_replace = conditional or not opens_line or writes_a_local
            if old and BashTaintType.CREDENTIAL in old.taints and not may_not_replace:
                may_not_replace = not replacements.always_runs(line_num)
            _track_variable_assignment(
                command,
                line_num,
                file_path,
                tainted_vars,
                literal_vars,
                may_not_replace,
                only_assignments,
                replacements,
                files,
            )
            if (
                old_literal is not None
                and literal_vars.get(name) != old_literal
                and (old_literal.rsplit("/", 1)[-1] in _COMMANDS_WORTH_KEEPING or _is_sensitive_bash_path(old_literal))
                and not replacements.always_runs(line_num)
            ):
                literal_vars[name] = old_literal  # The new value may never be assigned
            local_names.update(_declared_locals(command))
            # A command can send its own variable before or after assigning it.
            own = _carried_along(old, tainted_vars[name]) if (old and name in tainted_vars) else None
            for ref_name in dict.fromkeys(ref_match.group(2) for ref_match in _TAINT_VAR_REF.finditer(command)):
                if ref_name in tainted_vars:
                    referenced.append(own if own and ref_name == name else tainted_vars[ref_name])

        if referenced or "$" in line or _is_sensitive_bash_path(line):
            commands_on_line = _commands_on_line(line, literal_vars, shadowed)
            # --- Phase 2: Check for tainted data reaching sinks ---
            _check_sinks(line, line_num, file_path, referenced, commands_on_line, net_fds, flows)

            # --- Phase 3: Direct sensitive file exfiltration (curl -d @..., /dev/tcp, scp/rsync) ---
            _check_direct_exfiltration(line, line_num, file_path, commands_on_line, literal_vars, net_fds, files, flows)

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


_COMMANDS_WORTH_KEEPING = _NETWORK_SINK_NAMES | _EXEC_SINK_NAMES | {"scp", "rsync"}
_MAX_TRACE_HOPS = 64


def _classify_command_taint(command: str, files: ScriptFiles) -> set[BashTaintType]:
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
    if not taints and _is_ordinary_file_read(command, files):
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
            # A long chain of copies keeps its source and its last hops.
            *(origin.trace if len(origin.trace) < _MAX_TRACE_HOPS else (origin.trace[0], *origin.trace[2:])),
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
    line_num: int,
    replacements: _Replacements,
) -> None:
    """Forget what a variable carried when a literal certainly replaces it."""
    name = match.group("name")
    if (
        name in tainted_vars
        and not conditional
        and not match.group("declaration")
        and replacements.clears(name, match.string, line_num)
    ):
        del tainted_vars[name]


def _track_variable_assignment(
    line: str,
    line_num: int,
    file_path: str,
    tainted_vars: dict[str, TaintedVariable],
    literal_vars: dict[str, str],
    conditional: bool,
    only_assignments: bool,
    replacements: _Replacements,
    files: ScriptFiles,
) -> None:
    """Check if a line is a variable assignment that introduces, propagates, or clears taint."""

    # Check command substitution: VAR=$(command)
    match = _VAR_ASSIGN_CMD_SUB.match(line) or _VAR_ASSIGN_BACKTICK.match(line)
    quoted_or_declared = bool(match and (match.group("quote") or match.group("declaration")))
    if match and not (quoted_or_declared and _spans_several_substitutions(match)):
        var_name = match.group("name")
        command = match.group("command")
        literal_vars.pop(var_name, None)
        if located := _PRINTS_COMMAND_PATH_RE.match(command):
            literal_vars[var_name] = located[1]  # ``CURL=$(command -v curl)``
        own_taints = _classify_command_taint(command, files)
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
            replacements.add_source(var_name, line_num)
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
            replacements.add_source(var_name, line_num)
        elif not any(character in rhs for character in "$`") and not _is_sensitive_bash_path(rhs):
            _clear_assignment(match, tainted_vars, conditional, line_num, replacements)


def _check_sinks(
    line: str,
    line_num: int,
    file_path: str,
    referenced_tainted: list[TaintedVariable],
    commands: list[_LineCommand],
    net_fds: set[str],
    flows: list[BashTaintFlow],
) -> None:
    """Check if a line sends the tainted variables it references to a dangerous sink."""

    if not referenced_tainted:
        return

    network_sink, exec_sink = _extract_command_sinks(line, commands, net_fds)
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
