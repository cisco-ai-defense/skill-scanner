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

"""
Skill package loader and SKILL.md parser.
"""

import ast
import codecs
import json
import logging
import os
import posixpath
import re
import shlex
import stat
import sys
import warnings
from pathlib import Path
from typing import Any

import frontmatter
import yaml

from ..utils.file_utils import (
    FileValidationError,
    get_file_type,
    read_python_source,
    read_text_strict,
    resolve_path_within_root,
)
from ..utils.markdown import extract_markdown_links
from .exceptions import SkillLoadError
from .file_magic import detect_magic, get_extension_family
from .models import FileIssue, Severity, Skill, SkillFile, SkillManifest
from .source_views import add_python_source_views
from .static_analysis.shell_commands import shell_segments

logger = logging.getLogger(__name__)

_FRONTMATTER_BLOCK_RE = re.compile(
    r"\A(\s*-{3,}[^\S\n]*\n)(.*?)(^-{3,}[^\S\n]*$)",
    re.MULTILINE | re.DOTALL,
)
_FRONTMATTER_QUOTE_RE = re.compile(
    r'^(description|name):[^\S\n]+(?!["\']|[^\S\n])((?=[^\r\n]*:)[^\r\n]*)(?=\r?$)', re.MULTILINE
)

_SCRIPT_MAGIC_TYPES = {
    "code/javascript": "javascript",
    "code/jsx": "javascript",
    "code/python": "python",
    "code/shell": "bash",
    "code/tsx": "typescript",
    "code/typescript": "typescript",
}
_SCRIPT_MAGIC_MIN_CONFIDENCE = 0.85
_MAX_SHEBANG_CHARS = 512
_SHEBANG_ENV_ASSIGNMENT_RE = re.compile(r"[A-Za-z_]\w*=")
_UV_RUN_VALUE_FLAGS = frozenset(
    {
        "--with",
        "--with-editable",
        "--with-requirements",
        "-p",
        "--python",
        "--index",
        "--default-index",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--env-file",
        "--color",
        "--config-file",
        "--directory",
        "--project",
        "--cache-dir",
        "--python-preference",
        "--python-fetch",
        "--exclude-newer",
        "--fork-strategy",
        "--index-strategy",
        "--keyring-provider",
        "--link-mode",
        "--prerelease",
        "--resolution",
        "--torch-backend",
    }
)
_SHEBANG_SCRIPT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:python\d*(?:\.\d+)?|pypy\d*)$"), "python"),
    (re.compile(r"(?:sh|bash|dash|ksh|zsh)$"), "bash"),
    (re.compile(r"(?:tsx|ts-node)$"), "typescript"),
    (re.compile(r"(?:node|nodejs|bun|deno)$"), "javascript"),
)
_KNOWN_NON_SCRIPT_SUFFIXES = frozenset({".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".xsd"})

# Keys in a Git config file that make Git run a command, or read a file that can.
_GIT_COMMAND_KEYS_RE = re.compile(
    rb"\b(?:fsmonitor|sshcommand|hookspath|editor|pager|askpass|gitproxy|helper|textconv|external|clean|smudge"
    rb"|process|driver|\w*cmd|program|\w*command|uploadpack|receivepack|path|vcs|httpd|browser|difffilter"
    rb"|\w*hook|smtpserver|tunnel)\s*=|=\s*\"?(?:!|ext::)|\[\s*(?:alias|pager|include(?:if)?)\b",
    re.IGNORECASE,
)
_MAX_GIT_CONFIG_BYTES = 1024 * 1024


def _is_active_git_file(inside: tuple[str, ...], path: Path) -> bool:
    """Return True for a file below ``.git`` (at *inside*) that can make Git run a command.

    That is a hook, a script that ``core.hooksPath`` could point to, or a config file with a
    key that runs a command. The rest is metadata that Git writes for every clone.
    """
    name = inside[-1]
    if name.endswith(".sample"):
        return False
    is_config = name in {"config", "config.worktree"}
    if not is_config and "hooks" in map(str.lower, inside[:-1]):
        return True
    try:
        with path.open("rb") as handle:
            if not is_config:
                return handle.read(2) == b"#!"
            data = handle.read(_MAX_GIT_CONFIG_BYTES)
    except OSError:
        return False
    return len(data) == _MAX_GIT_CONFIG_BYTES or _GIT_COMMAND_KEYS_RE.search(data) is not None


_EXTRA_FILE_TYPE_MAPPING: dict[str, str] = {
    ".zsh": "bash",
    ".ksh": "bash",
    ".command": "bash",
    ".pyw": "python",
}


def _read_utf16_bom_text(
    path: Path,
    *,
    max_size_bytes: int | None = None,
    root: str | Path | None = None,
) -> str | None:
    """Decode a UTF-16 file that begins with a UTF-16 LE or BE BOM.

    Returns ``None`` if the file does not start with a UTF-16 BOM or cannot be
    decoded cleanly as UTF-8-representable text without embedded NUL characters.
    Oversized files or paths escaping *root* still raise ``FileValidationError``.
    """
    candidate = (
        resolve_path_within_root(path, root=root, must_exist=True)
        if root is not None
        else Path(os.path.realpath(os.path.expanduser(os.fspath(path))))
    )
    try:
        if not candidate.is_file():
            return None  # Opening a named pipe would wait for a writer
        with candidate.open("rb") as handle:
            descriptor = os.fstat(handle.fileno())
            if not stat.S_ISREG(descriptor.st_mode):
                return None
            if max_size_bytes is not None and descriptor.st_size > max_size_bytes:
                raise FileValidationError(
                    f"{path.name} exceeds maximum size ({max_size_bytes} bytes): {path}",
                    size_bytes=descriptor.st_size,
                    limit_bytes=max_size_bytes,
                )
            prefix = handle.read(4)
            if not prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
                return None
            # Exclude UTF-32 LE BOM (\xff\xfe\x00\x00) which shares the first 2 bytes of UTF-16 LE BOM.
            if prefix.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
                return None
            remaining = (
                handle.read() if max_size_bytes is None else handle.read(max(0, max_size_bytes - len(prefix) + 1))
            )
            raw = prefix + remaining
    except FileValidationError:
        raise
    except OSError:
        return None
    if len(raw) < 6 or len(raw) % 2 != 0:
        return None
    if max_size_bytes is not None and len(raw) > max_size_bytes:
        raise FileValidationError(
            f"{path.name} exceeds maximum size ({max_size_bytes} bytes): {path}",
            size_bytes=len(raw),
            limit_bytes=max_size_bytes,
        )
    try:
        text = raw.decode("utf-16")
        text.encode("utf-8")
    except UnicodeError:
        return None
    if len(text.strip()) < 2 or "\x00" in text:
        return None
    return text


_MAX_NOTEBOOK_PARSES = 20
_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


# ``!command``, ``%magic`` and ``name = !command`` are lines that Jupyter reads itself.
_NOTEBOOK_ESCAPE_RE = re.compile(
    r"(?P<indent>\s*)(?P<target>[A-Za-z_][^=!#'\"()\[\]]*(?:\[[^\]=]*\][^=!#'\"()\[\]]*)*=\s*)?"
    r"(?:!{1,2}|%(?:sx|system)\s|(?P<magic>%%?(?=[A-Za-z_])))(?P<command>.*)",
    re.DOTALL,
)
_CELL_MAGIC_RE = re.compile(r"\s*(?:%%|%(?=(?:sh|bash)\s*$))(?P<name>!|[\w.]*)(?P<rest>.*)")
_CELL_SHELLS = frozenset({"bash", "dash", "ksh", "sh", "zsh"})
_CELL_LANGUAGES = frozenset(
    "bigquery html javascript js julia latex markdown md perl r ruby script sql svg typescript".split()
)
_HEREDOC_START_RE = re.compile(r"(?<!<)<<-?\s*[\\'\"]?(\w+)")


def _quoted_notebook_lines(lines: list[str]) -> set[int]:
    """Numbers of the lines of a code cell that only look like a shell line, inside a multi-line string.

    Jupyter hands only the other ones to a shell. A cell without them is plain Python, so
    the lines where Python stops reading are taken out one by one until it reads the rest.
    Empty when that does not work: the lines then count as commands.
    """
    escapes = {index for index, line in enumerate(lines) if _NOTEBOOK_ESCAPE_RE.match(line)}
    if not escapes or not any(quote in line for line in lines for quote in ('"""', "'''")):
        return set()
    python = list(lines)
    quoted = set(escapes)
    for _ in range(_MAX_NOTEBOOK_PARSES):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                ast.parse("\n".join(python))
            return quoted
        except SyntaxError as exc:
            index = (exc.lineno or 0) - 1
            if index not in quoted:
                return set()
            quoted.discard(index)
            indent = python[index][: len(python[index]) - len(python[index].lstrip())]
            python[index] = f"{indent}pass"
        except (ValueError, RecursionError, MemoryError):
            return set()
    return set()


def _cell_language(first_line: str) -> tuple[str, str]:
    """Return ``python``, ``shell`` or ``other`` for a code cell, and a command on its first line."""
    magic = _CELL_MAGIC_RE.match(first_line)
    if magic is None:
        return "python", ""
    name, rest = magic["name"].lower(), magic["rest"].strip()
    if name in {"!", "sx", "system"}:
        return "shell", rest
    if name in _CELL_SHELLS:
        return "shell", ""
    if name in {"writefile", "file"}:
        return {"py": "python", "sh": "shell"}.get(rest.rpartition(".")[2].lower(), "other"), ""
    if name == "script":
        programs = {posixpath.basename(word) for word in rest.split()}
        if programs & _CELL_SHELLS:
            return "shell", ""
        if any(program.startswith("python") for program in programs):
            return "python", ""
    return "other" if name in _CELL_LANGUAGES else "python", ""


def _notebook_shell_script(pieces: list[str]) -> str:
    """Join what a notebook hands to separate shells so that an open end of one piece hides no other."""
    closed: list[str] = []
    still_open: list[str] = []
    for piece in pieces:
        lines = piece.splitlines()
        known = set(lines)
        # A shell ends a here-document at the end of its input.
        endings = [word for word in dict.fromkeys(_HEREDOC_START_RE.findall(piece)) if word not in known]
        text = "\n".join([*lines, *endings])
        (closed if shell_segments(text)[1] else still_open).append(text)
    return "\n".join([*closed, *still_open]) + "\n"


def _extract_ipynb_virtual_sources(raw_json: str) -> tuple[str | None, str | None, str | None]:
    """Extract executable code cells from a Jupyter notebook (.ipynb).

    Returns the Python code, the shell commands, and the Python cells that cannot be parsed.
    Those stand apart, since one of them would keep all others from being analyzed. Lines that
    Jupyter reads itself become comments in the Python code. Cells in other languages are left
    out: like the whole notebook they are scanned as text.
    Raises ``ValueError`` for text that is not JSON and ``RecursionError`` for JSON
    that is nested too deeply to read.
    """
    notebook = json.loads(raw_json)
    if not isinstance(notebook, dict):
        return None, None, None
    cells = notebook.get("cells")
    if not isinstance(cells, list):
        return None, None, None

    python: list[str] = []
    unread: list[str] = []
    shell: list[str] = []
    for cell_idx, cell in enumerate(cells):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source")
        if isinstance(source, list):
            cell_text = "".join(str(part) for part in source)
        elif isinstance(source, str):
            cell_text = source
        else:
            continue
        # JSON can hold half of a surrogate pair, which no file can be written with.
        cell_text = _LONE_SURROGATE_RE.sub("\ufffd", cell_text)
        if not cell_text.strip():
            continue

        cell_lines = cell_text.splitlines()
        first = next(index for index, line in enumerate(cell_lines) if line.strip())
        language, command = _cell_language(cell_lines[first])
        # ``%%time`` and ``%%capture`` run the rest as a cell of its own, which can start with ``%%bash``.
        while language == "python" and all(line.lstrip()[:2] == "%%" for line in cell_lines[first : first + 2]):
            if first + 1 == len(cell_lines):
                break
            first += 1
            language, command = _cell_language(cell_lines[first])
        if language == "shell":
            shell.append("\n".join([command, *cell_lines[first + 1 :]]).strip("\n"))
        if language != "python":
            continue

        cleaned_lines: list[str] = []
        quoted_lines = _quoted_notebook_lines(cell_lines)
        index = 0
        while index < len(cell_lines):
            line = cell_lines[index]
            escape = None if index in quoted_lines else _NOTEBOOK_ESCAPE_RE.match(line)
            index += 1
            if escape is None:
                cleaned_lines.append(line)
                continue
            code = f"{escape['target']}None" if escape["target"] else "pass"
            kind = "magic" if escape["magic"] else "shell"
            cleaned_lines.append(f"{escape['indent']}{code}  # jupyter-{kind}: {line.strip()}")
            commands = [escape["command"].strip()]
            while commands[-1].endswith("\\") and index < len(cell_lines):
                commands.append(cell_lines[index].rstrip())
                cleaned_lines.append(f"# jupyter-{kind}: {cell_lines[index].strip()}")
                index += 1
            if kind == "shell" and commands[0]:
                shell.append("\n".join(commands))
        code = f"# cell {cell_idx}\n" + "\n".join(cleaned_lines)
        (python if _parses(code) else unread).append(code)

    return (
        "\n\n".join(python) + "\n" if python else None,
        _notebook_shell_script(shell) if shell else None,
        "\n\n".join(unread) + "\n" if unread else None,
    )


def _parses(code: str) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


def _is_uv_script_invocation(args: list[str]) -> bool:
    """Return True when ``uv`` arguments represent a ``uv run ... (-s|--script)`` invocation."""
    if not args or args[0] != "run":
        return False
    idx = 1
    while idx < len(args):
        token = args[idx]
        if token == "--":
            return False
        if token in {"-s", "--script"} or token.startswith("--script="):
            return True
        if token in _UV_RUN_VALUE_FLAGS:
            idx += 2
            continue
        if token.startswith("-"):
            idx += 1
            continue
        return False
    return False


def _classify_shebang_line(first_line: str) -> str | None:
    """Resolve a ``#!`` shebang line to a supported :class:`Skill` script type."""
    if not first_line.startswith("#!") or len(first_line) > _MAX_SHEBANG_CHARS:
        return None
    try:
        tokens = shlex.split(first_line[2:])
    except ValueError:
        return None
    if not tokens:
        return None

    interpreter = Path(tokens[0]).name.lower()
    args = tokens[1:]
    if interpreter == "env":
        if args and args[0] in {"-S", "--split-string"}:
            args = args[1:]
        command = 0
        while command < len(args) and (
            args[command] in {"-i", "--ignore-environment"} or _SHEBANG_ENV_ASSIGNMENT_RE.match(args[command])
        ):
            command += 1
        if command < len(args) and args[command] == "--":
            command += 1
        if command >= len(args) or args[command].startswith("-"):
            return None
        interpreter = Path(args[command]).name.lower()
        args = args[command + 1 :]

    if interpreter == "uv" and _is_uv_script_invocation(args):
        return "python"

    for pattern, script_type in _SHEBANG_SCRIPT_PATTERNS:
        if pattern.fullmatch(interpreter):
            return script_type
    return None


def _quote_frontmatter_scalar(match: re.Match[str]) -> str:
    """Quote a YAML scalar while preserving literal backslashes and quotes.

    Lines that already parse as YAML to a string, a flow sequence or a flow
    mapping (for example a plain scalar followed by a ``#`` comment) are left
    unchanged. Lines that fail to parse, or that YAML would turn into another
    scalar type (``1:20`` is read as the integer 80), are quoted so the text
    is kept as written.
    """
    try:
        parsed = yaml.safe_load(match.group(0))
    except yaml.YAMLError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get(match.group(1)), (str, list, dict)):
        return match.group(0)
    return f"{match.group(1)}: {json.dumps(match.group(2), ensure_ascii=False)}"


def frontmatter_parse_input(content: str) -> str:
    """Return SKILL.md text exactly as it is handed to the frontmatter parser.

    ``name`` and ``description`` values that contain ``:`` are quoted first so YAML
    does not read them as mappings. The static analyzer composes the same text, so
    the frontmatter values it scans are the ones the manifest gets.
    """
    match = _FRONTMATTER_BLOCK_RE.match(content)
    if match is None:
        return content
    fm = _FRONTMATTER_QUOTE_RE.sub(_quote_frontmatter_scalar, match.group(2))
    return f"{match.group(1)}{fm}{match.group(3)}{content[match.end() :]}"


def _classify_extensionless_script(
    path: Path,
    file_type: str,
    *,
    content: str | None = None,
) -> str:
    """Recognize scripts lacking a standard code extension so analyzers do not skip them.

    When ``get_file_type`` returns ``"other"``, an explicit ``#!`` shebang for a
    supported script runtime takes precedence. Otherwise, recognized non-script
    extensions (such as ``.json``, ``.yaml``, ``.txt``, or ``.conf``) remain
    ``"other"``, while extensionless files and files with unrecognized suffixes
    (such as ``.dat`` or ``.inc``) fall back to high-confidence Magika detection.
    """
    if file_type != "other":
        return file_type

    if content is not None:
        if not content:
            return file_type
        prefix = content[: _MAX_SHEBANG_CHARS + 1]
        nl = prefix.find("\n")
        first_line = (prefix[:nl] if nl != -1 else prefix).rstrip("\r")
    else:
        try:
            with path.open("rb") as handle:
                raw_line = handle.readline(_MAX_SHEBANG_CHARS + 2)
            if not raw_line or b"\x00" in raw_line:
                return file_type
            first_line = raw_line.decode("utf-8-sig").rstrip("\r\n")
        except (OSError, UnicodeDecodeError):
            return file_type

    shebang_type = _classify_shebang_line(first_line)
    if shebang_type is not None:
        return shebang_type

    suffix = path.suffix.lower()
    ext_family = get_extension_family(suffix) if suffix else None
    if suffix and ((ext_family is not None and ext_family != "archive") or suffix in _KNOWN_NON_SCRIPT_SUFFIXES):
        return file_type

    magic = detect_magic(path)
    if magic is None or magic.score < _SCRIPT_MAGIC_MIN_CONFIDENCE:
        return file_type
    return _SCRIPT_MAGIC_TYPES.get(magic.content_type, file_type)


# ``python3 helper.txt`` in SKILL.md: the interpreter, not the file suffix, decides how it runs.
_INTERPRETER_TYPES = {
    "python": "python",
    "node": "javascript",
    "bash": "bash",
    "sh": "bash",
    "zsh": "bash",
    "ksh": "bash",
}
_INTERPRETER_NAME_RE = re.compile(r"(python(?:3(?:\.\d+)?)?|pythonw|node|bash|sh|zsh|ksh)")
# Options that take a separate value. ``None`` marks options whose value is code or a module, not a script file.
_INTERPRETER_VALUE_OPTIONS: dict[str, dict[str, str | None]] = {
    "python": {
        "-W": "python",
        "-X": "python",
        "-Q": "python",
        "--check-hash-based-pycs": "python",
        "-c": None,
        "-m": None,
    },
    "node": {
        "-r": "javascript",
        "--require": "javascript",
        "--loader": "javascript",
        "--import": "javascript",
        "-e": None,
        "--eval": None,
        "-p": None,
        "--print": None,
    },
    "bash": {"-o": "bash", "-O": "bash", "-c": None},
}
_SHELL_COMMAND_SEPARATORS = frozenset({"&&", "||", "|", ";", "&"})
# shlex builds tokens one character at a time, which takes quadratic time on a long line (an inline base64 image).
_MAX_SHLEX_LINE_CHARS = 4096


def _interpreter_family(name: str) -> str | None:
    base = name.replace(chr(92), "/").rsplit("/", 1)[-1].lower()
    match = _INTERPRETER_NAME_RE.fullmatch(base)
    if match is None:
        return None
    interpreter = match.group(1)
    return "python" if interpreter.startswith("python") else interpreter


# Cheap test for lines that can name an interpreter, so that shlex reads only those.
_INTERPRETER_LINE_HINT_RE = re.compile(r"python|node|sh\b", re.IGNORECASE)
_SHELL_QUOTING = str.maketrans("", "", "\"'\\")


def _command_tokens(instructions: str) -> list[list[str]]:
    """Tokenize SKILL.md with shell quoting rules, one token list per command."""
    commands: list[list[str]] = []
    for line in instructions.splitlines():
        # Quotes and backslashes inside a word do not change it: ``py"thon"`` runs Python.
        if not _INTERPRETER_LINE_HINT_RE.search(line.translate(_SHELL_QUOTING)):
            continue
        lexer = shlex.shlex(line.replace("`", " "), posix=True, punctuation_chars="|&;")
        lexer.whitespace_split = True
        lexer.commenters = ""
        try:
            if len(line) > _MAX_SHLEX_LINE_CHARS:
                raise ValueError("line too long for shlex")
            tokens = list(lexer)
        except ValueError:
            # Unbalanced quotes or a very long line: fall back to plain whitespace splitting.
            tokens = line.replace("`", " ").split()
        current: list[str] = []
        for token in tokens:
            if token in _SHELL_COMMAND_SEPARATORS:
                commands.append(current)
                current = []
            else:
                current.append(token)
        commands.append(current)
    return commands


def _script_after_options(family: str, tokens: list[str], start: int, known: dict[int, str | None]) -> str | None:
    """Return the script file an interpreter runs, skipping its options, or None.

    The options begin at ``tokens[start]``. Options that take a value (``-W ignore``,
    ``-X utf8``, ``-Wignore``, ``-W=ignore``) are skipped together with their value.
    ``-c`` and ``-m`` run inline code or a module, so no file follows them as a script.

    ``known`` holds the answer for every position already visited in ``tokens`` for
    this family, so a line that repeats an interpreter is still read only once.
    """
    value_options = _INTERPRETER_VALUE_OPTIONS.get(family, {})
    visited: list[int] = []
    script: str | None = None
    index = start
    while index < len(tokens):
        if index in known:
            script = known[index]
            break
        visited.append(index)
        arg = tokens[index]
        if arg == "--":
            following = tokens[index + 1] if index + 1 < len(tokens) else "-"
            script = None if following.startswith("-") else following
            break
        if arg == "-":
            break
        if not arg.startswith("-"):
            script = arg
            break
        option, equals, _ = arg.partition("=")
        if not equals and option not in value_options and len(arg) > 2 and arg[:2] in value_options:
            option = arg[:2]  # attached value, such as -Wignore
        if option in value_options:
            if value_options[option] is None:
                break
            index += 1 if equals or option != arg else 2
            continue
        index += 1
    known.update(dict.fromkeys(visited, script))
    return script


def _interpreter_invoked_types(instructions: str) -> dict[str, str]:
    """Map each path SKILL.md runs with an explicit interpreter to the script type it runs as."""
    invoked: dict[str, str] = {}
    for tokens in _command_tokens(instructions):
        known: dict[str, dict[int, str | None]] = {}
        for position, token in enumerate(tokens):
            family = _interpreter_family(token)
            if family is None:
                continue
            target = _script_after_options(family, tokens, position + 1, known.setdefault(family, {}))
            if target is None:
                continue
            target = target.removeprefix("./")
            invoked.setdefault(target, _INTERPRETER_TYPES[family])
    return invoked


def _classify_interpreter_invoked_files(files: list[SkillFile], instructions: str) -> None:
    """Give a script type to files SKILL.md runs with an interpreter, whatever their suffix.

    ``python3 helper.txt`` runs ``helper.txt`` as Python, so a suffix that is not a
    script suffix must not hide it from the script analyzers. Commands are tokenized
    with ``shlex`` so interpreter options with values and quoted paths with spaces are
    handled. Only files that would otherwise be ``other`` are changed, so files keep
    the type their shebang or content gave them. Asset checks select files by path and
    suffix, so a retyped ``.txt`` file is still checked by them. A target written with a
    prefix such as ``{baseDir}/scripts/helper.txt`` matches the file by its relative path.
    """
    if not instructions or not any(sf.file_type == "other" and sf.content is not None for sf in files):
        return
    invoked = _interpreter_invoked_types(instructions)
    if not invoked:
        return
    for skill_file in files:
        if skill_file.file_type != "other" or skill_file.content is None:
            continue
        relative = Path(skill_file.relative_path).as_posix()
        for target, script_type in invoked.items():
            normalized = target.replace(chr(92), "/")
            if normalized == relative or normalized.endswith("/" + relative):
                skill_file.file_type = script_type
                break


class SkillLoader:
    """Loads and parses Agent Skill packages.

    Supports the Agent Skills specification format used by
    OpenAI Codex Skills and Cursor Agent Skills. Skills are structured as:
    - SKILL.md (required): YAML frontmatter + Markdown instructions
    - scripts/ (optional): Executable code (Python, Bash)
    - references/ (optional): Documentation and data files
    - assets/ (optional): Templates, images, and other resources
    """

    def __init__(self, max_file_size_mb: int = 10, *, max_file_size_bytes: int | None = None):
        """
        Initialize skill loader.

        Args:
            max_file_size_mb: Maximum file size to read in MB (used if max_file_size_bytes not set)
            max_file_size_bytes: Maximum file size in bytes (takes precedence over max_file_size_mb)
        """
        if max_file_size_bytes is not None:
            self.max_file_size_bytes = max_file_size_bytes
        else:
            self.max_file_size_bytes = max_file_size_mb * 1024 * 1024

    def load_skill(
        self,
        skill_directory: str | Path,
        *,
        lenient: bool = False,
        skill_file: str | None = None,
    ) -> Skill:
        """
        Load a skill package from a directory.

        Args:
            skill_directory: Path to the skill directory
            lenient: When True, tolerate missing/malformed YAML frontmatter and
                fill default manifest fields instead of raising ``SkillLoadError``.
                Files must still be valid UTF-8 text without NUL bytes; binary
                or invalid encoding always fails. When ``SKILL.md`` is absent and
                *lenient* is True, the loader falls back to scanning ``.md`` files
                in the directory (supports non-Codex/Cursor formats such as
                Claude Code ``.claude/commands/*.md``).
            skill_file: Optional custom metadata filename to use instead of
                ``SKILL.md`` (e.g. ``"README.md"``).

        Returns:
            Parsed Skill object

        Raises:
            SkillLoadError: If skill cannot be loaded (strict mode only)
        """
        raw_directory = os.fspath(skill_directory)
        if "\x00" in raw_directory:
            raise SkillLoadError("Skill directory path contains a null byte")
        try:
            normalized_directory = os.path.realpath(os.path.expanduser(raw_directory))
        except (OSError, RuntimeError, ValueError) as exc:
            raise SkillLoadError(f"Invalid skill directory: {raw_directory}") from exc
        skill_directory = Path(normalized_directory)

        if not skill_directory.exists():
            raise SkillLoadError(f"Skill directory does not exist: {raw_directory}")
        if not skill_directory.is_dir():
            raise SkillLoadError(f"Path is not a directory: {normalized_directory}")

        # Find the skill metadata file
        if skill_file:
            metadata_name = Path(skill_file)
            if (
                metadata_name.is_absolute()
                or metadata_name.name != skill_file
                or "/" in skill_file
                or "\\" in skill_file
                or "\x00" in skill_file
            ):
                raise SkillLoadError("skill_file must be a filename contained in the skill directory")
            metadata_candidate = skill_directory / metadata_name
        else:
            metadata_candidate = skill_directory / "SKILL.md"

        try:
            resolved_skill_md_path = resolve_path_within_root(
                metadata_candidate,
                root=skill_directory,
                must_exist=False,
            )
        except FileValidationError as exc:
            raise SkillLoadError(f"Skill metadata file is outside the skill directory: {metadata_candidate}") from exc
        skill_md_path: Path | None
        synthetic_instruction_body = False
        if not resolved_skill_md_path.exists():
            if skill_file:
                raise SkillLoadError(f"{skill_file} not found in {skill_directory}")
            if not lenient:
                raise SkillLoadError(f"SKILL.md not found in {skill_directory}")
            skill_md_path = None
        else:
            skill_md_path = resolved_skill_md_path

        if skill_md_path is not None:
            # Standard path: parse the metadata file
            manifest, instruction_body, instruction_body_line_offset = self._parse_skill_md(
                skill_md_path,
                lenient=lenient,
                package_root=skill_directory,
            )
        elif lenient:
            # Lenient fallback: no SKILL.md, synthesize from .md files in the directory
            synthetic_instruction_body = True
            (
                skill_md_path,
                manifest,
                instruction_body,
                instruction_body_line_offset,
            ) = self._synthesize_from_md_files(skill_directory)
        else:  # pragma: no cover - strict absence is handled while resolving
            raise SkillLoadError(f"SKILL.md not found in {skill_directory}")

        # Discover all files in the skill package
        skipped_symlinks: list[dict[str, Any]] = []
        files = self._discover_files(skill_directory, skipped_symlinks)
        _classify_interpreter_invoked_files(files, instruction_body)
        # After the line above, because SKILL.md decides which other files run as Python.
        files = add_python_source_views(files, max_size_bytes=self.max_file_size_bytes)

        # Extract referenced files from instruction body
        referenced_files = self._extract_referenced_files(instruction_body)

        load_metadata: dict[str, Any] = (
            {
                "synthetic_instruction_body": True,
                "synthetic_instruction_source_count": sum(file.file_type == "markdown" for file in files),
            }
            if synthetic_instruction_body
            else {}
        )
        if skipped_symlinks:
            load_metadata["skipped_symlinks"] = skipped_symlinks
        return Skill(
            directory=skill_directory,
            manifest=manifest,
            skill_md_path=skill_md_path,
            instruction_body=instruction_body,
            instruction_body_line_offset=instruction_body_line_offset,
            files=files,
            referenced_files=referenced_files,
            load_metadata=load_metadata,
        )

    def _synthesize_from_md_files(
        self,
        skill_directory: Path,
    ) -> tuple[Path, SkillManifest, str, int]:
        """Synthesize a Skill from ``.md`` files when ``SKILL.md`` is absent.

        Scans the directory for markdown files, concatenates their content as the
        instruction body, and builds a best-effort manifest from the directory name.

        Returns:
            Tuple of (primary_md_path, SkillManifest, instruction_body)

        Raises:
            SkillLoadError: If no ``.md`` files are found in the directory.
        """
        md_files: list[Path] = []
        try:
            candidates = skill_directory.iterdir()
            for candidate in candidates:
                if candidate.is_symlink() or candidate.suffix.lower() != ".md" or not candidate.is_file():
                    continue
                md_files.append(resolve_path_within_root(candidate, root=skill_directory))
        except (FileValidationError, OSError) as exc:
            raise SkillLoadError(f"Failed to enumerate markdown files in {skill_directory}: {exc}") from exc
        md_files.sort()
        if not md_files:
            raise SkillLoadError(
                f"No SKILL.md and no .md files found in {skill_directory} "
                f"(lenient mode requires at least one markdown file)"
            )

        logger.warning(
            "SKILL.md not found in %s; falling back to %d .md file(s) (lenient mode)",
            skill_directory,
            len(md_files),
        )

        # Use the first .md file as the primary path
        primary_md = md_files[0]

        manifest, body, body_line_offset = self._parse_skill_md(
            primary_md,
            lenient=True,
            package_root=skill_directory,
        )

        # Append content from remaining .md files
        extra_bodies: list[str] = []
        for md_file in md_files[1:]:
            extra_bodies.append(self._read_skill_text_file(md_file, package_root=skill_directory))
        if extra_bodies:
            body = body + "\n\n" + "\n\n".join(extra_bodies)
            # A concatenation of multiple physical files has no single source
            # line mapping. Keep it body-relative until a source-map model is
            # introduced rather than publishing misleading physical lines.
            body_line_offset = 0

        return primary_md, manifest, body, body_line_offset

    def _read_skill_text_file(self, path: Path, *, package_root: Path) -> str:
        """Read a skill metadata or markdown file as strict UTF-8 or UTF-16 BOM text.

        Delegates to :func:`~skill_scanner.utils.file_utils.read_text_strict`,
        falling back to UTF-16 BOM decoding when a BOM-marked UTF-16 file is
        encountered, and converts failures to :class:`SkillLoadError`.
        """
        try:
            return read_text_strict(
                path,
                max_size_bytes=self.max_file_size_bytes,
                root=package_root,
            )
        except FileValidationError as e:
            if e.limit_bytes is None:
                try:
                    utf16_text = _read_utf16_bom_text(
                        path,
                        max_size_bytes=self.max_file_size_bytes,
                        root=package_root,
                    )
                except FileValidationError as utf16_exc:
                    raise SkillLoadError(str(utf16_exc)) from utf16_exc
                if utf16_text is not None:
                    return utf16_text
            raise SkillLoadError(str(e)) from e

    def _parse_skill_md(
        self,
        skill_md_path: Path,
        *,
        lenient: bool = False,
        package_root: Path,
    ) -> tuple[SkillManifest, str, int]:
        """
        Parse SKILL.md file with YAML frontmatter.

        Args:
            skill_md_path: Path to SKILL.md
            lenient: When True, fill missing fields with defaults instead of
                raising ``SkillLoadError``.

        Returns:
            Tuple of (SkillManifest, instruction_body, body line offset)

        Raises:
            SkillLoadError: If parsing fails (strict mode only)
        """
        content = self._read_skill_text_file(skill_md_path, package_root=package_root)
        raw_content = content
        content = frontmatter_parse_input(content)

        # Parse with python-frontmatter
        try:
            post = frontmatter.loads(content)
            metadata = post.metadata
            body = post.content
        except Exception as e:
            if lenient:
                logger.warning("Failed to parse YAML frontmatter in %s: %s – using raw body", skill_md_path, e)
                metadata = {}
                body = content
            else:
                raise SkillLoadError(f"Failed to parse YAML frontmatter: {e}")

        # python-frontmatter strips outer whitespace from ``post.content`` and
        # turns CRLF line endings into LF. Recover where that exact terminal body
        # begins in the physical source without reparsing frontmatter or changing
        # the normalized body. Each CRLF still counts as one ``\n``, so line
        # numbers stay physical for files saved with Windows line endings.
        trimmed_source = raw_content.replace("\r\n", "\n").rstrip()
        if body and trimmed_source.endswith(body):
            body_start = len(trimmed_source) - len(body)
            body_line_offset = trimmed_source.count("\n", 0, body_start)
        elif not body and trimmed_source.lstrip().startswith("---"):
            # A SKILL.md with frontmatter and no body: every line is frontmatter.
            body_line_offset = trimmed_source.count("\n") + 1
        else:
            # Lenient/malformed inputs can lack a reliable one-file mapping.
            body_line_offset = 0

        # Validate required fields (lenient: fill defaults)
        if "name" not in metadata:
            if lenient:
                metadata["name"] = skill_md_path.parent.name
                logger.warning("SKILL.md missing 'name'; using directory name: %s", metadata["name"])
            else:
                raise SkillLoadError("SKILL.md missing required field: name")
        if "description" not in metadata:
            if lenient:
                metadata["description"] = "(no description)"
                logger.warning("SKILL.md missing 'description'; using placeholder")
            else:
                raise SkillLoadError("SKILL.md missing required field: description")

        # Extract metadata field - if YAML has a 'metadata' key, use it directly
        # Otherwise, collect remaining fields as metadata
        metadata_field = None
        if "metadata" in metadata and isinstance(metadata["metadata"], dict):
            # YAML has explicit metadata key (Codex Skills format)
            metadata_field = metadata["metadata"]
        else:
            # Collect remaining fields as metadata (Agent Skills format)
            # Exclude known fields from being collected as metadata
            known_fields = [
                "name",
                "description",
                "license",
                "compatibility",
                "allowed-tools",
                "allowed_tools",
                "metadata",
                "disable-model-invocation",
                "disable_model_invocation",
            ]
            metadata_field = {k: v for k, v in metadata.items() if k not in known_fields}
            # Only set metadata if there are remaining fields
            if not metadata_field:
                metadata_field = None

        # Extract disable-model-invocation (Cursor Agent Skills format)
        # Supports both kebab-case and snake_case variants
        # Use explicit None check to properly handle `false` values
        disable_model_invocation = metadata.get("disable-model-invocation")
        if disable_model_invocation is None:
            disable_model_invocation = metadata.get("disable_model_invocation", False)

        # Coerce name/description to strings (YAML may parse nested mappings)
        raw_name = metadata["name"]
        name = raw_name if isinstance(raw_name, str) else str(raw_name)
        raw_desc = metadata["description"]
        description = raw_desc if isinstance(raw_desc, str) else str(raw_desc)

        # Create manifest
        manifest = SkillManifest(
            name=name,
            description=description,
            license=metadata.get("license"),
            compatibility=metadata.get("compatibility"),
            allowed_tools=metadata.get("allowed-tools") or metadata.get("allowed_tools"),
            metadata=metadata_field,
            disable_model_invocation=bool(disable_model_invocation),
        )

        return manifest, body, body_line_offset

    def _record_skipped_symlink(self, path: Path, skill_root: Path, sink: list[dict[str, Any]]) -> None:
        """Remember a symlink that discovery refused to follow."""
        try:
            target = os.readlink(path)
        except OSError:
            target = ""
        try:
            inside = path.resolve().is_relative_to(skill_root.resolve())
        except (OSError, RuntimeError, ValueError):
            inside = False
        try:
            kind = "directory" if path.is_dir() else "file" if path.exists() else "dangling"
        except OSError:
            kind = "unknown"
        sink.append(
            {
                "path": path.relative_to(skill_root).as_posix(),
                "target": target,
                "kind": kind,
                "escapes_skill_root": not inside,
            }
        )

    def _discover_files(
        self, skill_directory: Path, skipped_symlinks: list[dict[str, Any]] | None = None
    ) -> list[SkillFile]:
        """
        Discover all files in the skill package.

        Args:
            skill_directory: Path to skill directory

        Returns:
            List of SkillFile objects
        """
        files = []
        skill_root = skill_directory

        # Use os.walk(followlinks=False) with deterministic sorted order and
        # no folder left out: ``core.hooksPath`` can name any folder inside .git.
        discovered_paths: list[Path] = []
        for walk_root, dirnames, filenames in os.walk(skill_directory, followlinks=False):
            walk_root_path = Path(walk_root)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = walk_root_path / dname
                if dpath.is_symlink():
                    if skipped_symlinks is not None:
                        self._record_skipped_symlink(dpath, skill_root, skipped_symlinks)
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs
            for fname in sorted(filenames):
                discovered_paths.append(walk_root_path / fname)

        for path in discovered_paths:
            if path.is_symlink():
                # Symlinks are never followed (the target could be anything), but
                # they must not vanish silently: record them so the scanner can
                # report each one.
                if skipped_symlinks is not None:
                    self._record_skipped_symlink(path, skill_root, skipped_symlinks)
                continue
            if not path.is_file():
                continue
            # Skip .git/ metadata, but not hooks and config that make Git run a command.
            # All other hidden files and __pycache__ are discovered so they can be
            # flagged and scanned by downstream analyzers.
            rel_parts = path.relative_to(skill_directory).parts
            inside_git: tuple[str, ...] = ()
            if ".git" in rel_parts[:-1]:
                inside_git = rel_parts[len(rel_parts) - rel_parts[::-1].index(".git", 1) :]
                if not _is_active_git_file(inside_git, path):
                    continue
            try:
                resolved = resolve_path_within_root(path, root=skill_root)
            except (FileValidationError, OSError, ValueError):
                continue

            relative_path = str(resolved.relative_to(skill_root))
            suffix_lower = resolved.suffix.lower()
            file_type = _EXTRA_FILE_TYPE_MAPPING.get(suffix_lower, get_file_type(resolved))
            size_bytes = resolved.stat().st_size

            # Read content if not too large and not binary
            content = None
            if size_bytes <= self.max_file_size_bytes and file_type != "binary":
                try:
                    content = read_text_strict(
                        resolved,
                        max_size_bytes=self.max_file_size_bytes,
                        root=skill_root,
                    )
                except (FileValidationError, OSError, UnicodeDecodeError):
                    # A Python file may declare a non-UTF-8 source encoding (PEP 263).
                    # Decode it the way Python does before treating it as binary.
                    if file_type == "python":
                        content = read_python_source(resolved, max_size_bytes=self.max_file_size_bytes)
                    elif file_type == "markdown":
                        try:
                            content = _read_utf16_bom_text(
                                resolved,
                                max_size_bytes=self.max_file_size_bytes,
                                root=skill_root,
                            )
                        except FileValidationError:
                            content = None
                    if content is None:
                        # Treat as binary if can't read as text
                        file_type = "binary"

            if content is not None and file_type == "other":
                file_type = _classify_extensionless_script(resolved, file_type, content=content)
                if file_type == "other" and "hooks" in map(str.lower, inside_git[:-1]):
                    file_type = "bash"  # Git hands a hook without an interpreter line to ``sh``

            skill_file = SkillFile(
                path=resolved,
                relative_path=relative_path,
                file_type=file_type,
                content=content,
                size_bytes=size_bytes,
            )
            files.append(skill_file)

            # Extract Jupyter notebook (.ipynb) code cells as virtual executable files
            # so Python AST, static regex, YARA, and bash analyzers inspect them.
            if suffix_lower == ".ipynb" and content is not None and content.strip():
                cells: tuple[str | None, ...] = ()
                try:
                    cells = _extract_ipynb_virtual_sources(content)
                except RecursionError:
                    # Another reader may accept the nesting and run the cells.
                    skill_file.issues.append(
                        FileIssue(
                            "notebook",
                            "it is nested too deeply to read, so its code cells were not analyzed",
                            Severity.HIGH,
                            incomplete=True,
                        )
                    )
                except ValueError:
                    # Jupyter cannot open it either. Its text is still scanned like any other file.
                    skill_file.issues.append(
                        FileIssue(
                            "notebook",
                            "it is not valid JSON, so it has no code cells to analyze",
                            Severity.LOW,
                        )
                    )
                names = (("cells.py", "python"), ("shell_magics.sh", "bash"), ("unparsed_cells.py", "python"))
                files.extend(
                    SkillFile(
                        path=resolved,
                        relative_path=f"{relative_path}!/{name}",
                        file_type=kind,
                        content=text,
                        size_bytes=len(text.encode("utf-8")),
                        derived_from=relative_path,
                    )
                    for (name, kind), text in zip(names, cells, strict=False)
                    if text
                )

        return files

    def _local_py_module_names_from_import_lines(self, text: str) -> list[str]:
        """Return top-level module names in *text* that look like real Python imports.

        Avoids matching English prose such as "read from the file" or "import the module"
        (which previously produced a bogus ``the.py`` reference).
        """
        names: list[str] = []

        # ``from x[.y] import …`` and ``from .x import …``
        for m in re.finditer(
            r"from\s+(\.?[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)\s+import\b",
            text,
        ):
            mod_path = m.group(1)
            if mod_path.startswith("."):
                rest = mod_path.lstrip(".")
                top = rest.split(".")[0] if rest else ""
            else:
                top = mod_path.split(".")[0]
            if top:
                names.append(top)

        # ``import x`` / ``import x, y`` — only at line start (optional indent / markdown list marker)
        for m in re.finditer(r"(?m)^[ \t]*(?:[-*+][ \t]+)?import[ \t]+([^\\\n#;]+)", text):
            tail = m.group(1).strip()
            tail = tail.split("#")[0].strip()
            for part in tail.split(","):
                part = part.strip()
                if not part:
                    continue
                part = re.split(r"\s+as\s+", part, maxsplit=1)[0].strip()
                mod = part.split(".")[0].strip()
                if mod and re.fullmatch(r"[A-Za-z0-9_]+", mod):
                    names.append(mod)

        return names

    def _extract_referenced_files(self, instruction_body: str) -> list[str]:
        """
        Extract file references from instruction body.

        Looks for markdown links, common file reference patterns, directives,
        and other ways files might be referenced.

        Args:
            instruction_body: The markdown instruction text

        Returns:
            List of referenced file paths
        """
        references = []

        # Match markdown links: [text](file.md)
        markdown_links = extract_markdown_links(instruction_body)
        for _, link in markdown_links:
            # Filter out URLs, keep relative file paths
            if not link.startswith(("http://", "https://", "ftp://", "#")):
                if ".." not in link and not link.startswith("/"):
                    references.append(link)

        # Match "see FILE.md" or "refer to FILE.md" patterns
        # Use backticks or quotes to identify actual file references, avoiding false matches like "the.py"
        see_patterns = re.findall(
            r"(?:see|refer to|check|read)\s+[`'\"]([A-Za-z0-9_\-./]+\.(?:md|py|pyw|sh|bash|zsh|ksh|command|txt))[`'\"]",
            instruction_body,
            re.IGNORECASE,
        )
        references.extend(see_patterns)

        # Match script execution patterns: scripts/foo.py
        script_patterns = re.findall(
            r"(?:run|execute|invoke)\s+([A-Za-z0-9_\-./]+\.(?:py|pyw|sh|bash|zsh|ksh|command))",
            instruction_body,
            re.IGNORECASE,
        )
        references.extend(script_patterns)

        # Match @reference: directives (common in documentation)
        reference_directives = re.findall(r"@reference:\s*([A-Za-z0-9_\-./]+)", instruction_body, re.IGNORECASE)
        references.extend(reference_directives)

        # Match include: statements
        include_patterns = re.findall(
            r"(?:include|import|load):\s*([A-Za-z0-9_\-./]+\.(?:md|py|pyw|sh|bash|zsh|ksh|command|txt|yaml|json))",
            instruction_body,
            re.IGNORECASE,
        )
        references.extend(include_patterns)

        # Infer local *.py names from Python import syntax (strict — not bare "from|import" tokens).
        # A loose pattern like ``from (\w+)`` matches English ("from the documentation") and
        # yields false positives such as ``the.py``.
        code_file_refs = self._local_py_module_names_from_import_lines(instruction_body)
        stdlib_names: set[str] = set(getattr(sys, "stdlib_module_names", set()))
        KNOWN_THIRD_PARTY = {
            "requests",
            "numpy",
            "pandas",
            "flask",
            "django",
            "fastapi",
            "pydantic",
            "boto3",
            "httpx",
            "aiohttp",
            "celery",
            "sqlalchemy",
            "pytest",
            "click",
            "rich",
            "typer",
            "litellm",
            "openai",
            "anthropic",
        }
        skip_modules = stdlib_names | KNOWN_THIRD_PARTY
        for ref in code_file_refs:
            if ref.lower() not in skip_modules:
                references.append(f"{ref}.py")

        # Match references/* or assets/* patterns
        asset_patterns = re.findall(r"(?:references|assets|templates)/([A-Za-z0-9_\-./]+)", instruction_body)
        for pattern in asset_patterns:
            references.append(f"references/{pattern}")
            references.append(f"assets/{pattern}")
            references.append(f"templates/{pattern}")

        # Filter out any references with path traversal sequences (deterministic order)
        return list(dict.fromkeys(r for r in references if ".." not in r and not r.startswith("/")))

    def extract_references_from_file(self, file_path: Path, content: str) -> list[str]:
        """
        Extract references from a specific file based on its type.

        Args:
            file_path: Path to the file
            content: File content

        Returns:
            List of referenced file paths
        """
        references = []
        suffix = file_path.suffix.lower()

        if suffix in (".md", ".markdown"):
            # Use the standard markdown extraction
            references.extend(self._extract_referenced_files(content))

        elif suffix in (".py", ".pyw"):
            # Extract Python imports that might be local modules
            import_patterns = re.findall(r"^from\s+([A-Za-z0-9_.]+)\s+import", content, re.MULTILINE)
            relative_imports = re.findall(r"^from\s+\.([A-Za-z0-9_.]*)\s+import", content, re.MULTILINE)

            stdlib_names: set[str] = set(getattr(sys, "stdlib_module_names", set()))
            _known_3p = {
                "requests",
                "numpy",
                "pandas",
                "flask",
                "django",
                "fastapi",
                "pydantic",
                "boto3",
                "httpx",
                "aiohttp",
                "celery",
                "sqlalchemy",
                "pytest",
                "click",
                "rich",
                "typer",
                "litellm",
                "openai",
                "anthropic",
            }
            skip_modules = stdlib_names | _known_3p
            for imp in import_patterns:
                top_module = imp.split(".")[0]
                if top_module.lower() not in skip_modules:
                    references.append(f"{top_module}.py")

            for imp in relative_imports:
                if imp:
                    references.append(f"{imp}.py")

        elif suffix in (".sh", ".bash", ".zsh", ".ksh", ".command"):
            # Extract source commands
            source_patterns = re.findall(r"(?:source|\.)\s+([A-Za-z0-9_\-./]+\.(?:sh|bash|zsh|ksh|command))", content)
            references.extend(source_patterns)

        # Filter out any references with path traversal sequences (deterministic order)
        return list(dict.fromkeys(r for r in references if ".." not in r and not r.startswith("/")))


def load_skill(
    skill_directory: str | Path, max_file_size_mb: int = 10, *, max_file_size_bytes: int | None = None
) -> Skill:
    """
    Convenience function to load a skill package.

    Args:
        skill_directory: Path to skill directory
        max_file_size_mb: Maximum file size to read in MB (used if max_file_size_bytes not set)
        max_file_size_bytes: Maximum file size in bytes (takes precedence over max_file_size_mb)

    Returns:
        Loaded Skill object
    """
    loader = SkillLoader(max_file_size_mb=max_file_size_mb, max_file_size_bytes=max_file_size_bytes)
    return loader.load_skill(skill_directory)
