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
"""Recognise Python written out in a shell script that only works on data.

``python3 - data.json <<'PY'`` runs the text of the script, which the scanner can read.
The file is its input. Only programs that provably cannot run their input count: each
import is on a short list and no name in the program leads to code execution.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from .shell_commands import split_words

# Modules that cannot run text or start a program, apart from the names below.
_DATA_MODULES = frozenset(
    """__future__ base64 binascii collections csv datetime decimal difflib glob hashlib html io itertools json math
    os os.path pathlib pprint re statistics string struct sys textwrap time unicodedata urllib.parse uuid
    xml.etree.ElementTree zoneinfo""".split()
)
_RUNS_CODE_RE = re.compile(
    r"(?:exec|spawn|posix_spawn|popen|fork|load_|run_)\w*|eval|compile|system|startfile|breakpoint\w*|builtins|chmod|ctypes"
    r"|getattr|setattr|delattr|globals|locals|vars|modules|meta_path|path_hooks|path_importer_cache|subprocess"
    r"|(?:display|except|unraisable)hook|set(?:trace|profile)|__(?!(?:name|file|main|future)__)\w*",
    re.IGNORECASE,
)
_WRITES_TO_RECEIVER = frozenset({"write_bytes", "write_text", "touch"})
_RENAMES = frozenset({"hardlink_to", "link", "rename", "renames", "replace", "symlink", "symlink_to"})
_WRITERS = _WRITES_TO_RECEIVER | _RENAMES | {"FileIO", "open"}
# Hidden files, system folders and code: what is written there can run later without being named again.
_RUNS_LATER_RE = re.compile(
    r"(?:^|/)\.\w|/etc/|/usr/|/bin/|cron|Launch(?:Agents|Daemons)|site-packages"
    r"|\.(?:ba|z)?sh$|\.(?:py[cwz]?|pth|p[lm]|rb|[cm]?js|command|desktop|service|plist|so|dylib)$",
    re.IGNORECASE,
)
_OUTPUT_RE = re.compile(r""">{1,2}\|?\s*(?P<to>&?\s*(?:"[^"]*"|'[^']*'|\\.|[^\s;&|<>"'\\])+)?""")
_PYTHON_RE = re.compile(r"(?:(?:if|then|do|else)\s+)?(?:!\s+)?python3?(?:\.\d+)?\s+(?:-[uBEIsS]+\s+)*+(?P<rest>\S.*)")
_HEREDOC_RE = re.compile(r"(?<!<)<<(?P<tabs>-?)\s*(?P<quote>['\"])(?P<end>[\w.-]+)(?P=quote)")
_MORE_COMMANDS_RE = re.compile(r"[;&|`]|[$<>]\(")
_THEN_RE = re.compile(r"(?<!\s)\s*+;\s*then\s*$")


@dataclass(frozen=True)
class DataProgram:
    """A program that works on data. ``end`` is the last line of the script that belongs to it."""

    modules: frozenset[str]
    end: int


def _program_text(lines: Sequence[str], index: int) -> tuple[str, int] | None:
    """The literal program that line ``index`` hands to Python as its only command, and its last line."""
    line = _THEN_RE.sub("", lines[index].strip())
    call = _PYTHON_RE.fullmatch(line)
    if call is None:
        return None
    rest = call["rest"]
    if rest.startswith("-c"):
        try:
            words = split_words(rest)
        except ValueError:
            return None
        program = words[1] if len(words) > 1 and words[0] == "-c" else ""
        arguments = rest.replace(f"'{program}'", "", 1)
        # In double quotes the shell would put its own values into the program.
        if arguments == rest or _MORE_COMMANDS_RE.search(arguments) or not _prints_to_data(arguments):
            return None
        return program, index
    heredoc = _HEREDOC_RE.search(rest)
    if heredoc is None or rest.count("<<") != 1 or _MORE_COMMANDS_RE.search(rest):
        return None
    if not re.match(r"-(?:\s|<)|<<", rest):
        return None  # It runs a file and reads the text
    if not _prints_to_data(rest[: heredoc.start()] + " " + rest[heredoc.end() :]):
        return None
    for end in range(index + 1, len(lines)):
        candidate = lines[end].rstrip("\r")
        if (candidate.lstrip("\t") if heredoc["tabs"] else candidate) == heredoc["end"]:
            body = lines[index + 1 : end]
            return "\n".join(line.lstrip("\t") if heredoc["tabs"] else line for line in body), end
    return None


def _prints_to_data(words: str) -> bool:
    """Whether a command line sends its output only to named files that cannot run later."""
    for match in _OUTPUT_RE.finditer(words):
        target = (match["to"] or "").strip()
        if re.fullmatch(r"&\s*(?:\d+|-)|/dev/(?:null|stdout|stderr)", target):
            continue
        name = re.sub(r"^&\s*|[\"']", "", target)
        if words.startswith(("'", '"', "\\"), match.end()):
            return False  # A quote that does not end on this line
        if not name or re.search(r"[$`*?{\\]", name) or _RUNS_LATER_RE.search(name):
            return False
    return True


def read_data_program(lines: Sequence[str], index: int) -> DataProgram | None:
    """Return the program that is written out behind a line, or ``None`` if it may run its input."""
    found = _program_text(lines, index)
    if found is None:
        return None
    program, end = found
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(program)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    modules: set[str] = set()
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(node.module or "")
            names = [alias.name for alias in node.names]
            if node.level or "*" in names or (node.module == "sys" and "path" in names):
                return None
        elif isinstance(node, ast.Constant):
            text = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
            if isinstance(text, str) and _RUNS_LATER_RE.search(text):
                return None
        elif isinstance(node, ast.Name):
            names = [node.id]
        elif isinstance(node, ast.Attribute):
            of = node.value.id if isinstance(node.value, ast.Name) else ""
            if node.attr == "path" and of not in {"os", "self", "args"}:
                return None  # ``sys.path``, under whatever name
            names = [] if (of, node.attr) == ("re", "compile") else [node.attr]
        if any(_RUNS_CODE_RE.fullmatch(name) for name in names):
            return None
    return DataProgram(frozenset(modules), end) if modules <= _DATA_MODULES and not _names_files(tree) else None


def _names_files(tree: ast.Module) -> bool:
    """Whether the program may write a file whose name it does not spell out.

    It can be a startup file, or a module that a later program imports. The names of those
    are refused where they are spelled out.
    """
    nodes = list(ast.walk(tree))
    bindings = Counter(node.id for node in nodes if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store))
    values: dict[str, ast.expr] = {}
    called: set[int] = set()
    system = {"io", "os"}
    rebound = set(bindings)  # names that are no longer what the import says
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            values[node.targets[0].id] = node.value
        elif isinstance(node, ast.Call):
            called.add(id(node.func))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            rebound.add(node.name)
        elif isinstance(node, ast.arg):
            rebound.add(node.arg)
        elif isinstance(node, ast.ImportFrom):
            rebound.update(alias.asname or alias.name for alias in node.names if node.module != "pathlib")
            rebound.update(alias.asname for alias in node.names if alias.asname and alias.name != "Path")
        elif isinstance(node, ast.Import):
            system.update(alias.asname for alias in node.names if alias.asname and alias.name in {"io", "os"})

    def is_literal(node: ast.expr | None) -> bool:
        if isinstance(node, ast.Name) and bindings[node.id] == 1:
            node = values.get(node.id)
        if isinstance(node, ast.Call):
            is_path = _last_name(node.func) == "Path" and "Path" not in rebound
            return is_path and all(isinstance(item, ast.Constant) for item in node.args)
        return isinstance(node, ast.Constant)

    for node in nodes:
        if isinstance(node, ast.ImportFrom) and any(alias.name in _WRITERS and alias.asname for alias in node.names):
            return True
        if isinstance(node, (ast.Name, ast.Attribute)) and _last_name(node) in _WRITERS - {"replace"}:
            if id(node) not in called:
                return True  # Called under another name
        if not isinstance(node, ast.Call):
            continue
        name = _last_name(node.func)
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        of_system = receiver is None or _last_name(receiver) in system
        if name in _RENAMES and (of_system or name != "replace" or len(node.args) == 1):
            return True  # ``path.replace(target)``. The ``replace`` of a string takes two arguments
        if name in _WRITES_TO_RECEIVER and not is_literal(receiver):
            return True
        if name in {"FileIO", "open"} and not _only_reads(node, 1 if of_system else 0):
            if not is_literal(receiver if not of_system else node.args[0] if node.args else None):
                return True
    return False


def _only_reads(node: ast.Call, position: int) -> bool:
    modes = [keyword.value for keyword in node.keywords if keyword.arg == "mode"] or node.args[position : position + 1]
    if not modes:
        return True
    mode = modes[0].value if isinstance(modes[0], ast.Constant) else None
    return isinstance(mode, str) and not set("wax+") & set(mode)


def _last_name(node: ast.AST) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
