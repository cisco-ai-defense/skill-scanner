#!/usr/bin/env python3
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

"""Generate ``_stdlib_from_import_names.py``: names that ``from M import name`` can always import.

For each trusted standard-library module ``M`` (see ``python_sensitive_file_reads``), the table lists the
public names that exist on CPython 3.11, 3.12, 3.13 and 3.14, on both the oldest and the newest patch
release of each, with and without the optional C extensions (``_ssl``, ``zlib`` and so on), so
``from M import name`` cannot raise ``ImportError`` on any of them. Patch releases do add names (for example
``email.errors.HeaderWriteError`` arrived in a 3.11 security release), so the newest patch alone is not enough.

A name is kept when it is a real attribute of the module (``vars(module)``, so nothing comes from a module
``__getattr__``), public (no leading underscore), not a module, and not the built-in ``open`` object
(``io.open`` and re-exports of it; a module's own function named ``open``, as in ``wave``, ``shelve`` and
``dbm``, is kept, and the scan never trusts an import that binds the name ``open``). Modules that are not
plain Python files, that test the platform, that probe with ``hasattr``/``getattr`` or that star-import at
module level are left out (their names can differ between operating systems); ``CURATED`` adds back the
documented, all-platform API of a few widely used ones, and each curated name is checked against the
measured intersection.

Run from the repository root:

    uv run python scripts/generate_stdlib_from_import_names.py

It starts ``uv run --python X`` for each interpreter in ``VERSIONS``, so all of them must be installable.
3.11.1 is the oldest 3.11 that uv can install; bump the newest patches when new ones ship.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

# Oldest and newest patch release of each supported minor version.
VERSIONS = ("3.11.1", "3.11.18", "3.12.0", "3.12.16", "3.13.0", "3.13.18", "3.14.0", "3.14.10")
OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "skill_scanner"
    / "core"
    / "static_analysis"
    / "_stdlib_from_import_names.py"
)

# Optional extension modules, set to ``None`` in ``sys.modules`` for the second measurement.
OPTIONAL_EXTENSIONS = (
    "_asyncio _bz2 _crypt _ctypes _curses _curses_panel _dbm _decimal _elementtree _gdbm _hashlib _lsprof _lzma "
    "_multiprocessing _posixshmem _sqlite3 _ssl _tkinter _uuid mmap pyexpat readline resource zlib"
).split()

# Documented API without platform notes, for modules the automatic rule leaves out.
CURATED = {
    "pathlib": "Path PurePath PurePosixPath PureWindowsPath PosixPath WindowsPath",
    "datetime": "date datetime time timedelta timezone tzinfo MINYEAR MAXYEAR UTC",
    "time": "time sleep monotonic perf_counter strftime strptime gmtime localtime mktime process_time time_ns ctime asctime",
    "threading": "Thread Lock RLock Event Condition Semaphore BoundedSemaphore Barrier Timer local current_thread "
    "main_thread active_count get_ident excepthook",
    "platform": "system machine node platform release version uname processor architecture python_version "
    "python_implementation",
    "urllib.request": "urlopen Request build_opener install_opener urlretrieve pathname2url url2pathname "
    "HTTPError URLError ProxyHandler HTTPCookieProcessor HTTPBasicAuthHandler",
    "random": "Random SystemRandom random randint choice choices shuffle sample seed uniform randrange gauss getrandbits",
    "logging": "Logger getLogger basicConfig DEBUG INFO WARNING ERROR CRITICAL Handler StreamHandler FileHandler "
    "Formatter LoggerAdapter NullHandler Filter LogRecord",
    "shutil": "copy copy2 copyfile copyfileobj copymode copystat copytree rmtree move which make_archive "
    "unpack_archive disk_usage ignore_patterns Error SameFileError",
    "tempfile": "NamedTemporaryFile TemporaryDirectory TemporaryFile SpooledTemporaryFile mkdtemp mkstemp "
    "gettempdir gettempprefix mktemp",
    "glob": "glob iglob escape",
    "copy": "copy deepcopy",
    "heapq": "heappush heappop heapify heapreplace nlargest nsmallest merge",
    "bisect": "bisect bisect_left bisect_right insort insort_left insort_right",
    "decimal": "Decimal getcontext localcontext ROUND_HALF_UP",
}

# Modules whose whole measured public API has no platform or build dependence (all names are plain Python
# definitions or C functions that every build has); every measured name is kept.
CURATED_ALL = """
cmath collections.abc contextvars csv dataclasses fractions itertools math operator queue secrets statistics
struct traceback types urllib.error urllib.parse uuid warnings zoneinfo
""".split()

# Left out even though the measurement keeps names: the algorithm constructors in ``hashlib`` are missing on
# FIPS-restricted builds, so ``from hashlib import md5`` can raise where ``import hashlib`` does not.
EXCLUDED = {"hashlib"}

CHILD = r"""
import builtins, importlib, io, json, sys, types
mods, blocked, out_path = json.load(open(sys.argv[1])), sys.argv[2] == "blocked", sys.argv[3]
if blocked:
    for name in json.load(open(sys.argv[4])):
        sys.modules[name] = None
result = {}
for name in mods:
    try:
        module = importlib.import_module(name)
    except BaseException:
        result[name] = None
        continue
    values = vars(module)
    result[name] = {
        "file": getattr(module, "__file__", None),
        "names": sorted(
            key for key, value in values.items()
            if not key.startswith("_")
            and not isinstance(value, types.ModuleType)
            and value is not builtins.open
            and value is not io.open
        ),
    }
json.dump(result, open(out_path, "w"))
"""


def _stdlib_modules_to_measure() -> list[str]:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from skill_scanner.core.static_analysis import python_sensitive_file_reads as reads

    top = sorted(name for name in reads._STDLIB_TOP_LEVEL_MODULES if reads._is_trusted_stdlib_module(name))
    return [*top, *sorted(reads._STDLIB_SUBMODULES)]


def _measure(modules: list[str], work: Path) -> dict[str, set[str]]:
    import ast

    (work / "mods.json").write_text(json.dumps(modules))
    (work / "block.json").write_text(json.dumps(OPTIONAL_EXTENSIONS))
    (work / "child.py").write_text(CHILD)
    runs: list[dict[str, dict | None]] = []
    for version in VERSIONS:
        for mode in ("plain", "blocked"):
            out = work / f"{version}-{mode}.json"
            subprocess.run(
                ["uv", "run", "--no-project", "--python", version, "python", "-I", str(work / "child.py"), str(work / "mods.json"),
                 mode, str(out), str(work / "block.json")],
                check=True,
            )  # fmt: skip
            runs.append(json.loads(out.read_text()))
    markers = ("sys.platform", "os.name", "_winapi", "msvcrt", "winreg", "_posixsubprocess", "_posixshmem",
               "sys.implementation", "platform.system", "_overlapped")  # fmt: skip

    def automatic(file: str | None) -> bool:
        if not file or not file.endswith(".py"):
            return False
        source = Path(file).read_text(encoding="utf-8")
        if any(marker in source for marker in markers):
            return False
        stack = list(ast.parse(source).body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
                return False
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"hasattr", "getattr"}
            ):
                return False
            stack.extend(ast.iter_child_nodes(node))
        return True

    table: dict[str, set[str]] = {}
    for module in modules:
        if module in EXCLUDED:
            continue
        if any(run[module] is None for run in runs):
            if module in CURATED or module in CURATED_ALL:
                raise SystemExit(
                    f"curated module {module} fails to import in at least one measured run; review CURATED"
                )
            continue
        common = set.intersection(*(set(run[module]["names"]) for run in runs))
        if all(automatic(run[module]["file"]) for run in runs):
            table[module] = common
        if module in CURATED_ALL:
            table[module] = common
        if module in CURATED:
            wanted = set(CURATED[module].split())
            if not wanted <= common:
                raise SystemExit(f"curated names missing on some interpreter for {module}: {sorted(wanted - common)}")
            table[module] = table.get(module, set()) | wanted
    return {module: names for module, names in table.items() if names}


def main() -> None:
    modules = _stdlib_modules_to_measure()
    with tempfile.TemporaryDirectory() as directory:
        table = _measure(modules, Path(directory))
    lines = [
        "# Copyright 2026 Cisco Systems, Inc. and its affiliates",
        "#",
        '# Licensed under the Apache License, Version 2.0 (the "License");',
        "# you may not use this file except in compliance with the License.",
        "# You may obtain a copy of the License at",
        "#",
        "#     http://www.apache.org/licenses/LICENSE-2.0",
        "#",
        "# Unless required by applicable law or agreed to in writing, software",
        '# distributed under the License is distributed on an "AS IS" BASIS,',
        "# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.",
        "# See the License for the specific language governing permissions and",
        "# limitations under the License.",
        "#",
        "# SPDX-License-Identifier: Apache-2.0",
        "",
        '"""Generated by scripts/generate_stdlib_from_import_names.py; do not edit by hand.',
        "",
        "Public names that ``from M import name`` finds on CPython 3.11 to 3.14, for each trusted stdlib module M.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "STDLIB_FROM_IMPORT_NAMES: dict[str, frozenset[str]] = {",
    ]
    for module in sorted(table):
        body = textwrap.fill(" ".join(sorted(table[module])), 100, initial_indent="", subsequent_indent="")
        lines.append(f"    {module!r}: frozenset(")
        lines.append('        """')
        lines.extend(f"        {row}" for row in body.splitlines())
        lines.append('        """.split()')
        lines.append("    ),")
    lines.append("}")
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    total = sum(len(names) for names in table.values())
    subprocess.run(["uv", "run", "ruff", "format", str(OUTPUT)], check=True)
    print(f"{len(table)} modules, {total} names, {OUTPUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
