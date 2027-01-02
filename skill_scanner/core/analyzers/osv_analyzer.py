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

"""OSV dependency vulnerability analyzer.

Checks a skill's exactly resolved dependencies against the free, open
`OSV.dev <https://osv.dev>`_ vulnerability database. Opt-in (like the
VirusTotal analyzer), requires no API key, and fails open on network errors so
it never blocks a scan.

Collected sources:

* **PyPI** -- dependencies pinned to an exact version (``package==1.2.3``) in a
  requirements file, ``pyproject.toml``, ``setup.cfg``, ``setup.py``, a
  ``Pipfile`` or manifest metadata. An open range (``package>=1``) has no single
  version to look up, and that risk is already surfaced by the
  unpinned-dependency static check.
* **npm** -- dependencies declared at an exact version in a ``package.json``.
  A range (``^4.17.0``) names no single release, so the unpinned-dependency
  static check carries that signal instead.  Lockfiles are not read, matching
  how Python dependencies are collected.

Each query carries its own ecosystem, so ecosystems are looked up together.
Queries are deduplicated, chunked and capped to stay proportionate.
"""

from __future__ import annotations

import ast
import configparser
import json
import logging
import math
import re
import time
import tomllib
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import yaml

from ..models import Finding, Severity, ThreatCategory
from .base import BaseAnalyzer
from .dependencies import NPM_ECOSYSTEM, ResolvedDependency
from .npm_manifest import entries_from_package_json, exact_version, is_npm_manifest

if TYPE_CHECKING:
    from ..models import Skill
    from ..scan_policy import ScanPolicy

logger = logging.getLogger(__name__)

# name[extras]==version  (exact pins only; markers/comments stripped beforehand)
_PINNED_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*(?P<version>[A-Za-z0-9][A-Za-z0-9.\-+!]*)\s*$"
)
_PEP723_SCRIPT_BLOCK_RE = re.compile(
    r"(?m)^# /// (?P<type>[a-zA-Z0-9-]+)[ \t]*\r?$\n"
    r"(?P<content>(?:^#(?:[ \t].*)?\r?$\n)*)"
    r"^# ///[ \t]*\r?$"
)
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}
_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_TEXT_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def _cvss3_roundup(value: float) -> float:
    """FIRST.org CVSS v3.1 Roundup function."""
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _cvss3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.0 / v3.1 base score from a standard vector string."""
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        metrics[k] = v
    try:
        av = _CVSS3_AV[metrics["AV"]]
        ac = _CVSS3_AC[metrics["AC"]]
        scope = metrics["S"]
        pr = (_CVSS3_PR_C if scope == "C" else _CVSS3_PR_U)[metrics["PR"]]
        ui = _CVSS3_UI[metrics["UI"]]
        c = _CVSS3_CIA[metrics["C"]]
        i = _CVSS3_CIA[metrics["I"]]
        a = _CVSS3_CIA[metrics["A"]]
    except KeyError:
        return None
    if scope not in ("U", "C"):
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _cvss3_roundup(min(impact + exploitability, 10.0))
    return _cvss3_roundup(min(1.08 * (impact + exploitability), 10.0))


def _severity_from_cvss(score: float) -> Severity:
    """Map a numeric CVSS score (0.0-10.0) to :class:`Severity`."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _cvss_score_from_advisory(vuln: dict[str, Any]) -> float | None:
    """Extract the highest numeric or CVSS v3 score from an OSV advisory dict."""
    scores: list[float] = []
    severity_entries = vuln.get("severity")
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if not isinstance(entry, dict):
                continue
            raw_score = entry.get("score")
            if isinstance(raw_score, (int, float)):
                val = float(raw_score)
                if 0.0 <= val <= 10.0:
                    scores.append(val)
            elif isinstance(raw_score, str):
                text = raw_score.strip()
                if text.startswith(("CVSS:3.0/", "CVSS:3.1/")):
                    computed = _cvss3_base_score(text)
                    if computed is not None:
                        scores.append(computed)
                else:
                    try:
                        val = float(text)
                    except ValueError:
                        val = -1.0
                    if 0.0 <= val <= 10.0:
                        scores.append(val)
    return max(scores) if scores else None


def _severity_from_vulns(vulns: list[dict[str, Any]]) -> tuple[Severity, float | None]:
    """Derive the aggregate severity and highest CVSS score across OSV advisories.

    Defaults to ``Severity.HIGH`` when advisories carry neither CVSS scores nor
    textual severity metadata (preserving existing fail-safe defaults).
    """
    max_score: float | None = None
    best_severity: Severity | None = None

    for vuln in vulns:
        score = _cvss_score_from_advisory(vuln)
        if score is not None:
            if max_score is None or score > max_score:
                max_score = score
            sev = _severity_from_cvss(score)
            if best_severity is None or _SEVERITY_RANK[sev] > _SEVERITY_RANK[best_severity]:
                best_severity = sev
            continue

        db_spec = vuln.get("database_specific")
        if isinstance(db_spec, dict):
            raw_sev = db_spec.get("severity")
            if isinstance(raw_sev, str):
                mapped = _TEXT_SEVERITY_MAP.get(raw_sev.strip().upper())
                if mapped is not None and (
                    best_severity is None or _SEVERITY_RANK[mapped] > _SEVERITY_RANK[best_severity]
                ):
                    best_severity = mapped

    return (best_severity if best_severity is not None else Severity.HIGH), max_score


def _iter_requirements_logical_lines(content: str) -> list[tuple[int, str]]:
    """Join pip-compile backslash line continuations while preserving start line numbers."""
    logical: list[tuple[int, str]] = []
    buffer_parts: list[str] = []
    start_line: int | None = None

    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        stripped_right = raw_line.rstrip()
        continued = stripped_right.endswith("\\") and not stripped_right.lstrip().startswith("#")
        piece = stripped_right[:-1] if continued else raw_line
        if start_line is None:
            start_line = line_number
        buffer_parts.append(piece)
        if not continued:
            logical.append((start_line, " ".join(buffer_parts)))
            buffer_parts = []
            start_line = None

    if buffer_parts and start_line is not None:
        logical.append((start_line, " ".join(buffer_parts)))
    return logical


def _strip_jsonc(content: str) -> str:
    """Strip ``//`` comments and trailing commas from JSONC (e.g. ``bun.lock``)."""
    out: list[str] = []
    i = 0
    n = len(content)
    in_string = False
    while i < n:
        ch = content[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(content[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and content[i + 1] == "/":
            while i < n and content[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and content[i + 1] == "*":
            end = content.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    # Remove trailing commas before closing brackets/braces outside strings.
    result: list[str] = []
    in_string = False
    i = 0
    m = len(no_comments)
    while i < m:
        ch = no_comments[i]
        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < m:
                result.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            result.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in " \t\r\n":
                j += 1
            if j < m and no_comments[j] in "}]":
                i += 1
                continue
        result.append(ch)
        i += 1
    return "".join(result)


def _is_vendored_node_modules(rel_path: str) -> bool:
    return "node_modules" in Path(rel_path).parts


def _entries_from_pep723_script(path: str, content: str) -> list[tuple[str, int | None, str]]:
    """Extract PEP 723 inline ``# /// script`` metadata dependencies from a Python file."""
    entries: list[tuple[str, int | None, str]] = []
    for match in _PEP723_SCRIPT_BLOCK_RE.finditer(content):
        if match.group("type") != "script":
            continue
        raw_block = match.group("content")
        toml_lines = []
        for line in raw_block.splitlines():
            if line.startswith("# "):
                toml_lines.append(line[2:])
            elif line.startswith("#"):
                toml_lines.append(line[1:])
        data = _safe_toml("\n".join(toml_lines))
        if not isinstance(data, dict):
            continue
        deps = data.get("dependencies")
        if isinstance(deps, list):
            for dep in deps:
                if isinstance(dep, str):
                    entries.append((path, _first_line_containing(content, dep), dep))
    return entries


def _deps_from_uv_or_poetry_lock(path: str, content: str, ecosystem: str) -> list[ResolvedDependency]:
    """Parse ``uv.lock`` and ``poetry.lock`` TOML ``[[package]]`` entries."""
    data = _safe_toml(content)
    if not isinstance(data, dict):
        return []
    packages = data.get("package")
    if not isinstance(packages, list):
        return []
    deps: list[ResolvedDependency] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not name.strip() or not version.strip():
            continue
        source = pkg.get("source")
        if isinstance(source, dict):
            if any(k in source for k in ("virtual", "editable", "directory", "path")):
                continue
            if source.get("type") in {"directory", "file"}:
                continue
        groups = pkg.get("groups")
        is_dev = pkg.get("category") == "dev" or (isinstance(groups, list) and "dev" in groups and "main" not in groups)
        deps.append(
            ResolvedDependency(
                ecosystem=ecosystem,
                name=name.strip(),
                version=version.strip(),
                source=path,
                line_number=_first_line_containing(content, f'name = "{name}"'),
                dev=is_dev,
            )
        )
    return deps


def _deps_from_pipfile_lock(path: str, content: str, ecosystem: str) -> list[ResolvedDependency]:
    """Parse ``Pipfile.lock`` JSON ``default`` and ``develop`` sections."""
    try:
        data = json.loads(content)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    deps: list[ResolvedDependency] = []
    for section, is_dev in (("default", False), ("develop", True)):
        packages = data.get(section)
        if not isinstance(packages, dict):
            continue
        for name, meta in packages.items():
            if not isinstance(name, str) or not isinstance(meta, dict):
                continue
            raw_ver = meta.get("version")
            if not isinstance(raw_ver, str):
                continue
            cleaned = raw_ver.strip()
            if cleaned.startswith("==="):
                version = cleaned[3:].strip()
            elif cleaned.startswith("=="):
                version = cleaned[2:].strip()
            else:
                continue
            if version:
                deps.append(
                    ResolvedDependency(
                        ecosystem=ecosystem,
                        name=name.strip(),
                        version=version,
                        source=path,
                        line_number=_first_line_containing(content, f'"{name}"'),
                        dev=is_dev,
                    )
                )
    return deps


def _deps_from_package_lock_json(path: str, content: str) -> list[ResolvedDependency]:
    """Parse npm ``package-lock.json`` (lockfileVersion 1, 2, and 3)."""
    if _is_vendored_node_modules(path):
        return []
    try:
        data = json.loads(content)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []

    deps: list[ResolvedDependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict) or meta.get("link") is True:
                continue
            raw_version = meta.get("version")
            if not isinstance(raw_version, str):
                continue
            version = exact_version(raw_version)
            if version is None:
                continue
            raw_name = meta.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                name = raw_name.strip()
            elif "node_modules/" in pkg_path:
                name = pkg_path.rsplit("node_modules/", 1)[-1].strip("/")
            else:
                continue
            if not name:
                continue
            deps.append(
                ResolvedDependency(
                    ecosystem=NPM_ECOSYSTEM,
                    name=name,
                    version=version,
                    source=path,
                    line_number=_first_line_containing(content, f'"{pkg_path}"'),
                    dev=bool(meta.get("dev")),
                )
            )
        return deps

    def _walk_v1(node: Any) -> None:
        if not isinstance(node, dict):
            return
        for name, meta in node.items():
            if not isinstance(name, str) or not isinstance(meta, dict):
                continue
            raw_version = meta.get("version")
            if isinstance(raw_version, str):
                version = exact_version(raw_version)
                if version is not None:
                    deps.append(
                        ResolvedDependency(
                            ecosystem=NPM_ECOSYSTEM,
                            name=name,
                            version=version,
                            source=path,
                            line_number=_first_line_containing(content, f'"{name}"'),
                            dev=bool(meta.get("dev")),
                        )
                    )
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                _walk_v1(nested)

    _walk_v1(data.get("dependencies"))
    return deps


def _split_npm_name_version(spec: str) -> tuple[str, str] | None:
    """Split ``[@scope/]name@version`` or ``/[@scope/]name/version`` into ``(name, version)``."""
    cleaned = spec.strip().lstrip("/")
    if not cleaned:
        return None
    # Drop peer-dependency suffix like ``(react@18.2.0)`` or ``_react@18.2.0``
    if "(" in cleaned:
        cleaned = cleaned.split("(", 1)[0]
    if "@" in cleaned[1:]:
        idx = cleaned.rfind("@")
        name = cleaned[:idx].strip()
        ver_part = cleaned[idx + 1 :].split("_", 1)[0].strip()
    elif "/" in cleaned:
        parts = cleaned.split("/")
        if cleaned.startswith("@") and len(parts) >= 3:
            name = f"{parts[0]}/{parts[1]}"
            ver_part = parts[2].split("_", 1)[0].strip()
        elif not cleaned.startswith("@") and len(parts) >= 2:
            name = parts[0]
            ver_part = parts[1].split("_", 1)[0].strip()
        else:
            return None
    else:
        return None
    version = exact_version(ver_part)
    if not name or version is None:
        return None
    return name, version


def _deps_from_pnpm_lock_yaml(path: str, content: str) -> list[ResolvedDependency]:
    """Parse ``pnpm-lock.yaml`` (v5, v6, and v9 formats)."""
    if _is_vendored_node_modules(path):
        return []
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError:
        return []
    if not isinstance(data, dict):
        return []

    deps: list[ResolvedDependency] = []
    for section_name in ("packages", "snapshots"):
        section = data.get(section_name)
        if not isinstance(section, dict):
            continue
        for key, meta in section.items():
            if not isinstance(key, str):
                continue
            parsed = _split_npm_name_version(key)
            if parsed is None:
                continue
            name, version = parsed
            is_dev = isinstance(meta, dict) and bool(meta.get("dev"))
            deps.append(
                ResolvedDependency(
                    ecosystem=NPM_ECOSYSTEM,
                    name=name,
                    version=version,
                    source=path,
                    line_number=_first_line_containing(content, name),
                    dev=is_dev,
                )
            )
    return deps


def _yarn_package_name_from_selector(selector: str) -> str | None:
    """Extract the npm package name from a yarn.lock selector header."""
    first = selector.split(",", 1)[0].strip().strip('"').strip("'").rstrip(":")
    if not first:
        return None
    for marker in ("@npm:", "@patch:", "@yarnpkg:", "@workspace:"):
        if marker in first:
            if marker == "@workspace:":
                return None
            return first.split(marker, 1)[0].strip() or None
    if "@" in first[1:]:
        return first[: first.rfind("@")].strip() or None
    return None


def _deps_from_yarn_lock(path: str, content: str) -> list[ResolvedDependency]:
    """Parse ``yarn.lock`` (both classic v1 and Berry v2+ YAML formats)."""
    if _is_vendored_node_modules(path):
        return []
    deps: list[ResolvedDependency] = []
    if "__metadata:" in content:
        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError:
            data = None
        if isinstance(data, dict):
            for key, meta in data.items():
                if key == "__metadata" or not isinstance(key, str) or not isinstance(meta, dict):
                    continue
                name = _yarn_package_name_from_selector(key)
                raw_ver = meta.get("version")
                if not name or not isinstance(raw_ver, str):
                    continue
                version = exact_version(raw_ver)
                if version is not None:
                    deps.append(
                        ResolvedDependency(
                            ecosystem=NPM_ECOSYSTEM,
                            name=name,
                            version=version,
                            source=path,
                            line_number=_first_line_containing(content, name),
                        )
                    )
            return deps

    # Classic yarn.lock v1 format
    current_name: str | None = None
    current_line: int | None = None
    version_re = re.compile(r'^\s+version\s+"?([^"\s]+)"?\s*$')
    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace() and stripped.endswith(":"):
            current_name = _yarn_package_name_from_selector(stripped)
            current_line = line_number
            continue
        if current_name is not None:
            match = version_re.match(line)
            if match:
                version = exact_version(match.group(1))
                if version is not None:
                    deps.append(
                        ResolvedDependency(
                            ecosystem=NPM_ECOSYSTEM,
                            name=current_name,
                            version=version,
                            source=path,
                            line_number=current_line,
                        )
                    )
                current_name = None
    return deps


def _deps_from_bun_lock(path: str, content: str) -> list[ResolvedDependency]:
    """Parse Bun text lockfile ``bun.lock`` (JSONC with trailing commas)."""
    if _is_vendored_node_modules(path):
        return []
    try:
        data = json.loads(_strip_jsonc(content))
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return []
    deps: list[ResolvedDependency] = []
    for entry in packages.values():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        parsed = _split_npm_name_version(entry[0])
        if parsed is None:
            continue
        name, version = parsed
        deps.append(
            ResolvedDependency(
                ecosystem=NPM_ECOSYSTEM,
                name=name,
                version=version,
                source=path,
                line_number=_first_line_containing(content, entry[0]),
            )
        )
    return deps


def _first_line_containing(content: str, needle: str) -> int | None:
    """Best-effort 1-based line number of the first line containing ``needle``."""
    if not needle:
        return None
    for index, line in enumerate(content.splitlines(), start=1):
        if needle in line:
            return index
    return None


def _safe_toml(content: str) -> dict | None:
    """Parse TOML, returning ``None`` when content is malformed."""
    try:
        return tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return None


def _entries_from_pyproject(path: str, content: str) -> list[tuple[str, int | None, str]]:
    """PEP 621 ``[project]`` dependencies/optional-dependencies and PEP 735 ``[dependency-groups]``."""
    data = _safe_toml(content)
    if not isinstance(data, dict):
        return []
    specs: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            specs.extend(str(dep) for dep in deps if isinstance(dep, str))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    specs.extend(str(dep) for dep in group if isinstance(dep, str))
    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group in dep_groups.values():
            if isinstance(group, list):
                specs.extend(dep for dep in group if isinstance(dep, str))
    return [(path, _first_line_containing(content, spec), spec) for spec in specs]


def _entries_from_setup_cfg(path: str, content: str) -> list[tuple[str, int | None, str]]:
    """``[options] install_requires`` and ``[options.extras_require]``."""
    parser = configparser.ConfigParser()
    try:
        parser.read_string(content)
    except configparser.Error:
        return []
    blocks: list[str] = []
    if parser.has_option("options", "install_requires"):
        blocks.append(parser.get("options", "install_requires"))
    if parser.has_section("options.extras_require"):
        blocks.extend(value for _, value in parser.items("options.extras_require"))

    entries: list[tuple[str, int | None, str]] = []
    for block in blocks:
        for piece in block.replace(",", "\n").splitlines():
            spec = piece.strip()
            if spec:
                entries.append((path, _first_line_containing(content, spec), spec))
    return entries


def _entries_from_setup_py(path: str, content: str) -> list[tuple[str, int | None, str]]:
    """String literals inside ``install_requires=[...]`` in setup.py."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return []
    entries: list[tuple[str, int | None, str]] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.keyword) and node.arg == "install_requires"):
            continue
        for literal in ast.walk(node.value):
            if isinstance(literal, ast.Constant) and isinstance(literal.value, str):
                entries.append((path, getattr(literal, "lineno", None), literal.value))
    return entries


def _pipfile_requirement(name: str, spec: Any) -> str | None:
    """Convert a Pipfile entry into a requirement string, or None to skip."""
    if isinstance(spec, str):
        version = spec.strip()
        return name if version in ("", "*") else f"{name}{version}"
    if isinstance(spec, dict):
        # git/path/url references are pinned to a specific artifact.
        if any(key in spec for key in ("git", "path", "file", "url")):
            return None
        version = str(spec.get("version", "")).strip()
        return name if version in ("", "*") else f"{name}{version}"
    return None


def _vulns_per_dependency(payload: object, count: int) -> list[list[dict] | None]:
    """Extract one advisory list per queried dependency from an OSV response.

    ``None`` stands for a dependency that the response does not answer for.

    The response comes from an external service, so its shape is validated rather
    than trusted: a malformed body raises ``ValueError``, which the caller
    treats as a failed chunk.
    """
    if not isinstance(payload, dict):
        raise ValueError("OSV response body is not a JSON object")
    results = payload.get("results", [])
    if not isinstance(results, list):
        raise ValueError("OSV response 'results' is not a list")

    extracted: list[list[dict] | None] = []
    for index in range(count):
        entry = results[index] if index < len(results) else None
        if not isinstance(entry, dict):
            extracted.append(None)
            continue
        vulns = entry.get("vulns")
        extracted.append([v for v in vulns if isinstance(v, dict)] if isinstance(vulns, list) else [])
    return extracted


def _positive_bound(value: object, default: int, name: str) -> int:
    """Return ``value`` when it is a positive integer, else the default for ``None``.

    A silently accepted zero or negative bound is worse than an error: a negative
    chunk size yields no query chunks at all, and a negative cap truncates from
    the wrong end.
    """
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _coordinates(dependency: ResolvedDependency) -> str:
    """Render a dependency the way its ecosystem writes it."""
    separator = "@" if dependency.ecosystem == NPM_ECOSYSTEM else "=="
    return f"{dependency.name}{separator}{dependency.version}"


def _entries_from_pipfile(path: str, content: str) -> list[tuple[str, int | None, str]]:
    """``[packages]`` and ``[dev-packages]`` sections of a Pipfile (TOML)."""
    data = _safe_toml(content)
    if not isinstance(data, dict):
        return []
    entries: list[tuple[str, int | None, str]] = []
    for section in ("packages", "dev-packages"):
        packages = data.get(section)
        if not isinstance(packages, dict):
            continue
        for name, spec in packages.items():
            requirement = _pipfile_requirement(name, spec)
            if requirement is not None:
                entries.append((path, _first_line_containing(content, name), requirement))
    return entries


class OSVAnalyzer(BaseAnalyzer):
    """Query resolved dependencies against the OSV.dev vulnerability database."""

    QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"

    #: Queries per ``querybatch`` request, kept inside OSV's pagination threshold.
    QUERY_CHUNK_SIZE = 200

    #: Lookups per skill; a scan should not become a full dependency audit.
    MAX_DEPENDENCIES = 1000

    def __init__(
        self,
        enabled: bool = True,
        ecosystem: str = "PyPI",
        timeout: float = 10.0,
        policy: ScanPolicy | None = None,
        chunk_size: int | None = None,
        max_dependencies: int | None = None,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.05,
    ):
        super().__init__("osv_analyzer", policy=policy)
        self.enabled = enabled
        self.ecosystem = ecosystem
        self.timeout = timeout
        self.chunk_size = _positive_bound(chunk_size, self.QUERY_CHUNK_SIZE, "chunk_size")
        self.max_dependencies = _positive_bound(max_dependencies, self.MAX_DEPENDENCIES, "max_dependencies")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise ValueError(f"max_retries must be a non-negative integer, got {max_retries!r}")
        self.max_retries = max_retries
        self.retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))
        self.last_error: str | None = None
        self._cache: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        self._client = httpx.Client(timeout=timeout)

    def analyze(self, skill: Skill) -> list[Finding]:
        self.last_error = None
        if not self.enabled:
            return []

        dependencies = self._collect_pinned_dependencies(skill)
        if not dependencies:
            return []

        vuln_lists = self._query_osv(dependencies)

        findings: list[Finding] = []
        for dependency, vulns in zip(dependencies, vuln_lists, strict=False):
            if not vulns:
                continue
            findings.append(self._create_finding(dependency, vulns))
        return findings

    def _collect_pinned_dependencies(self, skill: Skill) -> list[ResolvedDependency]:
        """Return every dependency resolved to an exact version.

        PyPI sources: ``requirements*.txt`` (including pip-compile ``\\`` continuations),
        ``pyproject.toml`` (PEP 621 & PEP 735 ``[dependency-groups]``), ``setup.cfg``,
        ``setup.py``, ``Pipfile``, ``Pipfile.lock``, ``uv.lock``, ``poetry.lock``,
        PEP 723 inline ``# /// script`` blocks in Python files, and manifest metadata.
        npm sources: ``package.json``, ``package-lock.json``, ``pnpm-lock.yaml``,
        ``yarn.lock``, and ``bun.lock``.

        One release is often declared twice, so results are deduplicated on
        ecosystem, name and version.
        """
        collected: list[ResolvedDependency] = []
        for source, line_number, raw in self._iter_requirement_strings(skill):
            parsed = self._parse_pinned(raw)
            if parsed is not None:
                collected.append(ResolvedDependency(self.ecosystem, parsed[0], parsed[1], source, line_number))
        collected.extend(self._iter_python_lockfile_dependencies(skill))
        collected.extend(self._iter_npm_dependencies(skill))

        seen: set[tuple[str, str, str]] = set()
        deduplicated: list[ResolvedDependency] = []
        for dependency in collected:
            key = (dependency.ecosystem, dependency.name, dependency.version)
            if key in seen:
                continue
            seen.add(key)
            deduplicated.append(dependency)

        if len(deduplicated) > self.max_dependencies:
            logger.warning(
                "Skill declares %d resolved dependencies; querying the first %d",
                len(deduplicated),
                self.max_dependencies,
            )
            del deduplicated[self.max_dependencies :]
        return deduplicated

    def _iter_python_lockfile_dependencies(self, skill: Skill) -> list[ResolvedDependency]:
        """Resolved Python dependencies from ``uv.lock``, ``poetry.lock``, and ``Pipfile.lock``."""
        collected: list[ResolvedDependency] = []
        for skill_file in skill.files:
            file_name = Path(skill_file.relative_path).name.lower()
            path = skill_file.relative_path
            if file_name in ("uv.lock", "poetry.lock"):
                collected.extend(_deps_from_uv_or_poetry_lock(path, skill_file.read_content(), self.ecosystem))
            elif file_name == "pipfile.lock":
                collected.extend(_deps_from_pipfile_lock(path, skill_file.read_content(), self.ecosystem))
        return collected

    @staticmethod
    def _iter_npm_dependencies(skill: Skill) -> list[ResolvedDependency]:
        """Exactly pinned npm dependencies from manifests and lockfiles in the skill."""
        collected: list[ResolvedDependency] = []
        for skill_file in skill.files:
            path = skill_file.relative_path
            file_name = Path(path).name.lower()
            if is_npm_manifest(path):
                for entry in entries_from_package_json(path, skill_file.read_content()):
                    version = exact_version(entry.spec)
                    if version is None:
                        continue
                    collected.append(
                        ResolvedDependency(
                            ecosystem=NPM_ECOSYSTEM,
                            name=entry.name,
                            version=version,
                            source=entry.source,
                            line_number=entry.line_number,
                            dev=entry.dev,
                        )
                    )
            elif file_name == "package-lock.json":
                collected.extend(_deps_from_package_lock_json(path, skill_file.read_content()))
            elif file_name == "pnpm-lock.yaml":
                collected.extend(_deps_from_pnpm_lock_yaml(path, skill_file.read_content()))
            elif file_name == "yarn.lock":
                collected.extend(_deps_from_yarn_lock(path, skill_file.read_content()))
            elif file_name == "bun.lock":
                collected.extend(_deps_from_bun_lock(path, skill_file.read_content()))
        return collected

    @staticmethod
    def _iter_requirement_strings(skill: Skill) -> list[tuple[str, int | None, str]]:
        """Gather ``(source_path, line_number, requirement_string)`` from every
        dependency-declaring file in the skill plus manifest metadata."""
        entries: list[tuple[str, int | None, str]] = []
        for skill_file in skill.files:
            file_name = Path(skill_file.relative_path).name.lower()
            path = skill_file.relative_path
            if file_name.startswith("requirements") and file_name.endswith(".txt"):
                for line_number, raw in _iter_requirements_logical_lines(skill_file.read_content()):
                    entries.append((path, line_number, raw))
            elif file_name == "pyproject.toml":
                entries.extend(_entries_from_pyproject(path, skill_file.read_content()))
            elif file_name == "setup.cfg":
                entries.extend(_entries_from_setup_cfg(path, skill_file.read_content()))
            elif file_name == "setup.py":
                entries.extend(_entries_from_setup_py(path, skill_file.read_content()))
            elif file_name == "pipfile":
                entries.extend(_entries_from_pipfile(path, skill_file.read_content()))
            elif skill_file.file_type == "python" or file_name.endswith((".py", ".pyw")):
                content = skill_file.read_content()
                if "# /// script" in content:
                    entries.extend(_entries_from_pep723_script(path, content))

        metadata = skill.manifest.metadata
        if isinstance(metadata, dict):
            declared = metadata.get("dependencies")
            if isinstance(declared, list):
                for declared_dep in declared:
                    # Manifest metadata is sourced from the package's
                    # instruction file.  Findings and CEL facts use stable,
                    # package-relative paths rather than absolute host paths.
                    entries.append(("SKILL.md", None, str(declared_dep)))
        return entries

    @staticmethod
    def _parse_pinned(raw: str) -> tuple[str, str] | None:
        """Extract ``(name, version)`` from an exactly pinned requirement line."""
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            return None
        line = line.split(";", 1)[0].strip()
        # Drop trailing pip hash options that may share the line.
        line = line.split("--hash", 1)[0].strip()
        match = _PINNED_RE.match(line)
        if not match:
            return None
        return match.group("name"), match.group("version")

    def _query_osv(self, dependencies: list[ResolvedDependency]) -> list[list[dict] | None]:
        """Query in chunks with in-memory caching, returning one vulnerability list per dependency.

        Chunks fail independently, so a transient error costs that chunk's
        coverage and keeps the other findings. ``last_error`` records it: the
        scan is incomplete, not clean. Unanswered dependencies are never cached.
        """
        uncached: list[ResolvedDependency] = []
        uncached_keys: set[tuple[str, str, str]] = set()
        for dep in dependencies:
            key = (dep.ecosystem, dep.name, dep.version)
            if key not in self._cache and key not in uncached_keys:
                uncached.append(dep)
                uncached_keys.add(key)

        for start in range(0, len(uncached), self.chunk_size):
            chunk = uncached[start : start + self.chunk_size]
            try:
                batch_results = self._query_osv_batch(chunk)
                for dep, vulns in zip(chunk, batch_results, strict=False):
                    if vulns is not None:
                        self._cache[(dep.ecosystem, dep.name, dep.version)] = vulns
            except (httpx.HTTPError, ValueError) as exc:
                self.last_error = str(exc)
                logger.warning("OSV query failed for %d dependencies, skipping them: %s", len(chunk), exc)

        vuln_lists: list[list[dict] | None] = [
            self._cache.get((dep.ecosystem, dep.name, dep.version)) for dep in dependencies
        ]
        if unchecked := vuln_lists.count(None):
            self.last_error = f"OSV did not answer for {unchecked} of {len(dependencies)} dependencies"
        return vuln_lists

    def _query_osv_batch(self, dependencies: list[ResolvedDependency]) -> list[list[dict] | None]:
        """Query OSV querybatch with bounded retries on transient 5xx/429/timeout errors."""
        if not dependencies:
            return []
        payload = {
            "queries": [
                {
                    "package": {"ecosystem": dependency.ecosystem, "name": dependency.name},
                    "version": dependency.version,
                }
                for dependency in dependencies
            ]
        }
        for attempt in range(self.max_retries + 1):
            try:
                response = self._client.post(self.QUERYBATCH_URL, json=payload)
                status_code = getattr(response, "status_code", 200)
                if status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    if self.retry_backoff_seconds > 0:
                        time.sleep(self.retry_backoff_seconds * (2**attempt))
                    continue
                response.raise_for_status()
                return _vulns_per_dependency(response.json(), len(dependencies))
            except httpx.TimeoutException:
                if attempt < self.max_retries:
                    if self.retry_backoff_seconds > 0:
                        time.sleep(self.retry_backoff_seconds * (2**attempt))
                    continue
                raise
            except httpx.HTTPStatusError as exc:
                resp = getattr(exc, "response", None)
                code = getattr(resp, "status_code", None)
                if code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    if self.retry_backoff_seconds > 0:
                        time.sleep(self.retry_backoff_seconds * (2**attempt))
                    continue
                raise
        return [[] for _ in dependencies]  # pragma: no cover

    def _create_finding(self, dependency: ResolvedDependency, vulns: list[dict]) -> Finding:
        vuln_ids = [vuln_id for v in vulns if isinstance((vuln_id := v.get("id")), str) and vuln_id]
        references = [f"https://osv.dev/vulnerability/{vuln_id}" for vuln_id in vuln_ids]
        ids_display = ", ".join(vuln_ids) if vuln_ids else "unknown"
        coordinates = _coordinates(dependency)
        severity, cvss_score = _severity_from_vulns(vulns)
        metadata: dict[str, Any] = {
            "package": dependency.name,
            "version": dependency.version,
            "ecosystem": dependency.ecosystem,
            "dev": dependency.dev,
            "vulnerability_ids": vuln_ids,
            "references": references,
            "semantic_facts": {
                "evidence_kind": "dependency_advisory",
                "context_kind": "manifest" if dependency.source == "SKILL.md" else "dependency_file",
                "evidence_value_class": "known_vulnerable_dependency",
                "evidence_count": len(vuln_ids),
                "signal_kind": "known_vulnerability",
                "signals": [],
            },
        }
        if cvss_score is not None:
            metadata["cvss_score"] = cvss_score
        return Finding(
            # One name and version can exist on both PyPI and npm, unrelated.
            id=f"OSV_{dependency.ecosystem}_{dependency.name}_{dependency.version}",
            rule_id="SUPPLY_CHAIN_KNOWN_VULNERABILITY",
            category=ThreatCategory.SUPPLY_CHAIN_ATTACK,
            severity=severity,
            title=f"Known vulnerability in dependency {coordinates}",
            description=(
                f"Dependency '{coordinates}' has {len(vuln_ids)} known "
                f"vulnerability advisory(ies) in the OSV database: {ids_display}."
            ),
            file_path=dependency.source,
            line_number=dependency.line_number,
            snippet=coordinates,
            remediation="Upgrade to a patched version listed in the referenced OSV advisories.",
            analyzer="osv",
            metadata=metadata,
        )
