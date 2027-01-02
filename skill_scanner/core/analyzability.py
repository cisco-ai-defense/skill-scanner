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
Fail-closed analyzability scoring.

Quantifies what percentage of a skill's content the scanner could actually
inspect. Files that resist analysis (encrypted, obfuscated, compiled bytecode
without source, unknown binary formats) lower the score.

Score = (analyzed_weight / total_weight) * 100

A low score doesn't mean the skill is malicious, but it means we can't
confidently say it's safe.
"""

from __future__ import annotations

import codecs
import io
import math
import re
import tarfile
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

from .models import Skill, SkillFile

if TYPE_CHECKING:
    from .scan_policy import ScanPolicy


@dataclass
class FileAnalyzability:
    """Analyzability assessment for a single file."""

    relative_path: str
    file_type: str
    size_bytes: int
    is_analyzable: bool
    analysis_methods: list[str] = field(default_factory=list)
    skip_reason: str | None = None
    weight: float = 1.0  # Larger/more important files have higher weight


@dataclass
class AnalyzabilityReport:
    """Overall analyzability assessment for a skill."""

    score: float = 100.0  # 0-100
    total_files: int = 0
    analyzed_files: int = 0
    unanalyzable_files: int = 0
    total_weight: float = 0.0
    analyzed_weight: float = 0.0
    file_details: list[FileAnalyzability] = field(default_factory=list)
    risk_level: str = "LOW"  # LOW, MEDIUM, HIGH based on score

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "score": round(self.score, 1),
            "total_files": self.total_files,
            "analyzed_files": self.analyzed_files,
            "unanalyzable_files": self.unanalyzable_files,
            "risk_level": self.risk_level,
            "unanalyzable_file_list": [
                {"path": fd.relative_path, "reason": fd.skip_reason} for fd in self.file_details if not fd.is_analyzable
            ],
        }


# File types we can fully analyze. Must stay in sync with the file_type values
# emitted by utils.file_utils.get_file_type -- JavaScript/TypeScript get their
# own static rule sets (see analyzers/static.py) and are read by the LLM
# analyzer, so they are fully inspectable, not opaque.
_ANALYZABLE_TYPES = {"python", "bash", "javascript", "typescript", "markdown", "other"}

# Extensions that are inert (viewable but no executable concern)
_INERT_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".webp",
    ".ico",
    ".tiff",
    ".tif",
    ".svg",
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".eot",
    ".db",
    ".sqlite",
    ".sqlite3",
}

# Text-format entries above are inert only while their content really is that
# format: `.svg` is XML text, so an opaque payload renamed to `.svg` must stay
# unanalyzable instead of being trusted by its extension alone.
_SQLITE_EXTENSIONS = frozenset({".db", ".sqlite", ".sqlite3"})
_CONTENT_VALIDATED_INERT_EXTENSIONS = {".svg", *_SQLITE_EXTENSIONS}


# Only this much of a content-validated file is read, so a huge file cannot
# slow the scan down or use a lot of memory. The second size is only read when
# the first one ends before the root element, after a long comment or doctype.
_CONTENT_CHECK_PREFIX_BYTES = (4096, 65536)


# The element can carry a namespace prefix: ``<s:svg xmlns:s="http://www.w3.org/2000/svg">``.
_SVG_ELEMENT = re.compile(r"<(?:[a-z_][\w.-]*:)?svg", re.IGNORECASE)


def _read_text_prefix(sf: SkillFile, size: int) -> str:
    """Decode the start of a file, honouring a UTF-8 or UTF-16 byte order mark."""
    # read_content() leaves "" for text it could not decode as UTF-8 (UTF-16 included),
    # so only non-empty loaded content is trusted; otherwise read the bytes again.
    if sf.content:
        return sf.content[:size]
    try:
        with open(sf.path, "rb") as f:
            raw = f.read(size)
    except OSError:
        return ""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig"
    # Undecodable bytes stay visible, so opaque data before the markup is not skipped over.
    return raw.decode(encoding, errors="replace")


def _is_sqlite_database(sf: SkillFile) -> bool:
    """True for an SQLite file: its header, and whole pages of the size the header names."""
    try:
        with open(sf.path, "rb") as f:
            header = f.read(18)
            size = f.seek(0, io.SEEK_END)
    except OSError:
        return False
    if len(header) < 18 or not header.startswith(b"SQLite format 3\x00"):
        return False
    page_size = int.from_bytes(header[16:18], "big")
    page_size = 65536 if page_size == 1 else page_size
    return page_size >= 512 and page_size & (page_size - 1) == 0 and size % page_size == 0


def _inert_content_matches_format(sf: SkillFile) -> bool:
    """True when a content-validated inert file really holds its format."""
    if sf.path.suffix.lower() in _SQLITE_EXTENSIONS:
        # Anything can be named ``cache.db``, an encrypted payload included.
        return _is_sqlite_database(sf)
    if sf.path.suffix.lower() == ".svg":
        # An SVG document starts with markup (an XML declaration, comment,
        # doctype or the root element) and contains an <svg element.
        for size in _CONTENT_CHECK_PREFIX_BYTES:
            text = _read_text_prefix(sf, size).lstrip("\ufeff \t\r\n")
            if any(char < " " and char not in "\t\r\n" for char in text):
                return False  # XML cannot contain control characters, so this is opaque data behind a tag
            if text.startswith("<") and _SVG_ELEMENT.search(text):
                return True
        return False
    return True


def _is_inert_embedded_ooxml_asset(sf: SkillFile) -> bool:
    """Recognize non-executable font resources by container role, not vendor."""

    if not sf.extracted_from or "!/" not in sf.relative_path:
        return False
    inner_path = sf.relative_path.rsplit("!/", 1)[-1].replace("\\", "/").lower()
    suffix = sf.path.suffix.lower()
    return (suffix == ".odttf" and inner_path.startswith("word/fonts/")) or (
        suffix == ".fntdata" and inner_path.startswith("ppt/fonts/")
    )


def _is_empty_file(sf: SkillFile) -> bool:
    """Recognize files without any content, such as ``__init__.py`` or ``.gitkeep``.

    There is nothing in them to inspect. Archive members never count as empty:
    a later member with the same name or a forged header can leave an empty file
    on disk for a member that has content.
    """

    if sf.extracted_from:
        return False
    try:
        return sf.path.stat().st_size == 0
    except OSError:
        return False


def _is_fully_extracted_archive(sf: SkillFile, extracted_members_by_archive: dict[str, Counter[str]]) -> bool:
    """Return True only when every regular member of *sf* on disk was extracted into ``skill.files``.

    Fail-closed: corrupt containers, partial extractions (e.g. stopped at a
    file-count or byte budget), or forged headers remain opaque. An archive can
    hold several members of one name, so the members are counted.
    """
    extracted_members = extracted_members_by_archive.get(sf.relative_path)
    if not extracted_members:
        return False
    try:
        if not sf.path.is_file():
            return False
        if zipfile.is_zipfile(sf.path):
            with zipfile.ZipFile(sf.path, "r") as zf:
                expected = Counter(
                    PurePosixPath(info.filename.replace("\\", "/")).as_posix()
                    for info in zf.infolist()
                    if not info.is_dir()
                )
            return bool(expected) and expected <= extracted_members
        if tarfile.is_tarfile(sf.path):
            with tarfile.open(sf.path, "r:*") as tf:
                expected = Counter(
                    PurePosixPath(member.name.replace("\\", "/")).as_posix()
                    for member in tf.getmembers()
                    if member.isfile()
                )
            return bool(expected) and expected <= extracted_members
    except (OSError, zipfile.BadZipFile, tarfile.TarError):
        return False
    return False


def compute_analyzability(skill: Skill, *, policy: ScanPolicy | None = None) -> AnalyzabilityReport:
    """
    Compute the analyzability score for a skill.

    The score is a weighted average where file size determines weight.
    Larger files that can't be analyzed have more impact on the score.

    Args:
        skill: The skill to score.
        policy: Optional scan policy.  When provided, the risk-level
            thresholds come from ``policy.analysis_thresholds``.

    Returns:
        AnalyzabilityReport with score and details.
    """
    report = AnalyzabilityReport()

    if not skill.files:
        report.score = 100.0
        report.risk_level = "LOW"
        return report

    # Track extracted archive members so a container whose members were
    # completely unpacked and scored individually is not counted as opaque.
    extracted_members_by_archive: dict[str, Counter[str]] = {}
    for member_sf in skill.files:
        # Another text of a member (``derived_from``) is not a second member.
        if member_sf.extracted_from and member_sf.derived_from is None and "!/" in member_sf.relative_path:
            inner = PurePosixPath(member_sf.relative_path.rsplit("!/", 1)[-1].replace("\\", "/")).as_posix()
            extracted_members_by_archive.setdefault(member_sf.extracted_from, Counter())[inner] += 1
    # Two archives of one name share that count, so it does not show which of them was unpacked.
    for name, count in Counter(sf.relative_path for sf in skill.files).items():
        if count > 1:
            extracted_members_by_archive.pop(name, None)

    inert_extensions = (
        _INERT_EXTENSIONS | {ext.lower() for ext in policy.file_classification.inert_extensions}
        if policy is not None and policy.file_classification.inert_extensions
        else _INERT_EXTENSIONS
    )

    for sf in skill.files:
        # Another text of a file that is scored itself must not raise the score.
        if sf.derived_from is not None:
            continue
        # Compute weight based on size (min 1, log-scaled)
        # Empty files have no weight, so that they can't raise the score of the others
        is_empty = _is_empty_file(sf)
        weight = 0.0 if is_empty else max(1.0, math.log2(max(sf.size_bytes, 1)))

        fa = FileAnalyzability(
            relative_path=sf.relative_path,
            file_type=sf.file_type,
            size_bytes=sf.size_bytes,
            is_analyzable=False,
            weight=weight,
        )

        ext = sf.path.suffix.lower()

        if is_empty:
            fa.is_analyzable = True
            fa.analysis_methods = ["empty_file"]

        elif _is_inert_embedded_ooxml_asset(sf):
            fa.is_analyzable = True
            fa.analysis_methods = ["office_asset_role", "extension_validation"]

        elif ext in inert_extensions:
            if ext in _CONTENT_VALIDATED_INERT_EXTENSIONS and not _inert_content_matches_format(sf):
                fa.is_analyzable = False
                fa.skip_reason = f"Binary file ({ext}) - content does not match the extension"
            else:
                # Inert files are "analyzable" (nothing executable to inspect).
                fa.is_analyzable = True
                fa.analysis_methods = ["magic_byte_check", "extension_validation"]

        elif _is_fully_extracted_archive(sf, extracted_members_by_archive):
            fa.is_analyzable = True
            fa.analysis_methods = ["archive_extraction"]

        elif sf.file_type in _ANALYZABLE_TYPES:
            content = sf.read_content()
            if content is not None and (content != "" or sf.size_bytes == 0):
                fa.is_analyzable = True
                fa.analysis_methods = _get_analysis_methods(sf)
            else:
                fa.is_analyzable = False
                fa.skip_reason = "File exists but content is empty or unreadable"

        elif ext in (".pyc", ".pyo"):
            # Bytecode - analyzable if we have matching source
            has_source = any(
                f.path.stem.split(".cpython-")[0] == sf.path.stem.split(".cpython-")[0] and f.path.suffix == ".py"
                for f in skill.files
            )
            if has_source:
                fa.is_analyzable = True
                fa.analysis_methods = ["bytecode_integrity_check"]
            else:
                fa.is_analyzable = False
                fa.skip_reason = "Bytecode without matching source - cannot verify"

        elif sf.file_type == "binary":
            fa.is_analyzable = False
            fa.skip_reason = f"Binary file ({ext}) - cannot inspect content"

        else:
            fa.is_analyzable = False
            fa.skip_reason = f"Unknown file type ({ext})"

        report.file_details.append(fa)
        report.total_files += 1
        report.total_weight += weight

        if fa.is_analyzable:
            report.analyzed_files += 1
            report.analyzed_weight += weight
        else:
            report.unanalyzable_files += 1

    # Compute score
    if report.total_weight > 0:
        report.score = (report.analyzed_weight / report.total_weight) * 100.0
    else:
        report.score = 100.0

    # Determine risk level (use policy thresholds when available)
    low_threshold = 90
    medium_threshold = 70
    if policy is not None:
        low_threshold = policy.analysis_thresholds.analyzability_low_risk
        medium_threshold = policy.analysis_thresholds.analyzability_medium_risk

    if report.score >= low_threshold:
        report.risk_level = "LOW"
    elif report.score >= medium_threshold:
        report.risk_level = "MEDIUM"
    else:
        report.risk_level = "HIGH"

    return report


def _get_analysis_methods(sf: SkillFile) -> list[str]:
    """Determine which analysis methods apply to a file."""
    methods = []
    ext = sf.path.suffix.lower()

    if sf.file_type == "python":
        methods.extend(["static_regex", "yara_scan", "behavioral_ast"])
    elif sf.file_type == "bash":
        methods.extend(["static_regex", "yara_scan", "command_safety"])
    elif sf.file_type == "markdown":
        methods.extend(["static_regex", "yara_scan", "prompt_analysis"])
    else:
        methods.append("yara_scan")

    if ext in (".json", ".yaml", ".yml", ".toml"):
        methods.append("config_analysis")

    return methods
