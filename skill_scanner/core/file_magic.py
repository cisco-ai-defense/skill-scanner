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
File content type detection using Google Magika (AI-powered, 200+ types).

Uses Magika's deep learning model for high-accuracy content type identification,
with a fallback to classic magic byte signatures for cases where Magika returns
low-confidence results (e.g., truncated or synthetic files).

Python 3.11 to 3.14 use Magika 1, which runs on ONNX Runtime. Python 3.15 uses
Magika 2, which has its own engine, because ONNX Runtime has no 3.15 wheels.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import threading
from functools import cache
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, NamedTuple

import yaml

logger = logging.getLogger(__name__)


class MagicMatch(NamedTuple):
    """Result of a content type detection."""

    content_type: str  # e.g., "executable/elf", "image/png", "archive/zip"
    content_family: str  # e.g., "executable", "image", "archive", "code", "text"
    description: str  # e.g., "ELF executable", "PNG image"
    score: float = 1.0  # confidence score (0.0-1.0), 1.0 for legacy fallback
    mime_type: str = ""  # MIME type from Magika (e.g., "application/x-executable")


# ---------------------------------------------------------------------------
# Magika singleton
# ---------------------------------------------------------------------------

_magika_instance = None
_magika_lock = threading.Lock()


@cache
def _magika_major_version() -> int:
    """Return the major version of the installed Magika package."""
    try:
        return int(version("magika").split(".", 1)[0])
    except (PackageNotFoundError, ValueError):
        return 1


def _magika_threads() -> int:
    """ONNX intra-op threads for content detection; ``SKILL_SCANNER_MAGIKA_THREADS``, default 1.

    This only applies to Magika 1. Magika 2 has no thread setting.
    """

    raw = os.getenv("SKILL_SCANNER_MAGIKA_THREADS", "").strip()
    try:
        value = int(raw) if raw else 1
    except ValueError:
        value = 1
    return max(1, value)


def _bounded_magika():
    """Build Magika with a bounded, non-spinning ONNX session.

    Magika creates its ONNX Runtime session with default options, which sizes the
    intra-op thread pool to every core on the machine and lets those threads spin while
    waiting. Detecting one file takes a few milliseconds, so one thread is enough; but
    each scanner process otherwise starts a machine-wide spinning pool. Running twelve
    scanner processes in parallel over 1.88M skills, those pools oversubscribed the CPU
    and throttled useful work several-fold. Falls back to stock Magika if its internals
    change, so detection itself never depends on this.

    Magika 2 has no ONNX session and no thread setting, so it is used as it is. It starts
    worker threads for a batch and they do not spin while they wait.
    """

    from magika import Magika

    if _magika_major_version() >= 2:
        if os.getenv("SKILL_SCANNER_MAGIKA_THREADS", "").strip():
            logger.warning("SKILL_SCANNER_MAGIKA_THREADS has no effect with Magika 2, which Python 3.15 uses.")
        return Magika()

    try:
        import onnxruntime as rt  # type: ignore[import-untyped]
    except ImportError:  # pragma: no cover - magika depends on onnxruntime
        return Magika()

    threads = _magika_threads()

    class _BoundedMagika(Magika):
        def _init_onnx_session(self) -> Any:
            options = rt.SessionOptions()
            options.intra_op_num_threads = threads
            options.inter_op_num_threads = 1
            options.add_session_config_entry("session.intra_op.allow_spinning", "0")
            options.add_session_config_entry("session.inter_op.allow_spinning", "0")
            rt.disable_telemetry_events()
            return rt.InferenceSession(self._model_path, sess_options=options, providers=["CPUExecutionProvider"])

    try:
        return _BoundedMagika()
    except (AttributeError, TypeError):
        return Magika()


def _get_magika():
    """Lazy-init singleton Magika instance (~100ms first call, ~5ms/file after)."""
    global _magika_instance
    if _magika_instance is None:
        with _magika_lock:
            if _magika_instance is None:
                _magika_instance = _bounded_magika()
    return _magika_instance


# ---------------------------------------------------------------------------
# Map Magika groups to our content families
# ---------------------------------------------------------------------------

_MAGIKA_GROUP_TO_FAMILY: dict[str, str] = {
    "executable": "executable",
    "archive": "archive",
    "image": "image",
    "document": "document",
    "font": "font",
    "code": "code",
    "text": "text",
    "audio": "audio",
    "video": "video",
    "application": "application",
}

# Groups considered "text-like" — compatible at the family level.
# A .py file detected as 'code' and expected as 'text' is not a mismatch
# at the family level, but may still be a label-level mismatch.
_TEXT_COMPATIBLE_FAMILIES = frozenset({"text", "code"})

_OOXML_DOCUMENT_IDENTITIES: dict[str, tuple[str, str]] = {
    ".docx": ("document/docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ".docm": ("document/docx", "application/vnd.ms-word.document.macroEnabled.12"),
    ".xlsx": ("document/xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ".xlsm": ("document/xlsx", "application/vnd.ms-excel.sheet.macroEnabled.12"),
    ".pptx": ("document/pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
    ".pptm": ("document/pptx", "application/vnd.ms-powerpoint.presentation.macroEnabled.12"),
}


# ---------------------------------------------------------------------------
# Extension → expected family
# ---------------------------------------------------------------------------

_EXTENSION_FAMILY: dict[str, str] = {
    # Images
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".gif": "image",
    ".bmp": "image",
    ".webp": "image",
    ".ico": "image",
    ".tiff": "image",
    ".tif": "image",
    ".svg": "image",
    # Archives
    ".zip": "archive",
    ".gz": "archive",
    ".tar": "archive",
    ".tgz": "archive",
    ".bz2": "archive",
    ".xz": "archive",
    ".7z": "archive",
    ".rar": "archive",
    ".jar": "archive",
    ".war": "archive",
    ".apk": "archive",
    ".skill": "archive",
    ".whl": "archive",
    # Documents (ZIP-based Office formats)
    ".docx": "archive",
    ".docm": "archive",
    ".xlsx": "archive",
    ".xlsm": "archive",
    ".pptx": "archive",
    ".pptm": "archive",
    ".odt": "archive",
    ".ods": "archive",
    ".odp": "archive",
    # Documents (other)
    ".pdf": "document",
    ".doc": "document",
    ".xls": "document",
    ".ppt": "document",
    # Executables
    ".exe": "executable",
    ".dll": "executable",
    ".so": "executable",
    ".dylib": "executable",
    ".bin": "executable",
    # Fonts
    ".ttf": "font",
    ".otf": "font",
    ".woff": "font",
    ".woff2": "font",
    ".eot": "font",
    # Code / scripts
    ".py": "text",
    ".sh": "text",
    ".bash": "text",
    ".js": "text",
    ".ts": "text",
    ".rb": "text",
    ".pl": "text",
    ".php": "text",
    # Text / config / data
    ".md": "text",
    ".txt": "text",
    ".json": "text",
    ".yaml": "text",
    ".yml": "text",
    ".xml": "text",
    ".html": "text",
    ".css": "text",
    ".csv": "text",
    ".rst": "text",
    ".toml": "text",
    ".cfg": "text",
    ".ini": "text",
    ".conf": "text",
    # Audio
    ".mp3": "audio",
    ".wav": "audio",
    ".ogg": "audio",
    ".flac": "audio",
    # Video
    ".mp4": "video",
    ".mkv": "video",
    ".webm": "video",
    ".avi": "video",
}


# ---------------------------------------------------------------------------
# Extension → expected Magika label(s) for label-level mismatch detection
# ---------------------------------------------------------------------------

# Markdown embeds other text formats (frontmatter, fenced code), so a text-level label
# mismatch in these files is not evidence of disguise.
_MARKDOWN_EXTENSIONS = frozenset({".md", ".markdown", ".mdx"})

_EXTENSION_EXPECTED_LABELS: dict[str, frozenset[str]] = {
    ".py": frozenset({"python"}),
    ".sh": frozenset({"shell"}),
    ".bash": frozenset({"shell"}),
    ".js": frozenset({"javascript", "jsx"}),
    ".ts": frozenset({"typescript", "tsx"}),
    ".rb": frozenset({"ruby"}),
    ".pl": frozenset({"perl"}),
    ".php": frozenset({"php"}),
    ".json": frozenset({"json", "jsonl", "jsonc"}),
    ".yaml": frozenset({"yaml"}),
    ".yml": frozenset({"yaml"}),
    ".xml": frozenset({"xml", "svg", "rdf"}),
    # Magika labels self-contained HTML applications that embed Vue template
    # directives as ``vue`` even when the artifact is a complete, browser-
    # loadable HTML document.  Both labels are text/code web content; treating
    # the subtype choice as obfuscation creates noise without hiding a binary
    # or cross-family mismatch.
    ".html": frozenset({"html", "vue"}),
    ".css": frozenset({"css", "scss", "less"}),
    ".md": frozenset({"markdown"}),
    ".txt": frozenset({"txt", "txtascii", "txtutf8", "txtutf16"}),
    ".csv": frozenset({"csv", "tsv"}),
    ".rst": frozenset({"rst"}),
    ".toml": frozenset({"toml"}),
    ".ini": frozenset({"ini"}),
    ".cfg": frozenset({"ini", "txt", "txtascii", "txtutf8"}),
    ".conf": frozenset({"ini", "txt", "txtascii", "txtutf8", "shell"}),
}

# Magika 2 checks fixed rules before it runs its model. A rule match always scores 1.0, so
# the confidence threshold cannot filter it. These labels are normal for valid files with
# these extensions. Magika 1 calls the same files plain JSON, XML, HTML, Markdown or text.
# Most of these labels are in the "application" or "image" group, so they must be accepted
# before the family check. Formats that can start a program, such as HTA, are left out.
_MAGIKA_2_TEXT_LABELS: dict[str, frozenset[str]] = {
    ".json": frozenset({"geojson", "gltf", "tensorflowjs"}),
    ".xml": frozenset({"collada", "gml", "gpx", "kml", "openvino_ir", "osm", "svd", "xsd"}),
    ".txt": frozenset({"fasta", "fastq", "vcard", "wkt"}),
    # An inline <svg> or a leading tag is enough for these labels. They are only accepted
    # when the file starts as HTML.
    ".html": frozenset({"svg", "xml"}),
    ".md": frozenset({"svg", "xml"}),
}
_HTML_START = re.compile(
    rb"(?:\xef\xbb\xbf)?\s*+(?:<\?xml[^>]*+>\s*+)?(?:(?><!--.*?-->)\s*+)*+"
    rb"<(?:!doctype\s+html|html|head|body|a|article|b|blockquote|br|center|details|div|footer|form|h[1-6]|header|hr|"
    rb"img|main|nav|ol|p|picture|pre|script|section|span|strong|style|sub|summary|sup|table|template|ul)[\s/>]",
    re.IGNORECASE | re.DOTALL,
)

# Script extensions where a shebang header is normal and not deceptive.
_DEFAULT_SHEBANG_COMPATIBLE_EXTENSIONS = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".js",
        ".ts",
        ".rb",
        ".pl",
        ".php",
    }
)

_SHEBANG_INTERPRETERS: dict[str, re.Pattern[str]] = {
    ".py": re.compile(r"(?:python\d*(?:\.\d+)?|pypy\d*)$"),
    ".sh": re.compile(r"(?:sh|bash|dash|ksh|zsh)$"),
    ".bash": re.compile(r"(?:sh|bash|dash|ksh|zsh)$"),
    ".js": re.compile(r"(?:node|nodejs|bun|deno)$"),
    ".ts": re.compile(r"(?:bun|deno|tsx)$"),
    ".rb": re.compile(r"ruby\d*(?:\.\d+)?$"),
    ".pl": re.compile(r"perl\d*(?:\.\d+)?$"),
    ".php": re.compile(r"php\d*(?:\.\d+)?$"),
}
_ENV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_CPIO_NEWC_FIELDS = re.compile(rb"[0-9a-fA-F]{104}")
_CPIO_ODC_FIELDS = re.compile(rb"[0-7]{70}")


def _shebang_matches_extension(file_path: Path, ext: str) -> bool:
    """Return whether a script shebang names an interpreter for its extension."""
    expected = _SHEBANG_INTERPRETERS.get(ext)
    if expected is None:
        return False
    try:
        with open(file_path, "rb") as f:
            line = f.readline(512)
        if not line.startswith(b"#!"):
            return False
        tokens = shlex.split(line[2:].decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return False
    if not tokens:
        return False

    interpreter = Path(tokens[0]).name.lower()
    args = tokens[1:]
    if interpreter == "env":
        if args and args[0] in {"-S", "--split-string"}:
            args = args[1:]
        command = 0
        while command < len(args) and (
            args[command] in {"-i", "--ignore-environment"} or _ENV_ASSIGNMENT.match(args[command])
        ):
            command += 1
        if command < len(args) and args[command] == "--":
            command += 1
        if command >= len(args) or args[command].startswith("-"):
            return False
        interpreter = Path(args[command]).name.lower()
        args = args[command + 1 :]
    if ext == ".py" and interpreter == "uv":
        return args == ["run", "--script"]
    return expected.fullmatch(interpreter) is not None


# ---------------------------------------------------------------------------
# Legacy magic byte fallback
# ---------------------------------------------------------------------------

_MAGIC_SIGNATURES: list[tuple[int, bytes, MagicMatch]] = [
    # Executables
    (0, b"\x7fELF", MagicMatch("executable/elf", "executable", "ELF executable")),
    (0, b"MZ", MagicMatch("executable/pe", "executable", "PE/Windows executable")),
    (0, b"\xfe\xed\xfa\xce", MagicMatch("executable/macho32", "executable", "Mach-O 32-bit executable")),
    (0, b"\xfe\xed\xfa\xcf", MagicMatch("executable/macho64", "executable", "Mach-O 64-bit executable")),
    (0, b"\xce\xfa\xed\xfe", MagicMatch("executable/macho32le", "executable", "Mach-O 32-bit (LE) executable")),
    (0, b"\xcf\xfa\xed\xfe", MagicMatch("executable/macho64le", "executable", "Mach-O 64-bit (LE) executable")),
    (0, b"\xca\xfe\xba\xbe", MagicMatch("executable/macho_universal", "executable", "Mach-O Universal binary")),
    (0, b"#!", MagicMatch("executable/script", "executable", "Script with shebang")),
    # Archives
    (0, b"!<arch>\n", MagicMatch("archive/ar", "archive", "ar archive")),
    (0, b"070701", MagicMatch("archive/cpio", "archive", "cpio archive (newc)")),
    (0, b"070702", MagicMatch("archive/cpio", "archive", "cpio archive (CRC)")),
    (0, b"070707", MagicMatch("archive/cpio", "archive", "cpio archive (odc)")),
    (0, b"PK\x03\x04", MagicMatch("archive/zip", "archive", "ZIP archive")),
    (0, b"PK\x05\x06", MagicMatch("archive/zip_empty", "archive", "ZIP archive (empty)")),
    (0, b"PK\x07\x08", MagicMatch("archive/zip_spanned", "archive", "ZIP archive (spanned)")),
    (0, b"\x1f\x8b", MagicMatch("archive/gzip", "archive", "GZIP compressed")),
    (0, b"BZh", MagicMatch("archive/bzip2", "archive", "BZIP2 compressed")),
    (0, b"\xfd7zXZ\x00", MagicMatch("archive/xz", "archive", "XZ compressed")),
    (0, b"7z\xbc\xaf\x27\x1c", MagicMatch("archive/7z", "archive", "7-Zip archive")),
    (0, b"Rar!\x1a\x07", MagicMatch("archive/rar", "archive", "RAR archive")),
    (0, b"ustar", MagicMatch("archive/tar", "archive", "TAR archive")),
    (257, b"ustar", MagicMatch("archive/tar", "archive", "TAR archive")),
    # Images
    (0, b"\x89PNG\r\n\x1a\n", MagicMatch("image/png", "image", "PNG image")),
    (0, b"\xff\xd8\xff", MagicMatch("image/jpeg", "image", "JPEG image")),
    (0, b"GIF87a", MagicMatch("image/gif", "image", "GIF image (87a)")),
    (0, b"GIF89a", MagicMatch("image/gif", "image", "GIF image (89a)")),
    (0, b"BM", MagicMatch("image/bmp", "image", "BMP image")),
    (0, b"RIFF", MagicMatch("image/webp", "image", "WebP image")),
    (0, b"II\x2a\x00", MagicMatch("image/tiff", "image", "TIFF image (LE)")),
    (0, b"MM\x00\x2a", MagicMatch("image/tiff", "image", "TIFF image (BE)")),
    (0, b"\x00\x00\x01\x00", MagicMatch("image/ico", "image", "ICO image")),
    # Documents
    (0, b"%PDF", MagicMatch("document/pdf", "document", "PDF document")),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", MagicMatch("document/ole", "document", "OLE/MS Office document")),
    # Java
    (0, b"\xca\xfe\xba\xbe", MagicMatch("executable/java_class", "executable", "Java class file")),
    # Python bytecode
    (0, b"\xa7\r\r\n", MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.11)")),
    (0, b"\xcb\r\r\n", MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.12)")),
    (0, b"\xef\r\r\n", MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.13 dev build)")),
    (0, b"\xf3\r\r\n", MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.13)")),
    (0, b"+\x0e\r\n", MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.14)")),
    (0, b"R\x0e\r\n", MagicMatch("bytecode/python", "bytecode", "Python bytecode (3.15)")),
    # Fonts
    (0, b"\x00\x01\x00\x00", MagicMatch("font/ttf", "font", "TrueType font")),
    (0, b"OTTO", MagicMatch("font/otf", "font", "OpenType font")),
    (0, b"wOFF", MagicMatch("font/woff", "font", "WOFF font")),
    (0, b"wOF2", MagicMatch("font/woff2", "font", "WOFF2 font")),
]


def _detect_magic_legacy(file_path: Path) -> MagicMatch | None:
    """Fallback: detect content type using classic magic byte signatures."""
    try:
        with open(file_path, "rb") as f:
            header = f.read(300)
    except (OSError, PermissionError):
        return None
    if not header:
        return None
    return _match_magic_bytes(header)


def _detect_magic_from_bytes_legacy(data: bytes) -> MagicMatch | None:
    """Fallback: detect content type from raw bytes using classic signatures."""
    if not data:
        return None
    return _match_magic_bytes(data)


def _match_magic_bytes(data: bytes) -> MagicMatch | None:
    """Match raw bytes against known magic signatures."""
    for offset, signature, match in _MAGIC_SIGNATURES:
        if len(data) >= offset + len(signature):
            if data[offset : offset + len(signature)] == signature:
                if match.content_type == "archive/cpio":
                    if signature == b"070707":
                        if not _CPIO_ODC_FIELDS.fullmatch(data[6:76]) or int(data[59:65], 8) == 0:
                            continue
                    elif not _CPIO_NEWC_FIELDS.fullmatch(data[6:110]) or int(data[94:102], 16) == 0:
                        continue
                return match
    return None


# Minimum score for Magika results to be trusted over legacy magic bytes.
# Below this threshold, we prefer legacy magic byte matches (which are
# deterministic and 100% precise for known signatures).  Magika excels at
# text/code detection (typically 0.95+), so a high floor ensures legacy
# handles truncated or synthetic binary files reliably.
_MAGIKA_CONFIDENCE_FLOOR: float = 0.85

# A model prediction below this level should not overrule ordinary UTF-8
# bytes when claiming a text/code file is an archive. This also covers the
# confidence band that STRICT flags but PERMISSIVE does not.
_ARCHIVE_TEXT_CONFLICT_CONFIDENCE_FLOOR: float = 0.90


def _magika_result_to_match(result) -> MagicMatch | None:
    """Convert a Magika result to a MagicMatch, or None if unusable."""
    if not result.ok:
        return None
    group = result.output.group
    if group in ("unknown", "inode"):
        return None
    label = result.output.label
    family = _MAGIKA_GROUP_TO_FAMILY.get(group, group)
    return MagicMatch(
        content_type=f"{group}/{label}",
        content_family=family,
        description=result.output.description,
        score=result.score,
        mime_type=result.output.mime_type,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


_MARKDOWN_FAST_PATH_MAX_BYTES = 256 * 1024
_DISALLOWED_CONTROL_BYTE_RE = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_EMBEDDED_POLYGLOT_MAGICS: tuple[bytes, ...] = (
    b"PK\x03\x04",
    b"\x7fELF",
    b"%PDF-",
    b"!<arch>\n",
    b"GIF87a",
    b"GIF89a",
    b"BZh91AY&SY",
)
_MARKDOWN_HEADING_LINE_RE = re.compile(r"^#{1,6}\s+\S")
_MARKDOWN_LIST_LINE_RE = re.compile(r"^(?:[-*+]|\d{1,4}[.)])\s+\S")
_MARKDOWN_TABLE_LINE_RE = re.compile(r"^\|.*\|$")
_MARKDOWN_HR_LINE_RE = re.compile(r"^(?:---+|\*\*\*+|___+)$")
_INLINE_BACKTICK_RE = re.compile(r"`[^`\n]+`")
_PROSE_LINE_RE = re.compile(r"(?:[^\W\d_]{2}\s+[^\W\d_]{2}|[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0600-\u06ff]{4})")
_CODE_LIKE_NON_PROSE_RE = re.compile(
    r"(?:"
    r"^[<@$%]|"
    r"^[A-Z][a-z]+-[A-Z][A-Za-z]+\s|"  # PowerShell Verb-Noun cmdlet
    r"^(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|MERGE|GRANT|REVOKE|BEGIN|COMMIT|ROLLBACK|"
    r"EXEC|DECLARE|TRUNCATE|WHERE|FROM|JOIN|REM|ECHO|CALL|GOTO|SETLOCAL|ENDLOCAL)\b|"
    r"^(?:puts|chomp|undef|elsif|unless|my|our|sub|echo|call|goto|setlocal|endlocal|reg|icacls|schtasks|cmd)\b(?:\s|$)|"
    r"^[a-z_][a-z0-9_]*\s+['\"]|"  # bare statement + quoted literal (e.g. Ruby puts "hello world")
    r"^[A-Za-z_][A-Za-z0-9_.-]*\s+/[A-Za-z0-9]|"  # batch /flag options
    r"(?:=>|::|&&|\|\||!=|==|<=|>=|->|\$[A-Za-z_{])|"
    r"</?[A-Za-z][A-Za-z0-9-]*[\s/>]"  # raw HTML markup tags outside backticks
    r")"
)
_FRONTMATTER_DISQUALIFYING_RE = re.compile(r"(?:(?i:<(?:script|svg)\b|<\?php\b)|\{\{|\{%|^\s*(?:#!|<[A-Za-z/!]))")
_UNFENCED_CODE_OR_MARKUP_LINE_RE = re.compile(
    r"(?:"
    r"^(?:#!|(?i:<\?php\b|<script\b|<svg\b)|//|/\*|#include\s+[<\"])|"
    r"(?i:<(?:script|svg)\b)|"
    # Handlebars / Jinja / JSX-MDX templates (keep Magika's own template classification)
    r"\{\{|\{%|<[A-Z][A-Za-z0-9_]*[\s/>]|"
    r"^(?:import|from)\s+[A-Za-z_][\w.]*(?:\s+import\b|\s+as\b|\s*$)|"
    r"^(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(|"
    r"^class\s+[A-Za-z_]\w*\s*[:({]|"
    r"^(?:export\s+)?(?:async\s+)?function\s+[A-Za-z_$][\w$]*\s*\(|"
    r"^(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=|"
    r"^(?:try|except|finally|else)\s*:\s*$|"
    r"^(?:if|elif|while|with|for)\b[^.\n]{1,120}:\s*$|"
    r"^@[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\(|$)|"
    r"^(?:pass|break|continue|fi|done|esac)\s*$|"
    r"^(?:return\s+[A-Za-z_(\[{'\"]|raise\s+[A-Z]\w*|yield\s+|del\s+[A-Za-z_]\w*|assert\s+|lambda\b|await\s+)|"
    # Variable, tuple-unpacking, or subscript assignment: x=1, a, b = 1, 2, API="...", d["k"] = v
    r"^[A-Za-z_][A-Za-z0-9_.]*(?:\[[^\]\n]{1,80}\])?(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*){0,8}\s*(?:\+=|-=|\*=|/=|//=|%=|:=|=)\s*\S|"
    # Bare function, dunder, or method call at line start (including spaced calls like ``print ("x")``
    # while sparing prose parentheticals like ``Pillow (Python) is required`` or wrapped ``files (CSV) and ...``)
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\(|"
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*[ \t]+\((?:\s*['\"\[{)\]]|\s*[fbruFBRU]{1,2}['\"])|"
    r"^(?:[a-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
    r"[ \t]+\((?:[^)\n]*$|[^)\n]{0,200}\)(?:\s*$|\s*[.\[;,)+*/%&|^=<>!#-]))|"
    # Shell command lines, CLI invocations with --flags, and pipelines
    r"^(?:set\s+-[euox]|export\s+[A-Za-z_]\w*=|unset\s+[A-Za-z_]|alias\s+[A-Za-z_]|"
    r"(?:local|declare|readonly|trap)\s+[A-Za-z_]|"
    r"(?:curl|wget|bash|sh|zsh|dash|python3?|node|perl|ruby|php|powershell|pwsh|"
    r"chmod|chown|mkdir|cp|mv|cat|echo|printf|grep|awk|sed|find|xargs|tar|unzip|"
    r"nc|ncat|ssh|scp|pip3?|npm|npx|sudo|eval|exec|source)\s+\S|"
    r"[a-z][a-z0-9._-]{0,30}\s+[^\n]{0,120}\s--[a-z]|"
    r"rm\s+-|"
    r"\.\s+[/~]|"
    r"if\s+\[|"
    r"for\s+[A-Za-z_]\w*\s+in\s+|"
    r"case\s+\S+\s+in\b)|"
    # Shell substitution / redirection anywhere unfenced
    r"\$\([^)\n]{1,200}\)|"
    r"2>&1|/dev/tcp/|"
    # Standalone braces or statement-terminating semicolons
    r"^[{}];?\s*$|"
    r"[A-Za-z0-9_)'\"\]]\s*;\s*$"
    r")"
)
_PIPE_TO_SHELL_LINE_RE = re.compile(r"\|\s*(?:ba|z|da)?sh(?:\s|$)")
_NON_MARKDOWN_OPENER_PREFIXES = ("#!", "<", "{", "[")
_VERIFIED_MARKDOWN_MATCH = MagicMatch(
    content_type="text/markdown",
    content_family="text",
    description="Markdown document",
    score=0.99,
    mime_type="text/markdown",
)


def _is_verified_plain_markdown(file_path: Path) -> bool:
    """Return True only when the entire file is provably plain UTF-8 Markdown.

    Any binary/archive magic (header or embedded polyglot), control/NUL byte,
    invalid UTF-8, leading HTML/XML/JSON opener, inline ``<svg>``/``<script>``,
    unfenced code or script line (including Python/shell files with ``# Title``
    comments on top), or code/YAML-dominated file returns False so Magika still
    classifies it identically under both Magika 1 and Magika 2.
    """
    ext = file_path.suffix.lower()
    if ext not in _MARKDOWN_EXTENSIONS:
        return False
    try:
        size = file_path.stat().st_size
        if size <= 0 or size > _MARKDOWN_FAST_PATH_MAX_BYTES:
            return False
        raw = file_path.read_bytes()
    except (OSError, PermissionError):
        return False
    if not raw or len(raw) > _MARKDOWN_FAST_PATH_MAX_BYTES:
        return False
    if _match_magic_bytes(raw[:300]) is not None:
        return False
    if _DISALLOWED_CONTROL_BYTE_RE.search(raw) is not None:
        return False
    if any(sig in raw for sig in _EMBEDDED_POLYGLOT_MAGICS):
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False

    stripped_start = text.lstrip("\ufeff \t\r\n")
    if not stripped_start or stripped_start.startswith(_NON_MARKDOWN_OPENER_PREFIXES):
        return False

    lines = text.splitlines()
    idx = 0
    has_frontmatter = False
    frontmatter_body_lines = 0
    if lines and lines[0].strip() == "---":
        for end_idx in range(1, len(lines)):
            if lines[end_idx].strip() == "---":
                has_frontmatter = True
                for fm_line in lines[1:end_idx]:
                    if _FRONTMATTER_DISQUALIFYING_RE.search(fm_line):
                        return False
                    if fm_line.strip():
                        frontmatter_body_lines += 1
                idx = end_idx + 1
                break

    non_empty = 0
    fenced_lines = 0
    fence_marker_lines = 0
    heading_lines = 0
    prose_lines = 0
    structure_lines = 0
    in_fence = False
    fence_char = ""
    fence_len = 0

    for raw_line in lines[idx:]:
        stripped = raw_line.strip()
        if not stripped:
            continue
        non_empty += 1
        if in_fence:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char) == "":
                in_fence = False
                fence_marker_lines += 1
            else:
                fenced_lines += 1
            continue
        if stripped.startswith(("```", "~~~")):
            ch = stripped[0]
            flen = len(stripped) - len(stripped.lstrip(ch))
            if flen >= 3:
                in_fence = True
                fence_char = ch
                fence_len = flen
                fence_marker_lines += 1
                continue
        if _UNFENCED_CODE_OR_MARKUP_LINE_RE.search(stripped):
            return False
        if not stripped.startswith("|") and _PIPE_TO_SHELL_LINE_RE.search(stripped):
            return False
        if _MARKDOWN_HEADING_LINE_RE.match(stripped):
            heading_lines += 1
            continue
        if _MARKDOWN_HR_LINE_RE.match(stripped) or _MARKDOWN_TABLE_LINE_RE.match(stripped):
            structure_lines += 1
            continue
        candidate = _INLINE_BACKTICK_RE.sub(" code ", stripped) if "`" in stripped else stripped
        if candidate.startswith(">"):
            quote_body = candidate.lstrip("> \t")
            if quote_body and not _CODE_LIKE_NON_PROSE_RE.search(quote_body):
                structure_lines += 1
            continue
        if _MARKDOWN_LIST_LINE_RE.match(candidate):
            list_body = _MARKDOWN_LIST_LINE_RE.sub("", candidate, count=1).lstrip()
            if not _CODE_LIKE_NON_PROSE_RE.search(list_body):
                structure_lines += 1
            continue
        if not _CODE_LIKE_NON_PROSE_RE.search(candidate) and _PROSE_LINE_RE.search(candidate):
            prose_lines += 1

    if in_fence or non_empty == 0:
        return False
    if fenced_lines * 2 >= non_empty:
        return False
    # Reject comment-only / heading-dominated files (e.g., Python/shell comments).
    if heading_lines * 2 >= non_empty:
        return False
    # Require recognizable Markdown (headings, prose, lists, tables, blockquotes) to dominate
    # unfenced content so files with mostly unrecognized code/markup fall through to Magika.
    unfenced_non_empty = non_empty - fenced_lines - fence_marker_lines
    recognized_md = heading_lines + prose_lines + structure_lines
    unrecognized = unfenced_non_empty - recognized_md
    if unfenced_non_empty > 0 and unrecognized * 4 > unfenced_non_empty:
        return False
    # Keep YAML-dominated files on Magika so Magika 1/2 classification stays exact.
    if has_frontmatter and frontmatter_body_lines > 0 and (prose_lines + heading_lines) < frontmatter_body_lines:
        return False
    return (has_frontmatter and prose_lines >= 1 and (prose_lines >= 2 or heading_lines >= 1)) or (
        heading_lines >= 1 and prose_lines >= 2
    )


def _detect_magic_via_magika(file_path: Path) -> MagicMatch | None:
    """Detect file content type via Magika with legacy magic-byte fallback."""
    magika_match: MagicMatch | None = None
    try:
        result = _get_magika().identify_path(file_path)
        magika_match = _magika_result_to_match(result)
    except Exception:
        logger.debug("Magika failed on %s, falling back to legacy", file_path)

    if magika_match is not None and magika_match.score >= _MAGIKA_CONFIDENCE_FLOOR:
        return magika_match

    legacy = _detect_magic_legacy(file_path)
    if legacy is not None:
        return legacy

    return magika_match


def detect_magic_batch(file_paths: list[Path]) -> dict[Path, MagicMatch | None]:
    """Detect content types for multiple files in a single batched Magika pass.

    Produces identical results to calling :func:`detect_magic` per path while
    amortizing inference overhead across the batch and fast-pathing provably
    plain UTF-8 Markdown files.
    """
    if not file_paths:
        return {}
    if len(file_paths) == 1:
        only = file_paths[0]
        return {only: detect_magic(only)}

    results: dict[Path, MagicMatch | None] = {}
    needs_magika: list[Path] = []
    seen: set[Path] = set()
    for path in file_paths:
        if path in seen:
            continue
        seen.add(path)
        if _is_verified_plain_markdown(path):
            results[path] = _VERIFIED_MARKDOWN_MATCH
        else:
            needs_magika.append(path)

    if not needs_magika:
        return results
    if len(needs_magika) == 1:
        only = needs_magika[0]
        results[only] = _detect_magic_via_magika(only)
        return results

    magika_matches: list[MagicMatch | None] | None = None
    try:
        raw_results = _get_magika().identify_paths(needs_magika)
        if len(raw_results) == len(needs_magika):
            magika_matches = [_magika_result_to_match(res) for res in raw_results]
    except Exception:
        logger.debug("Batched Magika failed for %d files; falling back per-file", len(needs_magika))

    if magika_matches is None:
        for path in needs_magika:
            results[path] = _detect_magic_via_magika(path)
        return results

    for path, magika_match in zip(needs_magika, magika_matches, strict=True):
        if magika_match is not None and magika_match.score >= _MAGIKA_CONFIDENCE_FLOOR:
            results[path] = magika_match
            continue
        legacy = _detect_magic_legacy(path)
        results[path] = legacy if legacy is not None else magika_match
    return results


def detect_magic(file_path: Path) -> MagicMatch | None:
    """
    Detect the actual content type of a file.

    Uses Magika (AI-powered, 200+ types) as the primary engine. If Magika's
    confidence is below the floor threshold, classic magic byte signatures
    take priority. Falls back to low-confidence Magika results only if legacy
    finds nothing.

    Args:
        file_path: Path to the file to check

    Returns:
        MagicMatch if a content type was identified, None otherwise
    """
    if _is_verified_plain_markdown(file_path):
        return _VERIFIED_MARKDOWN_MATCH

    return _detect_magic_via_magika(file_path)


def detect_magic_from_bytes(data: bytes) -> MagicMatch | None:
    """
    Detect content type from raw bytes.

    Uses Magika as the primary engine, with the same confidence-floor
    fallback logic as :func:`detect_magic`.

    Args:
        data: File content bytes (at least a few hundred bytes for best results)

    Returns:
        MagicMatch if a content type was identified, None otherwise
    """
    if not data:
        return None

    magika_match: MagicMatch | None = None
    try:
        result = _get_magika().identify_bytes(data)
        magika_match = _magika_result_to_match(result)
    except Exception:
        logger.debug("Magika identify_bytes failed, falling back to legacy")

    if magika_match is not None and magika_match.score >= _MAGIKA_CONFIDENCE_FLOOR:
        return magika_match

    legacy = _detect_magic_from_bytes_legacy(data)
    if legacy is not None:
        return legacy

    return magika_match


def get_extension_family(ext: str) -> str | None:
    """
    Get the expected content family for a file extension.

    Args:
        ext: File extension (e.g., ".png", ".exe")

    Returns:
        Content family string (e.g., "image", "executable") or None if unknown
    """
    return _EXTENSION_FAMILY.get(ext.lower())


_MAX_VERIFIED_JSON_DEPTH = 256


class _StructuredTextYAMLLoader(yaml.SafeLoader):
    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        # This precision check does not need to expand YAML merges.
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise yaml.YAMLError("merge keys are not used as structured-text evidence")
        super().flatten_mapping(node)


def _json_nesting_within_limit(content: str) -> bool:
    """Bound JSON nesting before parsing, independent of interpreter limits."""
    depth = 0
    in_string = False
    escaped = False
    for char in content:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_VERIFIED_JSON_DEPTH:
                return False
        elif char in "]}":
            depth -= 1
            if depth < 0:
                return False
    return True


def _is_structured_text_without_conflicting_magic(file_path: Path, ext: str) -> bool:
    """Confirm a small file is valid JSON/YAML without conflicting magic.

    An executable or other strong signature takes precedence. Shell and other loose text
    formats are not sufficient evidence to override an archive prediction.
    """
    legacy = _detect_magic_legacy(file_path)
    if legacy is not None and legacy.content_family not in _TEXT_COMPATIBLE_FAMILIES:
        return False

    try:
        with open(file_path, "rb") as f:
            sample = f.read(65537)
    except (OSError, PermissionError):
        return False
    if not sample or len(sample) > 65536:
        return False
    try:
        content = sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not all(byte >= 32 or byte in (9, 10, 13) for byte in sample):
        return False
    try:
        if ext == ".json":
            if not _json_nesting_within_limit(content):
                return False
            json.loads(content)
            return True
        if ext in {".yaml", ".yml"}:
            return isinstance(yaml.load(content, Loader=_StructuredTextYAMLLoader), (dict, list))
    # PyYAML's built-in scalar constructors can raise AttributeError or
    # IndexError for malformed timestamp and empty integer tags.
    except (AttributeError, IndexError, KeyError, ValueError, yaml.YAMLError, RecursionError):
        return False
    return False


def _is_valid_magika_2_text_label(file_path: Path, ext: str, magic: MagicMatch) -> bool:
    """Return whether a label that only matters with Magika 2 is normal for this text file.

    The start of the file must be text. Some of these formats also have a binary form, such
    as GLB for glTF, and binary data behind a text extension must stay a mismatch.
    """
    if _magika_major_version() < 2:
        return False
    label = magic.content_type.rpartition("/")[2]
    if label not in _MAGIKA_2_TEXT_LABELS.get(ext, frozenset()):
        return False
    try:
        with open(file_path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    if not all(byte >= 32 or byte in (9, 10, 12, 13) for byte in head):
        return False
    return label not in {"svg", "xml"} or _HTML_START.match(head) is not None


def check_extension_mismatch(
    file_path: Path,
    min_confidence: float = 0.8,
    allow_script_shebang_text_extensions: bool = True,
    shebang_compatible_extensions: set[str] | frozenset[str] | None = None,
    *,
    precomputed_magic: MagicMatch | None = None,
    has_precomputed_magic: bool = False,
) -> tuple[str, str, MagicMatch] | None:
    """
    Check if a file's extension mismatches its actual content type.

    Uses Magika for content detection, enabling both binary and text-format
    mismatch detection (e.g., a .py file that's actually shell, or a .json
    that's actually an executable).

    Args:
        file_path: Path to the file to check
        min_confidence: Minimum Magika confidence score to flag a mismatch
                        (0.0-1.0). Findings below this threshold are ignored
                        to avoid false positives. Does not apply to legacy
                        fallback detections (score == 1.0).

    Returns:
        Tuple of (severity, description, magic_match) if mismatch found,
        None otherwise.  Severity is one of: "CRITICAL", "HIGH", "MEDIUM", "LOW"
        (LOW only for a text-level label mismatch inside Markdown).
    """
    shebang_exts = (
        set(shebang_compatible_extensions)
        if shebang_compatible_extensions is not None
        else set(_DEFAULT_SHEBANG_COMPATIBLE_EXTENSIONS)
    )

    ext = file_path.suffix.lower()
    if file_path.name.endswith(".tar.gz"):
        ext = ".tar.gz"

    expected_family = get_extension_family(ext)
    if expected_family is None:
        return None  # Unknown extension, can't compare

    magic = precomputed_magic if has_precomputed_magic else detect_magic(file_path)
    if magic is None:
        return None  # Can't determine actual type

    # Confidence gating: skip if Magika is uncertain (but always trust legacy
    # fallback matches which have score == 1.0)
    if magic.score < min_confidence:
        return None

    if _is_valid_magika_2_text_label(file_path, ext, magic):
        return None

    actual_family = magic.content_family

    # Magika can call short structured text an archive (notably a Snap archive
    # at the lower STRICT confidence threshold). Suppress only an uncertain
    # model result after confirming that the whole file parses as JSON/YAML.
    if (
        expected_family in _TEXT_COMPATIBLE_FAMILIES
        and actual_family == "archive"
        and magic.score < _ARCHIVE_TEXT_CONFLICT_CONFIDENCE_FLOOR
        and _is_structured_text_without_conflicting_magic(file_path, ext)
    ):
        return None

    # --- Group-level mismatch detection ---

    # Families match exactly → no group-level mismatch
    if expected_family == actual_family:
        pass  # Fall through to label-level check for text files
    # Magika identifies OOXML by its semantic document family, while the
    # deterministic fallback identifies the same bytes as their ZIP container.
    # An exact extension + Magika label/MIME match is therefore compatible.
    elif _is_matching_ooxml_document(ext, magic):
        return None
    # Text-compatible: both sides are text-like (text ↔ code)
    elif expected_family in _TEXT_COMPATIBLE_FAMILIES and actual_family in _TEXT_COMPATIBLE_FAMILIES:
        pass  # Fall through to label-level check
    else:
        # True group-level mismatch — apply severity rules
        return _severity_for_group_mismatch(
            file_path,
            ext,
            expected_family,
            actual_family,
            magic,
            allow_script_shebang_text_extensions=allow_script_shebang_text_extensions,
            shebang_compatible_extensions=shebang_exts,
        )

    # --- Label-level mismatch detection (text/code files only) ---
    if expected_family in _TEXT_COMPATIBLE_FAMILIES and actual_family in _TEXT_COMPATIBLE_FAMILIES:
        return _check_text_label_mismatch(file_path, ext, magic)

    return None


def _is_matching_ooxml_document(ext: str, magic: MagicMatch) -> bool:
    identity = _OOXML_DOCUMENT_IDENTITIES.get(ext)
    if identity is None:
        return False
    content_type, mime_type = identity
    return magic.content_type == content_type and (not magic.mime_type or magic.mime_type == mime_type)


def _severity_for_group_mismatch(
    file_path: Path,
    ext: str,
    expected_family: str,
    actual_family: str,
    magic: MagicMatch,
    allow_script_shebang_text_extensions: bool = True,
    shebang_compatible_extensions: set[str] | frozenset[str] | None = None,
) -> tuple[str, str, MagicMatch] | None:
    """Determine severity for a group-level family mismatch."""
    name = file_path.name
    shebang_exts = (
        set(shebang_compatible_extensions)
        if shebang_compatible_extensions is not None
        else set(_DEFAULT_SHEBANG_COMPATIBLE_EXTENSIONS)
    )

    # Shebang scripts are legitimate for script-like extensions (e.g. .js with
    # "#!/usr/bin/env node"). Treat these as compatible, not deceptive.
    if (
        allow_script_shebang_text_extensions
        and expected_family in _TEXT_COMPATIBLE_FAMILIES
        and actual_family == "executable"
        and ext in shebang_exts
        and magic.content_type.startswith("executable/script")
        and (ext not in _SHEBANG_INTERPRETERS or _shebang_matches_extension(file_path, ext))
    ):
        return None

    # Text/code extension but actually executable → CRITICAL
    if expected_family in _TEXT_COMPATIBLE_FAMILIES and actual_family == "executable":
        return (
            "CRITICAL",
            f"File '{name}' claims to be a text/code file ({ext}) but is actually "
            f"an executable ({magic.description}). This is a strong indicator of "
            f"intentional deception.",
            magic,
        )

    # Text/code extension but actually archive → HIGH
    if expected_family in _TEXT_COMPATIBLE_FAMILIES and actual_family == "archive":
        return (
            "HIGH",
            f"File '{name}' claims to be a text/code file ({ext}) but is actually "
            f"an archive ({magic.description}). This may hide embedded files.",
            magic,
        )

    # Image extension but actually executable → CRITICAL
    if expected_family == "image" and actual_family == "executable":
        return (
            "CRITICAL",
            f"File '{name}' claims to be an image ({ext}) but is actually "
            f"an executable ({magic.description}). This is a strong indicator of "
            f"intentional deception.",
            magic,
        )

    # Image extension but actually archive → HIGH
    if expected_family == "image" and actual_family == "archive":
        return (
            "HIGH",
            f"File '{name}' claims to be an image ({ext}) but is actually "
            f"an archive ({magic.description}). This may be an attempt to hide "
            f"embedded files.",
            magic,
        )

    # Document extension but actually executable → CRITICAL
    if expected_family == "document" and actual_family == "executable":
        return (
            "CRITICAL",
            f"File '{name}' claims to be a document ({ext}) but is actually "
            f"an executable ({magic.description}). This is a strong indicator of "
            f"intentional deception.",
            magic,
        )

    # Any non-text file claiming to be something it isn't with executable content
    if actual_family == "executable" and expected_family in ("image", "document", "font"):
        return (
            "CRITICAL",
            f"File '{name}' claims to be a {expected_family} ({ext}) but is actually "
            f"an executable ({magic.description}).",
            magic,
        )

    # Generic mismatch
    return (
        "MEDIUM",
        f"File '{name}' extension ({ext}, expected {expected_family}) does not match "
        f"its actual content type ({magic.description}, {actual_family}).",
        magic,
    )


def _check_text_label_mismatch(
    file_path: Path,
    ext: str,
    magic: MagicMatch,
) -> tuple[str, str, MagicMatch] | None:
    """
    Check for label-level mismatch within text/code files.

    E.g., a .py file detected as shell, or a .json file detected as XML.
    """
    expected_labels = _EXTENSION_EXPECTED_LABELS.get(ext)
    if expected_labels is None:
        return None  # No label expectation for this extension

    # Extract label from the Magika content_type (e.g., "code/shell" → "shell")
    actual_label = magic.content_type.split("/", 1)[-1] if "/" in magic.content_type else magic.content_type

    if actual_label in expected_labels:
        return None  # Label matches expectation

    # Benign aliases: e.g., .txt detected as "ini" or "markdown" is low-risk
    # Don't flag generic text detections for code files
    _BENIGN_TEXT_LABELS = frozenset(
        {
            "txt",
            "txtascii",
            "txtutf8",
            "txtutf16",
            "randomascii",
            "randomtxt",
            "empty",
        }
    )
    if actual_label in _BENIGN_TEXT_LABELS:
        return None

    # Short YAML mappings can also resemble textproto to Magika. A weak model
    # label is not enough to contradict a complete, valid YAML document.
    if (
        ext in {".yaml", ".yml"}
        and actual_label == "textproto"
        and magic.score < _ARCHIVE_TEXT_CONFLICT_CONFIDENCE_FLOOR
        and _is_structured_text_without_conflicting_magic(file_path, ext)
    ):
        return None

    name = file_path.name
    if ext in _MARKDOWN_EXTENSIONS:
        # Markdown is a container for other text formats, so a text or code label here
        # is not the disguise this check exists to catch. A SKILL.md must open with YAML
        # frontmatter, and a short skill reads to Magika as mostly YAML: on 200,000 real
        # published skills that alone was 85% of every FILE_MAGIC_MISMATCH, the largest
        # single source of MEDIUM findings. Binary content in a .md file never reaches
        # this function -- it is a family mismatch and keeps its severity.
        if actual_label == "yaml":
            return None
        return (
            "LOW",
            f"Markdown file '{name}' reads mostly as {magic.description} ({actual_label}). Markdown "
            "commonly embeds code, so this is reported for visibility rather than as obfuscation.",
            magic,
        )
    return (
        "MEDIUM",
        f"File '{name}' extension ({ext}) suggests one format but Magika detected "
        f"a different text format: {magic.description} ({actual_label}). "
        f"This may indicate content obfuscation or a misnamed file.",
        magic,
    )
