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
File utility functions.
"""

import codecs
import io
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path


class FileValidationError(Exception):
    """Raised by :func:`read_text_strict` when a file is not valid UTF-8 text."""

    def __init__(
        self,
        message: str,
        *,
        size_bytes: int | None = None,
        limit_bytes: int | None = None,
    ) -> None:
        super().__init__(message)
        self.size_bytes = size_bytes
        self.limit_bytes = limit_bytes


def resolve_path_within_root(
    path: str | Path,
    *,
    root: str | Path,
    must_exist: bool = True,
) -> Path:
    """Resolve *path* and require it to remain within *root*.

    Both paths are resolved through symlinks before comparison.  This helper
    is intentionally strict for package-controlled paths: absolute paths,
    ``..`` components, and symlinks are allowed only when their resolved
    target remains inside the selected package root.
    """

    raw_path = os.fspath(path)
    raw_root = os.fspath(root)
    if "\x00" in raw_path or "\x00" in raw_root:
        raise FileValidationError("Path contains a null byte")
    try:
        # CodeQL models this exact normalize-then-prefix-check sequence as a
        # safe path boundary. Keep the separator in the prefix so a sibling
        # such as ``/allowed-sibling`` cannot match ``/allowed``.
        normalized_root = os.path.normcase(os.path.realpath(os.path.expanduser(raw_root)))
        normalized_path = os.path.normcase(os.path.realpath(os.path.expanduser(raw_path)))
    except (OSError, RuntimeError, ValueError) as exc:
        raise FileValidationError(f"Failed to resolve path: {exc}") from exc
    root_prefix = normalized_root if normalized_root.endswith(os.sep) else normalized_root + os.sep
    if normalized_path == normalized_root:
        safe_path = normalized_root
    elif normalized_path.startswith(root_prefix):
        safe_path = normalized_path
    else:
        raise FileValidationError(f"Path escapes allowed root: {normalized_path}")

    resolved_root = Path(normalized_root)
    resolved_path = Path(safe_path)
    if not resolved_root.is_dir():
        raise FileValidationError(f"Path root is not a directory: {resolved_root}")
    if must_exist and not resolved_path.exists():
        raise FileValidationError(f"Path does not exist: {resolved_path}")
    return resolved_path


def read_text_strict(
    path: Path,
    *,
    max_size_bytes: int | None = None,
    root: str | Path | None = None,
) -> str:
    """Read *path* as strict UTF-8 text, rejecting binary content.

    Raises :class:`FileValidationError` when the file is too large, contains
    NUL bytes, or is not valid UTF-8.  The ``utf-8-sig`` codec is used so that
    a leading BOM is silently stripped.
    """
    try:
        candidate = (
            resolve_path_within_root(path, root=root, must_exist=True)
            if root is not None
            else Path(os.path.realpath(os.path.expanduser(os.fspath(path))))
        )
        candidate_metadata = candidate.stat()
        if not stat.S_ISREG(candidate_metadata.st_mode):
            raise FileValidationError(f"Path is not a regular file: {candidate}")
        with candidate.open("rb") as handle:
            # Reject an already-oversized file from descriptor metadata before
            # reading any package-controlled bytes. The bounded read also
            # protects against a file growing after the fstat check.
            descriptor = os.fstat(handle.fileno())
            if not stat.S_ISREG(descriptor.st_mode):
                raise FileValidationError(f"Path is not a regular file: {candidate}")
            size_bytes = descriptor.st_size
            if max_size_bytes is not None and size_bytes > max_size_bytes:
                raise FileValidationError(
                    f"{path.name} exceeds maximum size ({max_size_bytes} bytes): {path}",
                    size_bytes=size_bytes,
                    limit_bytes=max_size_bytes,
                )
            raw = handle.read() if max_size_bytes is None else handle.read(max_size_bytes + 1)
    except FileValidationError:
        raise
    except OSError as e:
        raise FileValidationError(f"Failed to read {path.name}: {e}") from e
    if max_size_bytes is not None and len(raw) > max_size_bytes:
        raise FileValidationError(
            f"{path.name} exceeds maximum size ({max_size_bytes} bytes): {path}",
            size_bytes=len(raw),
            limit_bytes=max_size_bytes,
        )
    if b"\x00" in raw:
        raise FileValidationError(f"{path.name} contains null bytes (binary content is not allowed): {path}")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise FileValidationError(f"{path.name} is not valid UTF-8: {path} ({e})") from e


# Decoding these takes time quadratic in the input (12 s for 400 KB), and no real source file declares them.
_SLOW_SOURCE_CODECS = frozenset({"idna", "punycode"})
# Small enough that the quadratic codecs above finish in well under a second.
_MAX_SLOW_CODEC_BYTES = 256 * 1024
_MAX_CODEC_NAME_CHARS = 64

# The PEP 263 declaration, as CPython's tokenizer matches it: on bytes, before any decoding.
_CODING_DECLARATION_RE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_BLANK_OR_COMMENT_RE = re.compile(rb"^[ \t\f]*(?:#|$)")
_SOURCE_NEWLINE_RE = re.compile(rb"\r\n|\r|\n")
# Every printable ASCII character, plus sequences that the escape codecs replace.
_ASCII_PROBE = bytes(range(0x20, 0x7F)) + b"\t\n\\x41\\u0041\\101"
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]+")
_WORD_RE = re.compile(r"\w+")


@dataclass(frozen=True)
class PythonSourceViews:
    """What Python may run when a source file declares an encoding other than UTF-8.

    Running a file and importing it decode it differently: a run decodes only the
    lines after the declaration, an import decodes the whole file. A payload can
    therefore be visible in one text and not in another.
    """

    declared: str
    # Every text that differs from ``primary`` in a way that can change what runs, as ``(label, text)``.
    views: tuple[tuple[str, str], ...] = ()
    # The text to use for the file itself, or None when it is not readable as text at all.
    primary: str | None = None
    # True for a codec that leaves plain ASCII unchanged, such as latin-1 or gbk.
    keeps_ascii: bool = False
    # Why the declared encoding cannot be used, or None when it decodes.
    problem: str | None = None
    # True when Python may be able to decode the file although this function did not.
    undecided: bool = False


def _declared_source_encoding(raw: bytes) -> tuple[str | None, int]:
    """Return the encoding *raw* declares and the offset just after that line."""
    offset = len(codecs.BOM_UTF8) if raw.startswith(codecs.BOM_UTF8) else 0
    for _ in range(2):
        newline = _SOURCE_NEWLINE_RE.search(raw, offset)
        line = raw[offset : newline.start() if newline else len(raw)]
        next_offset = newline.end() if newline else len(raw)
        match = _CODING_DECLARATION_RE.match(line)
        if match:
            return match.group(1).decode("ascii"), next_offset
        if newline is None or not _BLANK_OR_COMMENT_RE.match(line):
            return None, 0
        offset = next_offset
    return None, 0


def _is_utf8_declaration(name: str) -> bool:
    """Apply the same aliasing as CPython's ``get_normal_name``, plus the registered UTF-8 name."""
    normalized = name[:12].lower().replace("_", "-")
    if normalized == "utf-8" or normalized.startswith("utf-8-"):
        return True
    return name.lower().replace("_", "-") == "utf8"


def _source_codec_name(name: str) -> str | None:
    """Return the registered name of a codec that Python accepts for source files."""
    # Python reads only the start of these names, whatever follows.
    normalized = name[:12].lower().replace("_", "-")
    for alias in ("latin-1", "iso-8859-1", "iso-latin-1"):
        if normalized == alias or normalized.startswith(alias + "-"):
            return "iso8859-1"
    if len(name) > _MAX_CODEC_NAME_CHARS:
        return None
    try:
        info = codecs.lookup(name)
    except (LookupError, ValueError, UnicodeError):
        return None
    return info.name if getattr(info, "_is_text_encoding", True) else None


def _codec_keeps_ascii(codec: str) -> bool:
    if codec in _SLOW_SOURCE_CODECS:
        return False
    try:
        return _ASCII_PROBE.decode(codec) == _ASCII_PROBE.decode("ascii")
    except (UnicodeError, LookupError, ValueError):
        return False


def _can_run_differently(first: str, second: str) -> bool:
    """Return True unless two decodings of one file differ only in non-ASCII text.

    Python treats identifiers that NFKC-normalize to the same name as equal, so a
    fullwidth ``eval`` counts as a difference too.
    """
    if _NON_ASCII_RE.sub("", first) != _NON_ASCII_RE.sub("", second):
        return True
    return any(
        not word.isascii() and unicodedata.normalize("NFKC", word).isascii()
        for text in (first, second)
        for word in _WORD_RE.findall(text)
    )


def _universal_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def python_source_views(raw: bytes) -> PythonSourceViews | None:
    """Decode *raw* in every way Python may decode it, or return None for plain UTF-8 source.

    Takes time linear in the size of *raw*.
    """
    if b"coding" not in raw:
        return None
    declared, body_offset = _declared_source_encoding(raw)
    if declared is None or _is_utf8_declaration(declared):
        return None

    if b"\x00" in raw:
        return PythonSourceViews(declared, problem="the file contains NUL bytes")
    shown: str | None
    try:
        shown = _universal_newlines(raw.decode("utf-8-sig"))
    except UnicodeDecodeError:
        shown = None

    label = re.sub(r"[^a-z0-9]+", "-", declared[:_MAX_CODEC_NAME_CHARS].lower()).strip("-") or "unknown"
    codec = _source_codec_name(declared)
    if codec is None:
        return PythonSourceViews(declared, primary=shown, problem="Python has no such source encoding")
    if raw.startswith(codecs.BOM_UTF8):
        return PythonSourceViews(declared, primary=shown, problem="it contradicts the file's UTF-8 byte order mark")

    head, body = raw[:body_offset], raw[body_offset:]
    run_text: str | None = None
    import_text: str | None = None
    undecided = False
    if codec == "idna":
        # Decodes to itself unless it holds an encoded label, which no source file does.
        undecided = b"xn--" in raw.lower()
    elif codec in _SLOW_SOURCE_CODECS:
        # An import can never decode punycode: Python ends the source with a newline, which punycode rejects.
        if len(raw) > _MAX_SLOW_CODEC_BYTES:
            undecided = True
        else:
            run_text = _decode_in_chunks(body, codec)
    else:
        run_text = _decode_source(body, codec)
        import_text = _decode_source(raw, codec)
    keeps_ascii = _codec_keeps_ascii(codec)
    if run_text is not None:
        run_text = _universal_newlines(head.decode("utf-8", "replace")) + run_text

    problem = None
    if undecided:
        problem = "the scanner does not decode it"
    elif run_text is None and import_text is None and codec != "idna":
        problem = "the file is not valid in it"

    primary = shown if shown is not None else import_text if import_text is not None else run_text
    views: list[tuple[str, str]] = []
    if primary is not None:
        candidates = [(f"decoded-{label}", run_text), (f"decoded-{label}-import", import_text)]
        if shown is None:
            candidates.append(("raw-bytes", _universal_newlines(raw.decode("utf-8", "replace"))))
        kept = [primary]
        for name, text in candidates:
            if text is None or text in kept:
                continue
            if keeps_ascii and not any(_can_run_differently(other, text) for other in kept[:1]):
                continue
            kept.append(text)
            views.append((name, text))
    return PythonSourceViews(
        declared,
        views=tuple(views),
        primary=primary,
        keeps_ascii=keeps_ascii,
        problem=problem,
        undecided=undecided,
    )


def _decode_source(raw: bytes, codec: str) -> str | None:
    """Strictly decode *raw*, or return None when Python would refuse the result."""
    try:
        text = raw.decode(codec)
        text.encode("utf-8")
    except (UnicodeError, LookupError, ValueError):
        return None
    # Python refuses NUL bytes too, except in some 3.11 releases, which stop reading the line there.
    return _universal_newlines(text).replace("\x00", " ")


def _decode_in_chunks(raw: bytes, codec: str) -> str | None:
    """Decode *raw* as Python's file reader does, for a codec whose result depends on the chunk size."""
    try:
        with io.TextIOWrapper(io.BytesIO(raw), encoding=codec) as reader:
            text = "".join(reader)
        text.encode("utf-8")
    except (UnicodeError, LookupError, ValueError):
        return None
    return text.replace("\x00", " ")


def read_python_source(path: Path, *, max_size_bytes: int | None = None) -> str | None:
    """Decode a Python source file using the encoding Python itself would use.

    Python reads source as UTF-8 unless a PEP 263 declaration (for example
    ``# -*- coding: latin-1 -*-``) on the first or second line names another
    encoding. Returns ``None`` when the file is larger than ``max_size_bytes``,
    when it cannot be read or decoded that way, or when Python would refuse the
    decoded text, so such files stay binary. Use :func:`python_source_views` to
    get every text that Python may run.
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read() if max_size_bytes is None else handle.read(max_size_bytes + 1)
    except OSError:
        return None
    if (max_size_bytes is not None and len(raw) > max_size_bytes) or b"\x00" in raw:
        return None
    declared, _ = _declared_source_encoding(raw)
    if declared is None or _is_utf8_declaration(declared):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None
    codec = _source_codec_name(declared)
    if codec is None or codec in _SLOW_SOURCE_CODECS or raw.startswith(codecs.BOM_UTF8):
        return None
    try:
        text = raw.decode(codec)
        text.encode("utf-8")
    except (UnicodeError, LookupError, ValueError):
        return None
    return None if "\x00" in text else text


def read_file_safe(file_path: Path, max_size_mb: int = 10) -> str | None:
    """
    Safely read a file with size limit.

    Args:
        file_path: Path to file
        max_size_mb: Maximum file size in MB

    Returns:
        File content or None if unreadable
    """
    try:
        max_bytes = max_size_mb * 1024 * 1024
        return read_text_strict(file_path, max_size_bytes=max_bytes)
    except (FileValidationError, OSError, UnicodeDecodeError):
        return None


def get_file_type(file_path: Path) -> str:
    """
    Determine file type from extension.

    Args:
        file_path: Path to file

    Returns:
        File type string
    """
    suffix = file_path.suffix.lower()

    type_mapping = {
        ".py": "python",
        ".sh": "bash",
        ".bash": "bash",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".md": "markdown",
        ".markdown": "markdown",
        ".exe": "binary",
        ".so": "binary",
        ".dylib": "binary",
        ".dll": "binary",
        ".bin": "binary",
        ".pkl": "binary",
        ".pickle": "binary",
    }

    return type_mapping.get(suffix, "other")


def is_binary_file(file_path: Path) -> bool:
    """
    Check if file is binary.

    Args:
        file_path: Path to file

    Returns:
        True if binary
    """
    return get_file_type(file_path) == "binary"
