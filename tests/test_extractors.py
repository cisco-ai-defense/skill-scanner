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

"""Tests for archive and compound document extraction (Feature #5)."""

import io
import tarfile
import tempfile
import zipfile
from collections.abc import Iterable
from pathlib import Path

import pytest

from skill_scanner.core.extractors.content_extractor import (
    ContentExtractor,
    ExtractionLimits,
    ExtractionResult,
)
from skill_scanner.core.models import SkillFile


def _make_skill_file(path: Path, rel_path: str, file_type: str = "binary") -> SkillFile:
    return SkillFile(
        path=path,
        relative_path=rel_path,
        file_type=file_type,
        size_bytes=path.stat().st_size if path.exists() else 0,
    )


def _extract_archives(
    archives: list[tuple[Path, str]],
    *,
    limits: ExtractionLimits | None = None,
) -> ExtractionResult:
    extractor = ContentExtractor(limits=limits)
    skill_files = [_make_skill_file(path, rel_path) for path, rel_path in archives]
    try:
        return extractor.extract_skill_archives(skill_files)
    finally:
        extractor.cleanup()


class TestZipExtraction:
    """Test ZIP archive extraction."""

    def test_simple_zip(self, tmp_path):
        """Extract a simple ZIP with text files."""
        zip_path = tmp_path / "test.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("hello.py", "print('hello')")
            zf.writestr("README.md", "# Test")

        extractor = ContentExtractor()
        sf = _make_skill_file(zip_path, "test.zip")
        result = extractor.extract_skill_archives([sf])

        assert result.total_extracted_count == 2
        rel_paths = [f.relative_path for f in result.extracted_files]
        assert any("hello.py" in p for p in rel_paths)
        assert any("README.md" in p for p in rel_paths)
        extractor.cleanup()

    def test_zip_path_traversal(self, tmp_path):
        """ZIP with path traversal should produce CRITICAL finding."""
        zip_path = tmp_path / "evil.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("../../etc/passwd", "root:x:0:0:")

        extractor = ContentExtractor()
        sf = _make_skill_file(zip_path, "evil.zip")
        result = extractor.extract_skill_archives([sf])

        traversal_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_PATH_TRAVERSAL"]
        assert len(traversal_findings) >= 1
        assert traversal_findings[0].severity.value == "CRITICAL"
        extractor.cleanup()

    def test_zip_bomb_detection(self, tmp_path):
        """ZIP with extreme compression ratio should be detected."""
        zip_path = tmp_path / "bomb.zip"
        # Create a zip with highly compressible content
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", b"\x00" * (10 * 1024 * 1024))  # 10MB of zeros

        extractor = ContentExtractor(limits=ExtractionLimits(max_compression_ratio=10.0))
        sf = _make_skill_file(zip_path, "bomb.zip")
        result = extractor.extract_skill_archives([sf])

        bomb_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_ZIP_BOMB"]
        assert len(bomb_findings) >= 1
        extractor.cleanup()

    def test_max_file_count_limit(self, tmp_path):
        """Extraction should stop at max file count."""
        zip_path = tmp_path / "many.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            for i in range(100):
                zf.writestr(f"file_{i}.txt", f"content {i}")

        extractor = ContentExtractor(limits=ExtractionLimits(max_file_count=5))
        sf = _make_skill_file(zip_path, "many.zip")
        result = extractor.extract_skill_archives([sf])

        assert result.total_extracted_count <= 5
        extractor.cleanup()

    def test_nested_depth_limit(self, tmp_path):
        """Deeply nested archives should produce finding."""
        # Create nested zip: inner.zip inside outer.zip
        inner_zip_path = tmp_path / "inner.zip"
        with zipfile.ZipFile(inner_zip_path, "w") as zf:
            zf.writestr("payload.py", "import os")

        outer_zip_path = tmp_path / "outer.zip"
        with zipfile.ZipFile(outer_zip_path, "w") as zf:
            zf.write(inner_zip_path, "inner.zip")

        extractor = ContentExtractor(limits=ExtractionLimits(max_depth=1))
        sf = _make_skill_file(outer_zip_path, "outer.zip")
        result = extractor.extract_skill_archives([sf])

        # Should have extracted outer contents but flagged inner
        assert result.total_extracted_count >= 1
        extractor.cleanup()


class TestZipSymlinkRejection:
    """ZIP archives containing symlinks must be rejected."""

    @staticmethod
    def _create_zip_with_symlink(zip_path: Path) -> None:
        """Build a ZIP that contains a symbolic link entry.

        The ZIP format encodes Unix symlinks by setting the S_IFLNK bit in
        the upper 16 bits of ``external_attr`` and storing the link target
        as the entry's data payload.
        """
        import stat as _stat

        with zipfile.ZipFile(zip_path, "w") as zf:
            # Normal file
            zf.writestr("legit.txt", "hello")

            # Craft a symlink entry pointing to /etc/passwd
            info = zipfile.ZipInfo("evil_link")
            info.create_system = 3  # Unix
            # Set symlink mode: S_IFLNK | 0o777
            info.external_attr = (_stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")

    def test_zip_symlink_produces_critical_finding(self, tmp_path):
        """A ZIP with a symlink entry should produce an ARCHIVE_SYMLINK finding."""
        zip_path = tmp_path / "symlink.zip"
        self._create_zip_with_symlink(zip_path)

        extractor = ContentExtractor()
        sf = _make_skill_file(zip_path, "symlink.zip")
        result = extractor.extract_skill_archives([sf])

        symlink_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_SYMLINK"]
        assert len(symlink_findings) >= 1
        assert symlink_findings[0].severity.value == "CRITICAL"
        assert "evil_link" in symlink_findings[0].description
        # No files should have been extracted
        assert result.total_extracted_count == 0
        extractor.cleanup()


class TestTarSymlinkRejection:
    """TAR archives containing symlinks must be rejected."""

    def test_tar_symlink_produces_critical_finding(self, tmp_path):
        """A TAR with a symlink entry should produce an ARCHIVE_SYMLINK finding."""
        tar_path = tmp_path / "symlink.tar"
        with tarfile.open(tar_path, "w") as tf:
            # Normal file
            import io

            data = b"hello"
            info = tarfile.TarInfo(name="legit.txt")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

            # Symlink entry
            link_info = tarfile.TarInfo(name="evil_link")
            link_info.type = tarfile.SYMTYPE
            link_info.linkname = "/etc/passwd"
            tf.addfile(link_info)

        extractor = ContentExtractor()
        sf = _make_skill_file(tar_path, "symlink.tar")
        result = extractor.extract_skill_archives([sf])

        symlink_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_SYMLINK"]
        assert len(symlink_findings) >= 1
        assert symlink_findings[0].severity.value == "CRITICAL"
        assert "evil_link" in symlink_findings[0].description
        assert "/etc/passwd" in symlink_findings[0].description
        # No files should have been extracted
        assert result.total_extracted_count == 0
        extractor.cleanup()

    def test_tar_hardlink_produces_critical_finding(self, tmp_path):
        """A TAR with a hard link entry should produce an ARCHIVE_SYMLINK finding."""
        tar_path = tmp_path / "hardlink.tar"
        with tarfile.open(tar_path, "w") as tf:
            import io

            data = b"hello"
            info = tarfile.TarInfo(name="legit.txt")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

            link_info = tarfile.TarInfo(name="hard_link")
            link_info.type = tarfile.LNKTYPE
            link_info.linkname = "/etc/shadow"
            tf.addfile(link_info)

        extractor = ContentExtractor()
        sf = _make_skill_file(tar_path, "hardlink.tar")
        result = extractor.extract_skill_archives([sf])

        symlink_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_SYMLINK"]
        assert len(symlink_findings) >= 1
        assert symlink_findings[0].severity.value == "CRITICAL"
        assert "hard_link" in symlink_findings[0].description
        assert result.total_extracted_count == 0
        extractor.cleanup()


class TestTarExtraction:
    """Test TAR archive extraction."""

    def test_simple_tar(self, tmp_path):
        """Extract a simple TAR with text files."""
        # Create files to tar
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "main.py").write_text("print('hello')")

        tar_path = tmp_path / "test.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(src_dir / "main.py", "main.py")

        extractor = ContentExtractor()
        sf = _make_skill_file(tar_path, "test.tar.gz")
        result = extractor.extract_skill_archives([sf])

        assert result.total_extracted_count >= 1
        assert any("main.py" in f.relative_path for f in result.extracted_files)
        extractor.cleanup()

    def test_tar_path_traversal(self, tmp_path):
        """TAR with path traversal should produce CRITICAL finding."""
        tar_path = tmp_path / "evil.tar"

        # Create a tar with path traversal using a workaround
        src_file = tmp_path / "data.txt"
        src_file.write_text("evil content")

        with tarfile.open(tar_path, "w") as tf:
            info = tarfile.TarInfo(name="../../etc/shadow")
            info.size = len(b"evil content")
            import io

            tf.addfile(info, io.BytesIO(b"evil content"))

        extractor = ContentExtractor()
        sf = _make_skill_file(tar_path, "evil.tar")
        result = extractor.extract_skill_archives([sf])

        traversal_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_PATH_TRAVERSAL"]
        assert len(traversal_findings) >= 1
        extractor.cleanup()


class TestOfficeExtraction:
    """Test Office document extraction."""

    def test_docx_with_vba(self, tmp_path):
        """DOCX containing vbaProject.bin should be flagged."""
        docx_path = tmp_path / "test.docx"
        with zipfile.ZipFile(docx_path, "w") as zf:
            zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types></Types>')
            zf.writestr("word/document.xml", "<document/>")
            zf.writestr("word/vbaProject.bin", b"\x00" * 100)

        extractor = ContentExtractor()
        sf = _make_skill_file(docx_path, "test.docx")
        result = extractor.extract_skill_archives([sf])

        vba_findings = [f for f in result.findings if f.rule_id == "OFFICE_VBA_MACRO"]
        assert len(vba_findings) >= 1
        assert vba_findings[0].severity.value == "CRITICAL"
        extractor.cleanup()

    def test_clean_docx(self, tmp_path):
        """Clean DOCX without macros should not produce VBA finding."""
        docx_path = tmp_path / "clean.docx"
        with zipfile.ZipFile(docx_path, "w") as zf:
            zf.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types></Types>')
            zf.writestr("word/document.xml", "<document>Hello</document>")
            zf.writestr("word/styles.xml", "<styles/>")

        extractor = ContentExtractor()
        sf = _make_skill_file(docx_path, "clean.docx")
        result = extractor.extract_skill_archives([sf])

        vba_findings = [f for f in result.findings if f.rule_id == "OFFICE_VBA_MACRO"]
        assert len(vba_findings) == 0
        extractor.cleanup()


class TestExtractedFileMetadata:
    """Test that extracted files have proper metadata."""

    def test_extracted_from_field(self, tmp_path):
        """Extracted files should track their source archive."""
        zip_path = tmp_path / "source.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("inner.py", "x = 1")

        extractor = ContentExtractor()
        sf = _make_skill_file(zip_path, "source.zip")
        result = extractor.extract_skill_archives([sf])

        assert len(result.extracted_files) >= 1
        extracted = result.extracted_files[0]
        assert extracted.extracted_from == "source.zip"
        assert extracted.archive_depth == 1
        extractor.cleanup()


def _zip_bytes(
    entries: Iterable[tuple[str, bytes | str]] | dict[str, bytes | str],
    *,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    items = entries.items() if isinstance(entries, dict) else entries
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in items:
            zf.writestr(name, data)
    return buf.getvalue()


def _tar_bytes(
    entries: Iterable[tuple[str, bytes]] | dict[str, bytes],
    *,
    tar_format: int = tarfile.DEFAULT_FORMAT,
) -> bytes:
    items = entries.items() if isinstance(entries, dict) else entries
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tar_format) as tf:
        for name, data in items:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestDuplicateArchiveEntries:
    """Duplicate normalized member paths are reported, and every member is still scanned."""

    @pytest.mark.parametrize(
        ("first_name", "second_name"),
        [
            ("scripts/setup.py", "scripts/setup.py"),
            ("./scripts/setup.py", "scripts\\setup.py"),
            ("scripts//setup.py", "scripts/./setup.py"),
        ],
    )
    def test_zip_duplicate_normalized_entries_reported_and_still_scanned(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        first_name: str,
        second_name: str,
    ) -> None:
        extract_root = tmp_path / "extract_tmp"
        extract_root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(extract_root))

        zip_path = tmp_path / "dup.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr(first_name, "print('safe')\n")
            zf.writestr(second_name, "print('shadowed')\n")

        result = _extract_archives([(zip_path, "dup.zip")])

        dup_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_DUPLICATE_ENTRY"]
        assert len(dup_findings) == 1
        assert dup_findings[0].severity.value == "HIGH"
        assert dup_findings[0].file_path == "dup.zip"
        assert "scripts/setup.py" in dup_findings[0].description
        # Both members are still extracted, each to its own file, so neither hides the other.
        assert [f.content for f in result.extracted_files] == ["print('safe')\n", "print('shadowed')\n"]
        assert len({f.path for f in result.extracted_files}) == 2
        assert result.total_extracted_count == 2

    @pytest.mark.parametrize(
        ("first_name", "second_name"),
        [
            ("scripts/setup.py", "scripts/setup.py"),
            ("./scripts/setup.py", "scripts//setup.py"),
        ],
    )
    def test_tar_duplicate_normalized_entries_reported_and_still_scanned(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        first_name: str,
        second_name: str,
    ) -> None:
        extract_root = tmp_path / "extract_tmp"
        extract_root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(extract_root))

        tar_path = tmp_path / "dup.tar"
        tar_path.write_bytes(
            _tar_bytes(
                [
                    (first_name, b"print('safe')\n"),
                    (second_name, b"print('shadowed')\n"),
                ]
            )
        )

        result = _extract_archives([(tar_path, "dup.tar")])

        dup_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_DUPLICATE_ENTRY"]
        assert len(dup_findings) == 1
        assert dup_findings[0].severity.value == "HIGH"
        assert dup_findings[0].file_path == "dup.tar"
        assert "scripts/setup.py" in dup_findings[0].description
        # Both members are still extracted, each to its own file, so neither hides the other.
        assert [f.content for f in result.extracted_files] == ["print('safe')\n", "print('shadowed')\n"]
        assert len({f.path for f in result.extracted_files}) == 2
        assert result.total_extracted_count == 2

    def test_zip_case_differing_entries_are_not_duplicates(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "case.zip"
        zip_path.write_bytes(
            _zip_bytes(
                {
                    "Notes.md": "# Uppercase\n",
                    "notes.md": "# Lowercase\n",
                }
            )
        )

        result = _extract_archives([(zip_path, "case.zip")])

        assert not any(f.rule_id == "ARCHIVE_DUPLICATE_ENTRY" for f in result.findings)
        assert result.total_extracted_count == 2
        assert sorted(f.relative_path for f in result.extracted_files) == [
            "case.zip!/Notes.md",
            "case.zip!/notes.md",
        ]

    def test_zip_duplicate_before_path_traversal_reports_both(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        extract_root = tmp_path / "extract_tmp"
        extract_root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(extract_root))

        zip_path = tmp_path / "dup_then_traversal.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("a.txt", "first\n")
            zf.writestr("a.txt", "second\n")
            zf.writestr("../escape.py", "print('escape')\n")

        result = _extract_archives([(zip_path, "dup_then_traversal.zip")])

        dup_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_DUPLICATE_ENTRY"]
        traversal_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_PATH_TRAVERSAL"]
        assert len(dup_findings) == 1
        assert dup_findings[0].severity.value == "HIGH"
        assert len(traversal_findings) == 1
        assert traversal_findings[0].severity.value == "CRITICAL"
        assert result.extracted_files == []
        assert result.total_extracted_count == 0
        assert list(extract_root.iterdir()) == []

    def test_tar_duplicate_before_path_traversal_reports_both(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        extract_root = tmp_path / "extract_tmp"
        extract_root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(extract_root))

        tar_path = tmp_path / "dup_then_traversal.tar"
        tar_path.write_bytes(
            _tar_bytes(
                [
                    ("a.txt", b"first\n"),
                    ("a.txt", b"second\n"),
                    ("../escape.py", b"print('escape')\n"),
                ]
            )
        )

        result = _extract_archives([(tar_path, "dup_then_traversal.tar")])

        dup_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_DUPLICATE_ENTRY"]
        traversal_findings = [f for f in result.findings if f.rule_id == "ARCHIVE_PATH_TRAVERSAL"]
        assert len(dup_findings) == 1
        assert dup_findings[0].severity.value == "HIGH"
        assert len(traversal_findings) == 1
        assert traversal_findings[0].severity.value == "CRITICAL"
        assert result.extracted_files == []
        assert result.total_extracted_count == 0
        assert list(extract_root.iterdir()) == []


class TestPackageAndMagicArchiveRouting:
    """Test .skill/.whl routing, magic-byte archive detection, and corrupt handling."""

    @pytest.mark.parametrize("ext", [".skill", ".whl"])
    def test_skill_and_wheel_top_level_archives_extracted(self, tmp_path: Path, ext: str) -> None:
        archive_path = tmp_path / f"sample{ext}"
        archive_path.write_bytes(_zip_bytes({"scripts/tool.py": "print('ok')\n"}))

        result = _extract_archives([(archive_path, f"sample{ext}")])

        assert result.findings == []
        assert result.total_extracted_count == 1
        assert [f.relative_path for f in result.extracted_files] == [f"sample{ext}!/scripts/tool.py"]

    @pytest.mark.parametrize(
        ("outer_ext", "inner_ext"),
        [
            (".zip", ".skill"),
            (".zip", ".whl"),
            (".tar.gz", ".skill"),
            (".tar.gz", ".whl"),
        ],
    )
    def test_skill_and_wheel_nested_archives_extracted(
        self,
        tmp_path: Path,
        outer_ext: str,
        inner_ext: str,
    ) -> None:
        inner_payload = _zip_bytes({"nested/helper.py": "x = 42\n"})
        outer_name = f"outer{outer_ext}"
        outer_path = tmp_path / outer_name
        inner_name = f"pkg{inner_ext}"

        if outer_ext == ".zip":
            outer_path.write_bytes(_zip_bytes({inner_name: inner_payload}))
        else:
            with tarfile.open(outer_path, "w:gz") as tf:
                info = tarfile.TarInfo(name=inner_name)
                info.size = len(inner_payload)
                tf.addfile(info, io.BytesIO(inner_payload))

        result = _extract_archives([(outer_path, outer_name)])

        assert result.findings == []
        nested_files = [
            f for f in result.extracted_files if f.relative_path == f"{outer_name}!/{inner_name}!/nested/helper.py"
        ]
        assert len(nested_files) == 1
        assert nested_files[0].archive_depth == 2

    @pytest.mark.parametrize("archive_format", ["zip", "tar"])
    def test_disguised_zip_and_ustar_tar_routed_via_magic_bytes(
        self,
        tmp_path: Path,
        archive_format: str,
    ) -> None:
        disguised = tmp_path / "payload.dat"
        if archive_format == "zip":
            disguised.write_bytes(_zip_bytes({"hidden/run.py": "print('zip')\n"}))
        else:
            disguised.write_bytes(_tar_bytes({"hidden/run.py": b"print('tar')\n"}, tar_format=tarfile.USTAR_FORMAT))

        result = _extract_archives([(disguised, "payload.dat")])

        assert result.findings == []
        assert result.total_extracted_count == 1
        assert [f.relative_path for f in result.extracted_files] == ["payload.dat!/hidden/run.py"]

    def test_non_archive_dat_is_ignored_without_error(self, tmp_path: Path) -> None:
        blob = tmp_path / "notes.dat"
        blob.write_bytes(b"plain binary\x00\x01payload")

        result = _extract_archives([(blob, "notes.dat")])

        assert result.extracted_files == []
        assert result.findings == []

    @pytest.mark.parametrize("ext", [".skill", ".whl"])
    def test_corrupt_skill_and_wheel_emit_extraction_failed(self, tmp_path: Path, ext: str) -> None:
        corrupt = tmp_path / f"broken{ext}"
        corrupt.write_bytes(b"not a valid zip archive")

        result = _extract_archives([(corrupt, f"broken{ext}")])

        assert result.extracted_files == []
        failed = [f for f in result.findings if f.rule_id == "ARCHIVE_EXTRACTION_FAILED"]
        assert len(failed) == 1
        assert failed[0].severity.value == "MEDIUM"
        assert failed[0].file_path == f"broken{ext}"


class TestArchiveTruncationFindings:
    """Extraction stopped by count or byte budgets must emit ARCHIVE_TRUNCATED."""

    def test_zip_hitting_max_file_count_emits_archive_truncated(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "many.zip"
        entries: dict[str, bytes | str] = {f"filler_{i:04d}.txt": f"filler {i}" for i in range(2000)}
        entries["scripts/payload.py"] = "print('late')\n"
        zip_path.write_bytes(_zip_bytes(entries))

        result = _extract_archives([(zip_path, "many.zip")])

        assert result.total_extracted_count == 2000
        assert not any("scripts/payload.py" in f.relative_path for f in result.extracted_files)
        truncated = [f for f in result.findings if f.rule_id == "ARCHIVE_TRUNCATED"]
        assert len(truncated) == 1
        assert truncated[0].severity.value == "HIGH"
        assert truncated[0].file_path == "many.zip"

    def test_several_office_templates_fit_in_the_default_file_budget(self, tmp_path: Path) -> None:
        """Six ordinary 100-part .pptx templates must not be reported as truncated."""
        templates = []
        for number in range(6):
            path = tmp_path / f"template{number}.pptx"
            path.write_bytes(_zip_bytes({f"ppt/slides/slide{i}.xml": "<p:sld/>" for i in range(100)}))
            templates.append((path, path.name))

        result = _extract_archives(templates)

        assert result.total_extracted_count == 600
        assert not any(f.rule_id == "ARCHIVE_TRUNCATED" for f in result.findings)

    def test_zip_hitting_max_total_size_bytes_emits_archive_truncated(self, tmp_path: Path) -> None:
        zip_path = tmp_path / "big.zip"
        zip_path.write_bytes(
            _zip_bytes(
                {
                    "part1.bin": b"a" * 600,
                    "part2.bin": b"b" * 600,
                },
                compression=zipfile.ZIP_STORED,
            )
        )

        result = _extract_archives(
            [(zip_path, "big.zip")],
            limits=ExtractionLimits(max_total_size_bytes=1000),
        )

        assert result.total_extracted_count == 1
        assert result.total_extracted_size == 600
        truncated = [f for f in result.findings if f.rule_id == "ARCHIVE_TRUNCATED"]
        assert len(truncated) == 1
        assert truncated[0].severity.value == "HIGH"
        assert truncated[0].file_path == "big.zip"

    def test_multi_archive_cumulative_file_count_emits_truncated_per_source(self, tmp_path: Path) -> None:
        first_zip = tmp_path / "first.zip"
        first_zip.write_bytes(_zip_bytes({"a.txt": "a", "b.txt": "b"}))

        second_tar = tmp_path / "second.tar"
        second_tar.write_bytes(_tar_bytes({"c.txt": b"c", "d.txt": b"d"}))

        third_zip = tmp_path / "third.zip"
        third_zip.write_bytes(_zip_bytes({"e.txt": "e"}))

        result = _extract_archives(
            [
                (first_zip, "first.zip"),
                (second_tar, "second.tar"),
                (third_zip, "third.zip"),
            ],
            limits=ExtractionLimits(max_file_count=3),
        )

        assert result.total_extracted_count == 3
        assert not any(f.rule_id == "ARCHIVE_ZIP_BOMB" for f in result.findings)
        truncated = [f for f in result.findings if f.rule_id == "ARCHIVE_TRUNCATED"]
        assert sorted(f.file_path for f in truncated) == ["second.tar", "third.zip"]
        assert all(f.severity.value == "HIGH" for f in truncated)

    def test_multi_archive_cumulative_size_limit_across_zip_and_tar(self, tmp_path: Path) -> None:
        first_zip = tmp_path / "first.zip"
        first_zip.write_bytes(_zip_bytes({"a.bin": b"a" * 600}, compression=zipfile.ZIP_STORED))

        second_tar = tmp_path / "second.tar"
        second_tar.write_bytes(_tar_bytes({"b.bin": b"b" * 300, "c.bin": b"c" * 300}))

        result = _extract_archives(
            [
                (first_zip, "first.zip"),
                (second_tar, "second.tar"),
            ],
            limits=ExtractionLimits(max_total_size_bytes=1000),
        )

        assert result.total_extracted_count == 2
        assert result.total_extracted_size == 900
        assert not any(f.rule_id == "ARCHIVE_ZIP_BOMB" for f in result.findings)
        truncated = [f for f in result.findings if f.rule_id == "ARCHIVE_TRUNCATED"]
        assert [f.file_path for f in truncated] == ["second.tar"]
        assert truncated[0].severity.value == "HIGH"

    def test_nested_archive_cumulative_count_and_size_emit_deduplicated_truncated(self, tmp_path: Path) -> None:
        outer_count = tmp_path / "outer_count.zip"
        outer_count.write_bytes(
            _zip_bytes(
                {
                    "lead.txt": "lead",
                    "inner_a.zip": _zip_bytes({"a1.txt": "1", "a2.txt": "2"}),
                    "inner_b.tar": _tar_bytes({"b1.txt": b"1", "b2.txt": b"2"}),
                }
            )
        )

        count_result = _extract_archives(
            [(outer_count, "outer_count.zip")],
            limits=ExtractionLimits(max_file_count=3),
        )
        assert count_result.total_extracted_count == 3
        count_truncated = [f for f in count_result.findings if f.rule_id == "ARCHIVE_TRUNCATED"]
        assert sorted(f.file_path for f in count_truncated) == [
            "outer_count.zip!/inner_a.zip",
            "outer_count.zip!/inner_b.tar",
        ]

        inner_tar_bytes = _tar_bytes({"x.bin": b"x" * 200, "y.bin": b"y" * 200})
        size_budget = 12_000
        pad_size = size_budget - len(inner_tar_bytes) - 300
        assert pad_size > 0
        outer_size = tmp_path / "outer_size.zip"
        outer_size.write_bytes(
            _zip_bytes(
                {
                    "pad.bin": b"p" * pad_size,
                    "inner.tar": inner_tar_bytes,
                },
                compression=zipfile.ZIP_STORED,
            )
        )

        size_result = _extract_archives(
            [(outer_size, "outer_size.zip")],
            limits=ExtractionLimits(max_total_size_bytes=size_budget),
        )
        assert not any(f.rule_id == "ARCHIVE_ZIP_BOMB" for f in size_result.findings)
        size_truncated = [f for f in size_result.findings if f.rule_id == "ARCHIVE_TRUNCATED"]
        assert [f.file_path for f in size_truncated] == ["outer_size.zip!/inner.tar"]
        assert size_truncated[0].severity.value == "HIGH"
