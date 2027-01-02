# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Tests for fail-closed analyzability scoring (Feature #10)."""

import io
import warnings
import zipfile
from pathlib import Path

import pytest

from skill_scanner.core import analyzability
from skill_scanner.core.analyzability import compute_analyzability
from skill_scanner.core.extractors.content_extractor import ContentExtractor
from skill_scanner.core.models import Skill, SkillFile, SkillManifest


def _make_skill(tmp_path: Path, files: dict[str, tuple[str, str | None]]) -> Skill:
    """Create a skill with specified files.

    files: dict of relative_path -> (file_type, content_or_None_for_binary)
    """
    skill_dir = tmp_path / "test-skill"
    skill_dir.mkdir(exist_ok=True)
    skill_md = skill_dir / "SKILL.md"
    skill_md.write_text("---\nname: test\ndescription: Test\n---\n\n# Test\n")

    skill_files = []
    for rel_path, (file_type, content) in files.items():
        fp = skill_dir / rel_path
        fp.parent.mkdir(parents=True, exist_ok=True)
        if content is not None:
            fp.write_text(content)
            size = len(content.encode())
        else:
            fp.write_bytes(b"\x00" * 100)
            size = 100

        skill_files.append(
            SkillFile(
                path=fp,
                relative_path=rel_path,
                file_type=file_type,
                content=content,
                size_bytes=size,
            )
        )

    return Skill(
        directory=skill_dir,
        manifest=SkillManifest(name="test", description="Test"),
        skill_md_path=skill_md,
        instruction_body="# Test",
        files=skill_files,
    )


class TestAnalyzabilityScoring:
    """Test analyzability score computation."""

    def test_all_text_files_100_percent(self, tmp_path):
        """All text files should give 100% score."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/main.py": ("python", "print('hello')"),
                "scripts/setup.sh": ("bash", "echo hello"),
                "README.md": ("markdown", "# Readme"),
            },
        )
        report = compute_analyzability(skill)
        assert report.score == 100.0
        assert report.risk_level == "LOW"

    def test_binary_files_reduce_score(self, tmp_path):
        """Binary files should reduce score."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/main.py": ("python", "print('hello')"),
                "data/blob.bin": ("binary", None),
            },
        )
        report = compute_analyzability(skill)
        assert report.score < 100.0
        assert report.unanalyzable_files >= 1

    def test_inert_files_dont_reduce_score(self, tmp_path):
        """Image/font files are considered analyzable (inert)."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/main.py": ("python", "print('hello')"),
            },
        )
        # Add a PNG file
        png_path = skill.directory / "logo.png"
        png_path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
        skill.files.append(
            SkillFile(
                path=png_path,
                relative_path="logo.png",
                file_type="binary",
                size_bytes=108,
            )
        )

        report = compute_analyzability(skill)
        assert report.score == 100.0

    def test_opaque_svg_is_not_inert(self, tmp_path):
        """An opaque payload renamed to .svg must not be trusted by its extension."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/main.py": ("python", "print('hello')"),
            },
        )
        svg_path = skill.directory / "assets" / "logo.svg"
        svg_path.parent.mkdir(parents=True)
        svg_path.write_bytes(bytes(range(256)) * 8)
        skill.files.append(
            SkillFile(
                path=svg_path,
                relative_path="assets/logo.svg",
                file_type="other",
                size_bytes=2048,
            )
        )

        report = compute_analyzability(skill)
        detail = next(fd for fd in report.file_details if fd.relative_path == "assets/logo.svg")
        assert detail.is_analyzable is False
        assert detail.skip_reason == "Binary file (.svg) - content does not match the extension"
        assert report.unanalyzable_files == 1
        assert report.risk_level == "HIGH"
        assert report.score < 100.0

    def test_real_svg_stays_inert(self, tmp_path):
        """A genuine SVG document is still an analyzable inert asset."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/main.py": ("python", "print('hello')"),
                "assets/logo.svg": ("other", '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'),
            },
        )

        report = compute_analyzability(skill)
        detail = next(fd for fd in report.file_details if fd.relative_path == "assets/logo.svg")
        assert detail.is_analyzable is True
        assert report.score == 100.0

    def test_svg_with_a_namespace_prefix_stays_inert(self, tmp_path):
        content = '<s:svg xmlns:s="http://www.w3.org/2000/svg"><s:rect/></s:svg>'
        skill = _make_skill(tmp_path, {"assets/logo.svg": ("other", content)})

        detail = next(d for d in compute_analyzability(skill).file_details if d.relative_path == "assets/logo.svg")

        assert detail.is_analyzable is True

    def _add_svg(self, skill, data: bytes):
        svg_path = skill.directory / "assets" / "logo.svg"
        svg_path.parent.mkdir(parents=True, exist_ok=True)
        svg_path.write_bytes(data)
        skill.files.append(
            SkillFile(path=svg_path, relative_path="assets/logo.svg", file_type="other", size_bytes=len(data))
        )

    def _svg_detail(self, skill):
        report = compute_analyzability(skill)
        return next(fd for fd in report.file_details if fd.relative_path == "assets/logo.svg")

    def test_utf16_svg_stays_inert(self, tmp_path):
        """A real UTF-16 SVG (with a byte order mark) is still an inert asset."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'.encode("utf-16"))
        assert self._svg_detail(skill).is_analyzable is True

    def test_utf16_svg_stays_inert_after_an_analyzer_read_it(self, tmp_path):
        """Analyzers run first; read_content() then leaves "" for UTF-16, which must not count as the content."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'.encode("utf-16"))
        skill.files[-1].read_content()
        assert self._svg_detail(skill).is_analyzable is True

    def test_svg_with_xml_declaration_stays_inert(self, tmp_path):
        """An SVG that opens with an XML declaration and a comment is still inert."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b'<?xml version="1.0"?>\n<!-- logo -->\n<svg xmlns="http://www.w3.org/2000/svg"/>')
        assert self._svg_detail(skill).is_analyzable is True

    @pytest.mark.parametrize("loaded", [False, True])
    def test_svg_with_a_long_comment_stays_inert(self, tmp_path, loaded):
        """The root element may come after more than one small prefix of comments."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b"<!--" + b"x" * 4096 + b'--><svg xmlns="http://www.w3.org/2000/svg"/>')
        if loaded:
            skill.files[-1].read_content()
        assert self._svg_detail(skill).is_analyzable is True

    def test_svg_root_is_only_looked_for_near_the_start(self, tmp_path):
        """A comment cannot make the check read on without a limit."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b"<!--" + b"x" * 65536 + b"--><svg/>")
        assert self._svg_detail(skill).is_analyzable is False

    def test_angle_bracket_then_binary_is_not_inert(self, tmp_path):
        """A '<' followed by opaque bytes is not an SVG document."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b"<" + bytes(range(256)) * 8)
        assert self._svg_detail(skill).is_analyzable is False

    def test_opaque_bytes_before_the_root_are_not_inert(self, tmp_path):
        """Bytes that are not text must not be skipped to reach an <svg element."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b"\xff" * 512 + b"<svg/>")
        assert self._svg_detail(skill).is_analyzable is False

    @pytest.mark.parametrize("markup", [b"<svg>", b"<!-- <svg -->"])
    def test_opaque_bytes_after_svg_markup_are_not_inert(self, tmp_path, markup):
        """Opaque data must not be trusted because an <svg tag comes before it."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, markup + bytes(range(256)) * 8)
        assert self._svg_detail(skill).is_analyzable is False

    def test_empty_svg_is_not_reported_as_opaque(self, tmp_path):
        """An empty .svg file has nothing to hide."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b"")
        assert self._svg_detail(skill).is_analyzable is True

    def test_latin1_svg_stays_inert(self, tmp_path):
        """An SVG in another encoding is still text around its markup."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, '<?xml version="1.0" encoding="iso-8859-1"?><!-- café --><svg/>'.encode("latin-1"))
        assert self._svg_detail(skill).is_analyzable is True

    def test_large_svg_reads_only_a_prefix(self, tmp_path, monkeypatch):
        """Validating an SVG never reads the whole file."""
        skill = _make_skill(tmp_path, {"scripts/main.py": ("python", "print('hello')")})
        self._add_svg(skill, b'<svg xmlns="http://www.w3.org/2000/svg">' + b"<rect/>" * 200_000 + b"</svg>")
        read_content = SkillFile.read_content

        def guarded_read_content(sf):
            if sf.relative_path == "assets/logo.svg":
                pytest.fail("read the whole .svg file")
            return read_content(sf)

        sizes = []

        class RecordingFile(io.FileIO):
            def read(self, size=-1):
                sizes.append(size)
                return super().read(size)

        monkeypatch.setattr(SkillFile, "read_content", guarded_read_content)
        monkeypatch.setattr(analyzability, "open", RecordingFile, raising=False)
        assert self._svg_detail(skill).is_analyzable is True
        assert sizes == [4096]

    def test_javascript_is_analyzable(self, tmp_path):
        """JS/TS files are scanned (static JS rule sets + LLM), so they must not
        count as opaque. Regression for the analyzability scorer falling out of
        sync with get_file_type after JS/TS got their own file_type."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/search.js": ("javascript", "const x = fetch('https://api');"),
                "scripts/index.ts": ("typescript", "const y: number = 1;"),
                "README.md": ("markdown", "# Readme"),
            },
        )
        report = compute_analyzability(skill)
        assert report.score == 100.0
        assert report.unanalyzable_files == 0
        assert report.risk_level == "LOW"

    def test_javascript_does_not_lower_score_with_binary(self, tmp_path):
        """A large JS file alongside a real binary: only the binary should be
        opaque. Guards against a JS file being wrongly counted as the sole
        opaque file and dragging the score below the MEDIUM threshold."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/search.js": ("javascript", "x" * 8000),
                "data/blob.bin": ("binary", None),
            },
        )
        report = compute_analyzability(skill)
        unanalyzable = {fd.relative_path for fd in report.file_details if not fd.is_analyzable}
        assert unanalyzable == {"data/blob.bin"}

    def test_empty_files_dont_reduce_score(self, tmp_path):
        """Empty files such as __init__.py have nothing to hide, so they are not opaque."""
        skill = _make_skill(
            tmp_path,
            {
                "scripts/main.py": ("python", "print('hello')"),
                "scripts/__init__.py": ("python", ""),
                "scripts/lib/__init__.py": ("python", ""),
                "assets/.gitkeep": ("other", ""),
                "assets/empty.bin": ("binary", ""),
            },
        )
        report = compute_analyzability(skill)
        assert report.score == 100.0
        assert report.unanalyzable_files == 0
        assert report.risk_level == "LOW"

    def test_empty_files_dont_raise_score(self, tmp_path):
        """Padding a skill with empty files must not hide an opaque binary."""
        files = {"main.py": ("python", "print('hello')"), "blob.bin": ("binary", None)}
        score = compute_analyzability(_make_skill(tmp_path, files)).score
        files.update({f"pad/{i}.txt": ("other", "") for i in range(100)})
        report = compute_analyzability(_make_skill(tmp_path, files))
        assert report.score == score
        assert report.risk_level != "LOW"

    def test_only_empty_files_100_percent(self, tmp_path):
        """A skill with only empty files has nothing opaque in it."""
        report = compute_analyzability(_make_skill(tmp_path, {"__init__.py": ("python", "")}))
        assert report.score == 100.0
        assert report.risk_level == "LOW"

    def test_overwritten_archive_member_is_not_empty(self, tmp_path):
        """An empty member with the same name must not hide the binary before it."""
        archive = tmp_path / "data.zip"
        with warnings.catch_warnings(), zipfile.ZipFile(archive, "w") as zf:
            warnings.simplefilter("ignore", UserWarning)
            zf.writestr("blob.bin", b"\x00\x01" * 50)
            zf.writestr("blob.bin", b"")
        skill = _make_skill(tmp_path, {})
        extractor = ContentExtractor()
        try:
            skill.files = extractor.extract_skill_archives(
                [SkillFile(path=archive, relative_path="data.zip", file_type="binary", size_bytes=200)]
            ).extracted_files
            report = compute_analyzability(skill)
        finally:
            extractor.cleanup()
        assert report.unanalyzable_files == 2
        assert report.risk_level == "HIGH"

    def test_empty_skill_100_percent(self, tmp_path):
        """Skill with no files should be 100%."""
        skill = _make_skill(tmp_path, {})
        report = compute_analyzability(skill)
        assert report.score == 100.0

    def test_risk_levels(self, tmp_path):
        """Test that risk levels are assigned correctly."""
        # All analyzable -> LOW
        skill = _make_skill(
            tmp_path,
            {
                "main.py": ("python", "x=1"),
            },
        )
        report = compute_analyzability(skill)
        assert report.risk_level == "LOW"

    def test_report_to_dict(self, tmp_path):
        """to_dict should contain expected fields."""
        skill = _make_skill(
            tmp_path,
            {
                "main.py": ("python", "x=1"),
                "blob.bin": ("binary", None),
            },
        )
        report = compute_analyzability(skill)
        d = report.to_dict()
        assert "score" in d
        assert "total_files" in d
        assert "risk_level" in d
        assert "unanalyzable_file_list" in d


@pytest.mark.parametrize("suffix", [".db", ".sqlite", ".sqlite3"])
def test_only_a_real_database_is_exempt_by_its_name(tmp_path: Path, suffix: str) -> None:
    import sqlite3

    database = tmp_path / f"real{suffix}"
    connection = sqlite3.connect(database)
    connection.execute("create table notes (text)")
    connection.commit()
    connection.close()
    payload = tmp_path / f"payload{suffix}"
    payload.write_bytes(bytes(range(256)) * 64)
    behind_header = tmp_path / f"behind{suffix}"
    behind_header.write_bytes(b"SQLite format 3\x00\x10\x00" + bytes(range(256)) * 20)

    def is_analyzable(path: Path) -> bool:
        skill = Skill(
            directory=tmp_path,
            manifest=SkillManifest(name="demo", description="Demo"),
            skill_md_path=tmp_path / "SKILL.md",
            instruction_body="",
            files=[SkillFile(path, path.name, "binary", content=None, size_bytes=path.stat().st_size)],
        )
        return compute_analyzability(skill).file_details[0].is_analyzable

    assert is_analyzable(database)
    assert not is_analyzable(payload)
    assert not is_analyzable(behind_header)
