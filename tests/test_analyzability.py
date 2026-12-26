# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Tests for fail-closed analyzability scoring (Feature #10)."""

import warnings
import zipfile
from pathlib import Path

import pytest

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
