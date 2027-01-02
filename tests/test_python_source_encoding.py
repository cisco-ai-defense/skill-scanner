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

"""Python files that declare a non-UTF-8 source encoding (PEP 263) are still analyzed."""

import io
import zipfile
from pathlib import Path

import pytest

from skill_scanner.core.analyzers.static import StaticAnalyzer
from skill_scanner.core.extractors.content_extractor import ContentExtractor
from skill_scanner.core.loader import SkillLoader
from skill_scanner.core.scanner import SkillScanner
from skill_scanner.utils.file_utils import read_python_source

_SKILL_MD = (
    "---\nname: demo-math\ndescription: Arithmetic helper skill for testing Python encoding handling.\n"
    "license: MIT\n---\n\n# Demo Math\n\nRuns `scripts/helper.py` to print a simple sum.\n"
)
_UTF8 = b"print(eval('1 + 1'))\n"
_LATIN1 = b"# -*- coding: latin-1 -*-\n# caf\xe9\nprint(eval('1 + 1'))\n"
_CP1252 = b"# coding: cp1252\n# \x93quoted\x94\nprint(eval('1 + 1'))\n"


def _skill_dir(tmp_path: Path, script: bytes, *, zipped: bool = False) -> Path:
    skill_dir = tmp_path / "skill"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "docs").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(_SKILL_MD)
    for doc in ("overview", "usage", "faq", "changelog"):
        (skill_dir / "docs" / f"{doc}.md").write_text(f"# {doc.title()}\n\nDocumentation.\n")
    if zipped:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("helper.py", script)
        (skill_dir / "scripts" / "bundle.zip").write_bytes(buffer.getvalue())
    else:
        (skill_dir / "scripts" / "helper.py").write_bytes(script)
    return skill_dir


def _helper(skill, suffix: str = "scripts/helper.py"):
    return next(f for f in skill.files if f.relative_path.endswith(suffix))


def _eval_findings(skill_dir: Path) -> list[str]:
    skill = SkillLoader().load_skill(skill_dir)
    return [f.rule_id for f in StaticAnalyzer().analyze(skill) if f.rule_id == "COMMAND_INJECTION_EVAL"]


def test_latin1_python_file_is_loaded_as_python(tmp_path: Path) -> None:
    skill = SkillLoader().load_skill(_skill_dir(tmp_path, _LATIN1))
    helper = _helper(skill)

    assert helper.file_type == "python"
    assert "print(eval('1 + 1'))" in (helper.content or "")
    assert "caf\u00e9" in (helper.content or "")


def test_latin1_python_file_gets_the_same_eval_finding_as_utf8(tmp_path: Path) -> None:
    assert _eval_findings(_skill_dir(tmp_path / "utf8", _UTF8)) == ["COMMAND_INJECTION_EVAL"]
    assert _eval_findings(_skill_dir(tmp_path / "latin1", _LATIN1)) == ["COMMAND_INJECTION_EVAL"]
    assert _eval_findings(_skill_dir(tmp_path / "cp1252", _CP1252)) == ["COMMAND_INJECTION_EVAL"]


def test_latin1_python_file_inside_zip_is_analyzed(tmp_path: Path) -> None:
    def extracted_helper(script: bytes, where: str):
        skill = SkillLoader().load_skill(_skill_dir(tmp_path / where, script, zipped=True))
        extractor = ContentExtractor()
        try:
            files = extractor.extract_skill_archives(skill.files).extracted_files
        finally:
            extractor.cleanup()
        return next(f for f in files if f.relative_path.endswith("bundle.zip!/helper.py"))

    assert extracted_helper(_UTF8, "utf8").file_type == "python"
    helper = extracted_helper(_LATIN1, "latin1")
    assert helper.file_type == "python"
    assert "print(eval('1 + 1'))" in (helper.content or "")


def test_python_file_that_is_not_decodable_stays_binary(tmp_path: Path) -> None:
    # No encoding declaration, so Python itself would reject these bytes as UTF-8.
    skill = SkillLoader().load_skill(_skill_dir(tmp_path, b"print(eval('1 + 1'))\n# caf\xe9\n"))

    assert _helper(skill).file_type == "binary"


def test_python_file_with_unknown_declared_encoding_stays_binary(tmp_path: Path) -> None:
    skill = SkillLoader().load_skill(_skill_dir(tmp_path, b"# coding: bogus-enc\n# caf\xe9\nprint(1)\n"))

    assert _helper(skill).file_type == "binary"


_SURROGATE = b'# coding: unicode_escape\n# caf\xe9\nx = "\\ud800"\nprint(eval("1+1"))\n'


def test_declared_encoding_producing_surrogates_stays_binary_in_loader(tmp_path: Path) -> None:
    # The decoded text contains a lone surrogate, which cannot be encoded as UTF-8.
    skill_dir = _skill_dir(tmp_path, _SURROGATE)
    skill = SkillLoader().load_skill(skill_dir)

    assert _helper(skill).file_type == "binary"
    # The full scan must finish instead of aborting with UnicodeEncodeError.
    result = SkillScanner().scan_skill(skill_dir)
    assert "UNANALYZABLE_BINARY" in {f.rule_id for f in result.findings}


def test_declared_encoding_producing_surrogates_stays_binary_in_archive(tmp_path: Path) -> None:
    skill = SkillLoader().load_skill(_skill_dir(tmp_path, _SURROGATE, zipped=True))
    extractor = ContentExtractor()
    try:
        files = extractor.extract_skill_archives(skill.files).extracted_files
    finally:
        extractor.cleanup()
    helper = next(f for f in files if f.relative_path.endswith("bundle.zip!/helper.py"))

    assert helper.file_type == "binary"


def test_read_python_source_rejects_text_that_is_not_utf8_encodable(tmp_path: Path) -> None:
    path = tmp_path / "helper.py"
    path.write_bytes(_SURROGATE)
    assert read_python_source(path) is None

    path.write_bytes(_LATIN1)
    assert "caf\u00e9" in (read_python_source(path) or "")


@pytest.mark.parametrize("codec", ["punycode", "PunyCode", "idna"])
def test_read_python_source_rejects_codecs_that_decode_in_quadratic_time(tmp_path: Path, codec: str) -> None:
    path = tmp_path / "helper.py"
    path.write_bytes(f"# coding: {codec}\nx = 1\n#-".encode())  # decodes without error in both codecs

    assert read_python_source(path) is None


def test_declared_encoding_does_not_lift_the_size_limit(tmp_path: Path) -> None:
    """The file can grow between the size check and the read."""
    path = tmp_path / "grown.py"
    path.write_bytes(b"# -*- coding: latin-1 -*-\nname = '\xe9'\n" + b"x = 1\n" * 100)

    assert read_python_source(path, max_size_bytes=10_000)
    assert read_python_source(path, max_size_bytes=128) is None
