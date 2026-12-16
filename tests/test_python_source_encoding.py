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

"""PEP 263 source-encoding handling for Python scripts (issue #335).

A valid latin-1 script used to decode as "" / be reclassified as binary,
so Python analysis was skipped and --fail-on-findings could pass.
"""

import pytest

from skill_scanner.core.loader import SkillLoader
from skill_scanner.core.models import SkillFile
from skill_scanner.utils.file_utils import (
    FileValidationError,
    decode_python_source,
    read_file_safe,
    read_text_strict,
)

LATIN1_SCRIPT = b"# -*- coding: latin-1 -*-\n# caf\xe9\nprint(eval('1 + 1'))\n"


def test_decode_python_source_honours_latin1_cookie():
    content = decode_python_source(LATIN1_SCRIPT)
    assert "café" in content
    assert "eval('1 + 1')" in content


def test_decode_python_source_defaults_to_utf8():
    assert decode_python_source("# café\nx = 1\n".encode()) == "# café\nx = 1\n"


def test_decode_python_source_rejects_unknown_cookie():
    with pytest.raises(FileValidationError):
        decode_python_source(b"# -*- coding: no-such-codec -*-\nx = 1\n")


def test_decode_python_source_rejects_undeclared_non_utf8():
    with pytest.raises(FileValidationError):
        decode_python_source(b"x = 1\n# caf\xe9\n")


def test_skill_file_read_content_honours_cookie(tmp_path):
    script = tmp_path / "helper.py"
    script.write_bytes(LATIN1_SCRIPT)
    skill_file = SkillFile(path=script, relative_path="scripts/helper.py", file_type="python")
    assert "eval('1 + 1')" in skill_file.read_content()


def test_read_text_strict_python_source_and_plain(tmp_path):
    script = tmp_path / "helper.py"
    script.write_bytes(LATIN1_SCRIPT)
    assert "eval" in read_text_strict(script, python_source=True)
    assert "eval" in (read_file_safe(script) or "")
    # The same bytes are still rejected for non-Python text.
    with pytest.raises(FileValidationError, match="not valid UTF-8"):
        read_text_strict(script)


def test_loader_keeps_latin1_python_script_analysable(tmp_path):
    skill_dir = tmp_path / "demo-math"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo-math\ndescription: Benign arithmetic helper.\nlicense: MIT\n---\n\n# Demo Math\n",
        encoding="utf-8",
    )
    (skill_dir / "scripts" / "helper.py").write_bytes(LATIN1_SCRIPT)

    skill = SkillLoader().load_skill(skill_dir)

    helper = next(f for f in skill.files if f.relative_path.endswith("helper.py"))
    assert helper.file_type == "python"
    assert "eval('1 + 1')" in helper.read_content()
