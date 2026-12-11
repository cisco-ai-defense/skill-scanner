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

"""Tests for line-based frontmatter delimiter splitting in SkillLoader."""

from pathlib import Path

import pytest

from skill_scanner.core.loader import SkillLoader, frontmatter_parse_input


def _write_skill(tmp_path: Path, description: str, name: str = "demo", body: str = "# Body\n") -> Path:
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description}\n---\n{body}",
        encoding="utf-8",
    )
    return skill_dir


@pytest.fixture
def loader() -> SkillLoader:
    return SkillLoader()


def test_colon_description_without_dashes_loads(loader: SkillLoader, tmp_path: Path) -> None:
    """Baseline: description with ':' and no dashes loads as expected."""
    skill = loader.load_skill(_write_skill(tmp_path, "Format code: python and js"))
    assert skill.manifest.description == "Format code: python and js"


def test_colon_description_with_triple_dash_loads(loader: SkillLoader, tmp_path: Path) -> None:
    """Description containing both '---' and ':' should be quoted and loaded."""
    skill = loader.load_skill(_write_skill(tmp_path, "Format code --- python and js: fast"))
    assert skill.manifest.description == "Format code --- python and js: fast"


def test_parse_input_quotes_value_with_triple_dash() -> None:
    """Inline '---' must not terminate the frontmatter slice early."""
    text = "---\nname: demo\ndescription: Format code --- python: fast\n---\nbody\n"
    assert 'description: "Format code --- python: fast"' in frontmatter_parse_input(text)


def test_colon_name_with_triple_dash_loads(loader: SkillLoader, tmp_path: Path) -> None:
    """Name containing both '---' and ':' should also be quoted."""
    skill = loader.load_skill(_write_skill(tmp_path, "Test description", name="demo --- v2: beta"))
    assert skill.manifest.name == "demo --- v2: beta"


def test_non_delimiter_dash_line_in_frontmatter_does_not_close_block() -> None:
    """A line starting with '---' plus trailing text is not a closing delimiter."""
    text = "---\nname: demo\n# ---not-a-delimiter\ndescription: Format code: fast\n---\nbody\n"
    parsed = frontmatter_parse_input(text)
    assert 'description: "Format code: fast"' in parsed


def test_non_frontmatter_dashes_are_left_unchanged() -> None:
    """Text before an opening delimiter means the document has no frontmatter."""
    text = "# Heading\n---\nname: demo\ndescription: Format code: fast\n---\n"
    assert frontmatter_parse_input(text) == text


def test_closing_delimiter_with_extra_carriage_returns_loads(loader: SkillLoader, tmp_path: Path) -> None:
    """python-frontmatter accepts trailing whitespace (including '\\r\\r') on delimiter lines."""
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_bytes(b"---\nname: demo\ndescription: Format code: fast\n---\r\r\nbody\n")
    skill = loader.load_skill(skill_dir)
    assert skill.manifest.description == "Format code: fast"


def test_crlf_frontmatter_value_excludes_carriage_return() -> None:
    """The CR of a CRLF line ending must stay outside the quoted scalar."""
    text = "---\r\nname: demo\r\ndescription: Format --- code: fast\r\n---\r\nbody\r\n"
    parsed = frontmatter_parse_input(text)
    assert 'description: "Format --- code: fast"\r\n' in parsed
    assert "\\r" not in parsed


@pytest.mark.parametrize("quote", ['"', "'"])
def test_multi_space_already_quoted_value_is_not_requoted(loader: SkillLoader, quote: str, tmp_path: Path) -> None:
    """Several spaces before an already-quoted value must not trigger re-quoting."""
    value = f"{quote}a --- b: c{quote}"
    text = f"---\nname: demo\ndescription:  {value}\n---\nbody\n"
    assert f"description:  {value}\n" in frontmatter_parse_input(text)
    skill = loader.load_skill(_write_skill(tmp_path, f" {value}"))
    assert skill.manifest.description == "a --- b: c"


def test_multi_space_unquoted_value_is_still_quoted() -> None:
    """Unquoted values after several spaces still get repaired."""
    text = "---\nname: demo\ndescription:   a --- b: c\n---\nbody\n"
    assert 'description: "a --- b: c"' in frontmatter_parse_input(text)


def test_valid_yaml_comment_after_triple_dash_is_preserved(loader: SkillLoader, tmp_path: Path) -> None:
    """A plain scalar followed by a YAML comment is valid and must not be re-quoted."""
    skill = loader.load_skill(_write_skill(tmp_path, "Format code # --- see: docs"))
    assert skill.manifest.description == "Format code"


def test_invalid_plain_scalar_with_triple_dash_is_still_repaired() -> None:
    """Invalid plain scalars containing '---' and ':' are still quoted."""
    text = "---\nname: demo\ndescription: Format --- code: fast\n---\nbody\n"
    assert 'description: "Format --- code: fast"' in frontmatter_parse_input(text)


def test_valid_flow_sequence_with_triple_dash_is_preserved() -> None:
    """A valid flow sequence containing ':' and '---' stays a sequence."""
    text = "---\nname: demo\ndescription: [one: two, ---]\n---\nbody\n"
    assert "description: [one: two, ---]\n" in frontmatter_parse_input(text)


def test_valid_flow_sequence_description_loads(loader: SkillLoader, tmp_path: Path) -> None:
    """The loader still gets a string description from a valid flow sequence."""
    skill = loader.load_skill(_write_skill(tmp_path, "[one: two, ---]"))
    assert skill.manifest.description == str([{"one": "two"}, "---"])


@pytest.mark.parametrize("value", ["1:20", "2026-01-01 10:00:00"])
def test_implicitly_typed_description_keeps_its_text(loader: SkillLoader, value: str, tmp_path: Path) -> None:
    """A value YAML would read as a number or timestamp stays the written string."""
    skill = loader.load_skill(_write_skill(tmp_path, value))
    assert skill.manifest.description == value


def test_implicitly_typed_name_keeps_its_text(loader: SkillLoader, tmp_path: Path) -> None:
    """The same applies to name."""
    skill = loader.load_skill(_write_skill(tmp_path, "Test description", name="1:20"))
    assert skill.manifest.name == "1:20"


def test_long_colon_run_before_a_stray_carriage_return_is_left_unchanged() -> None:
    """A long run of ':' followed by a lone CR does not match, and is scanned in linear time."""
    text = "---\nname: demo\ndescription: " + ":" * 20000 + "\rX\n---\nbody\n"
    assert frontmatter_parse_input(text) == text
