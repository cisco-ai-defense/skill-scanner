# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Keep the answers of an evaluation fixture away from the model that is being evaluated.

Fixtures hold their expected findings next to the skill. The scanner treats those
files like any other, as it must: a real package can use the same names to hide
something. Only an evaluation knows that they are labels, so only it removes them.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import PurePosixPath
from typing import Any

from skill_scanner.core.models import Skill

GROUND_TRUTH_FILES = frozenset({"_expected.json", "_meta.json"})


def _is_ground_truth(path: str) -> bool:
    return PurePosixPath(path.replace("\\", "/")).name.lower() in GROUND_TRUTH_FILES


def without_ground_truth(skill: Skill) -> Skill:
    """Return a copy of *skill* without its label files."""
    return replace(
        skill,
        files=[item for item in skill.files if not _is_ground_truth(item.relative_path)],
        referenced_files=[path for path in skill.referenced_files if not _is_ground_truth(path)],
    )


def hide_ground_truth(analyzers: list[Any]) -> None:
    """Make every LLM analyzer in *analyzers* read skills without their label files."""
    for analyzer in analyzers:
        if analyzer.get_name() != "llm_analyzer":
            continue
        analyze = analyzer.analyze
        analyzer.analyze = lambda skill, _analyze=analyze: _analyze(without_ground_truth(skill))
        # The prompt builder follows links from one Markdown file to the next on disk.
        builder = analyzer.prompt_builder
        nested = builder._extract_nested_markdown_references
        builder._extract_nested_markdown_references = lambda *args, _nested=nested: [
            path for path in _nested(*args) if not _is_ground_truth(path)
        ]
