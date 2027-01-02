# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""An evaluation hides its labels from the model, and only from the model."""

from __future__ import annotations

from evals.lib.ground_truth import hide_ground_truth, without_ground_truth


class _Recorder:
    def __init__(self, name: str) -> None:
        self.name = name
        self.seen: list[str] = []

    def get_name(self) -> str:
        return self.name

    def analyze(self, skill):
        self.seen = [item.relative_path for item in skill.files]
        return ["finding"]


def test_labels_are_removed_from_a_copy(make_skill) -> None:
    skill = make_skill({"SKILL.md": "See [labels](_expected.json).", "_expected.json": "{}", "data/_meta.json": "{}"})

    clean = without_ground_truth(skill)

    assert [item.relative_path for item in clean.files] == ["SKILL.md"]
    assert not any("_expected.json" in path for path in clean.referenced_files)
    assert len(skill.files) == 3


def test_only_the_llm_analyzer_reads_the_copy(make_skill) -> None:
    skill = make_skill({"SKILL.md": "Notes.", "_expected.json": "{}"})
    static, llm = _Recorder("static_analyzer"), _Recorder("llm_analyzer")

    hide_ground_truth([static, llm])

    assert static.analyze(skill) == llm.analyze(skill) == ["finding"]
    assert sorted(static.seen) == ["SKILL.md", "_expected.json"]
    assert llm.seen == ["SKILL.md"]
