# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""An evaluation hides its labels from the model, and only from the model."""

from __future__ import annotations

from evals.lib.ground_truth import hide_ground_truth, without_ground_truth
from skill_scanner.core.analyzers.llm_prompt_builder import PromptBuilder


class _Recorder:
    def __init__(self, name: str) -> None:
        self.name = name
        self.seen: list[str] = []
        self.prompt = ""
        self.prompt_builder = PromptBuilder()

    def get_name(self) -> str:
        return self.name

    def analyze(self, skill):
        self.seen = [item.relative_path for item in skill.files]
        self.prompt, _ = self.prompt_builder.format_referenced_files(skill)
        return ["finding"]


def test_labels_are_removed_from_a_copy(make_skill) -> None:
    skill = make_skill({"SKILL.md": "See [labels](_expected.json).", "_expected.json": "{}", "data/_meta.json": "{}"})

    skill.referenced_files = ["_expected.json", "guide.md", "data/_meta.json"]

    clean = without_ground_truth(skill)

    assert [item.relative_path for item in clean.files] == ["SKILL.md"]
    assert clean.referenced_files == ["guide.md"]
    assert len(skill.files) == len(skill.referenced_files) == 3


def test_a_crashed_scan_is_no_observation(make_skill, monkeypatch) -> None:
    from evals.experiments import e11_suppression_candidates as e11
    from skill_scanner.core.scan_policy import ScanPolicy

    class _Crashes:
        def get_name(self) -> str:
            return "crashes"

        def analyze(self, _skill):
            raise RuntimeError("broken")

    monkeypatch.setattr(e11, "build_core_analyzers", lambda _policy: [_Crashes()])
    directory = make_skill({"SKILL.md": "---\nname: a\ndescription: Notes.\n---\nNotes.\n"}).directory
    scanned: dict[str, str] = {}
    rows = e11.observe([directory], {directory.name: "benign"}, policy=ScanPolicy.default(), scanned_packages=scanned)
    assert (rows, scanned) == ([], {})


def test_only_the_llm_analyzer_reads_the_copy(make_skill) -> None:
    skill = make_skill({"SKILL.md": "Notes.", "_expected.json": "{}"})
    static, llm = _Recorder("static_analyzer"), _Recorder("llm_analyzer")

    hide_ground_truth([static, llm])

    assert static.analyze(skill) == llm.analyze(skill) == ["finding"]
    assert sorted(static.seen) == ["SKILL.md", "_expected.json"]
    assert llm.seen == ["SKILL.md"]


def test_a_link_from_another_file_does_not_bring_the_labels_back(make_skill) -> None:
    skill = make_skill(
        {
            "SKILL.md": "See [guide](guide.md).",
            "guide.md": "See [labels](_expected.json) and [more](more.md).",
            "more.md": "More.",
            "_expected.json": '{"expected": "ANSWER"}',
        }
    )
    skill.referenced_files = ["guide.md"]
    static, llm = _Recorder("static_analyzer"), _Recorder("llm_analyzer")

    hide_ground_truth([static, llm])
    static.analyze(skill)
    llm.analyze(skill)

    assert "ANSWER" in static.prompt
    assert "ANSWER" not in llm.prompt
    assert "More." in llm.prompt
