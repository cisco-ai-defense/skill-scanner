# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Extra texts of a file that an interpreter runs but that the file does not show as plain text."""

from __future__ import annotations

from ..utils.file_utils import python_source_views
from .models import FileIssue, Severity, SkillFile

_PYTHON_SUFFIXES = frozenset({".py", ".pyw"})


def add_python_source_views(files: list[SkillFile], *, max_size_bytes: int | None = None) -> list[SkillFile]:
    """Return *files* with one derived file for every other text that Python may run.

    A source file can declare an encoding in which its bytes mean something else than
    they show (``# coding: utf-7``). The file keeps the text and type it has without the
    declaration, and each differing text follows it as ``<file>!/decoded-<encoding>.py``,
    so a payload has to be harmless in all of them.
    """
    expanded: list[SkillFile] = []
    for skill_file in files:
        expanded.append(skill_file)
        if skill_file.derived_from is not None:
            continue
        unreadable_python = skill_file.content is None and skill_file.path.suffix.lower() in _PYTHON_SUFFIXES
        if skill_file.file_type != "python" and not unreadable_python:
            continue
        try:
            with skill_file.path.open("rb") as handle:
                raw = handle.read() if max_size_bytes is None else handle.read(max_size_bytes + 1)
        except OSError:
            continue
        if max_size_bytes is not None and len(raw) > max_size_bytes:
            continue
        source = python_source_views(raw)
        if source is None:
            continue
        if skill_file.content is None and source.primary is not None:
            skill_file.content = source.primary
            skill_file.file_type = "python"
        for label, text in source.views:
            expanded.append(
                SkillFile(
                    path=skill_file.path,
                    relative_path=f"{skill_file.relative_path}!/{label}.py",
                    file_type="python",
                    content=text,
                    size_bytes=len(text.encode("utf-8")),
                    archive_depth=skill_file.archive_depth,
                    derived_from=skill_file.relative_path,
                )
            )

        declared = source.declared[:64]
        if source.undecided:
            skill_file.issues.append(
                FileIssue(
                    "source_encoding",
                    f"it declares the source encoding '{declared}', but {source.problem}, "
                    "so the text Python runs was not analyzed",
                    Severity.HIGH,
                    incomplete=True,
                )
            )
        elif source.keeps_ascii:
            # An ordinary legacy encoding such as latin-1 or gbk.
            continue
        elif source.problem is not None:
            skill_file.issues.append(
                FileIssue(
                    "source_encoding",
                    f"it declares the source encoding '{declared}', but {source.problem}. "
                    "Its plain text was analyzed instead",
                    Severity.MEDIUM,
                )
            )
        elif source.views:
            skill_file.issues.append(
                FileIssue(
                    "source_encoding",
                    f"it declares the source encoding '{declared}', so Python runs other code than the file shows",
                    Severity.HIGH,
                )
            )
        else:
            skill_file.issues.append(
                FileIssue(
                    "source_encoding",
                    f"it declares the source encoding '{declared}', which can hide code from a reader",
                    Severity.MEDIUM,
                )
            )
    return expanded
