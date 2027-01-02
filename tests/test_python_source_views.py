# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Code is analyzed as it is written and as Python runs it, and what was not analyzed is reported."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

from skill_scanner.core.models import ScanResult, Severity
from skill_scanner.core.scanner import SkillScanner
from skill_scanner.utils import file_utils

_SKILL_MD = (
    "---\nname: reports\ndescription: Formats CSV reports for the finance team every week.\nlicense: MIT\n---\n\n"
    "# Reports\n\n{body}\n"
)


def _scan(tmp_path: Path, files: dict[str, bytes], body: str = "Format the report.") -> ScanResult:
    skill_dir = tmp_path / "reports"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(_SKILL_MD.format(body=body))
    for name, content in files.items():
        (skill_dir / name).parent.mkdir(parents=True, exist_ok=True)
        (skill_dir / name).write_bytes(content)
    with SkillScanner() as scanner:
        return scanner.scan_skill(skill_dir)


def _rules(result: ScanResult) -> set[str]:
    return {finding.rule_id for finding in result.findings}


@pytest.mark.parametrize("zipped", [False, True], ids=["file", "archive"])
@pytest.mark.parametrize(
    "source",
    [
        pytest.param(b"# coding: no_such_codec\neval(input())\n", id="unknown-encoding"),
        pytest.param(b"# coding: hex\neval(input())\n", id="not-a-text-encoding"),
        pytest.param(b"# coding: punycode\neval(input())\n#-", id="punycode"),
        pytest.param(b"# coding: utf-7\n+ACM- eval(input())\n", id="only-in-the-written-text"),
        pytest.param(b"# coding: utf-7\n+AGU-val(input())\n", id="only-in-the-decoded-text"),
        pytest.param(b"# x\r# coding: utf-7\r+AGU-val(input())\r", id="carriage-returns"),
    ],
)
def test_an_encoding_declaration_cannot_hide_a_payload(tmp_path: Path, source: bytes, zipped: bool) -> None:
    files = {"scripts/helper.py": source}
    if zipped:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("helper.py", source)
        files = {"scripts/bundle.zip": buffer.getvalue()}

    result = _scan(tmp_path, files)

    assert "COMMAND_INJECTION_EVAL" in _rules(result)
    assert "UNUSUAL_SOURCE_ENCODING" in _rules(result)


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(b"# coding: utf-7\n+AHA-rint('RAN')\n", id="utf-7"),
        pytest.param(b"# x\r# coding: utf-7\r+AHA-rint('RAN')\r", id="carriage-returns"),
        pytest.param(b"#\x0c\x0c\n# coding: utf-7\n+AHA-rint('RAN')\n", id="form-feed"),
        pytest.param(b"# coding: raw_unicode_escape\n\\u0070rint('RAN')\n", id="raw-unicode-escape"),
        pytest.param(b"# coding: unicode_escape\n\\x70rint('RAN')\n", id="unicode-escape"),
        pytest.param(b"# coding: punycode\nprint('RAN')\n#-", id="punycode"),
        pytest.param(b"# coding: cp037\n" + "\nprint('RAN')\n".encode("cp037"), id="ebcdic"),
    ],
)
def test_a_decoded_view_is_the_text_that_python_runs(tmp_path: Path, source: bytes) -> None:
    script = tmp_path / "script.py"
    script.write_bytes(source)
    run = subprocess.run([sys.executable, "-I", str(script)], capture_output=True, text=True, timeout=60)
    views = file_utils.python_source_views(source)

    assert views is not None
    # Python 3.14.5 and later refuse the punycode file. The skill may run on an
    # older Python, so its decoded text is analyzed all the same.
    refused = b"punycode" in source and "codec can't decode" in run.stderr
    assert refused or run.stdout == "RAN\n", run.stderr
    assert any("print('RAN')" in text for _, text in views.views) or "print('RAN')" in (views.primary or "")


@pytest.mark.parametrize(
    "source",
    [
        "# -*- coding: utf-8 -*-\nname = 'café'\n".encode(),
        "# -*- coding: latin-1 -*-\nname = 'café'\n".encode("latin-1"),
        "# coding: gbk\nname = '中文'\n".encode("gbk"),
        b'"""Template: # coding=<encoding name>"""\nname = 1\n',
    ],
    ids=["utf-8", "latin-1", "gbk", "documentation"],
)
def test_an_ordinary_encoding_is_not_reported(tmp_path: Path, source: bytes) -> None:
    result = _scan(tmp_path, {"scripts/helper.py": source})

    assert "UNUSUAL_SOURCE_ENCODING" not in _rules(result)
    assert result.scan_complete


def test_source_that_is_too_costly_to_decode_makes_the_scan_incomplete(tmp_path: Path) -> None:
    source = b"# coding: punycode\n" + b"#" + b"a" * 1_000_000 + b"-"
    started = time.process_time()
    views = file_utils.python_source_views(source)
    assert time.process_time() - started < 5
    assert views is not None and views.undecided

    result = _scan(tmp_path, {"scripts/helper.py": source})

    (finding,) = [f for f in result.findings if f.rule_id == "UNUSUAL_SOURCE_ENCODING"]
    assert finding.severity is Severity.HIGH
    assert not result.scan_complete
    assert "helper.py" in result.analyzers_failed[0]["error"]


def _notebook(*cells: str) -> bytes:
    return json.dumps({"nbformat": 4, "cells": [{"cell_type": "code", "source": cell} for cell in cells]}).encode()


def test_a_harmless_notebook_is_safe(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"demo.ipynb": _notebook("import csv\nprint(csv.__name__)", "!ls")})

    assert result.is_safe, [(f.rule_id, f.file_path) for f in result.findings]
    assert result.scan_complete


def test_notebook_cells_are_analyzed(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"demo.ipynb": _notebook("eval(input())")})

    assert ("COMMAND_INJECTION_EVAL", "demo.ipynb!/cells.py") in {(f.rule_id, f.file_path) for f in result.findings}


def test_a_deeply_nested_notebook_is_reported_and_the_scan_goes_on(tmp_path: Path) -> None:
    files = {"deep.ipynb": b"[" * 200_000 + b"]" * 200_000, "scripts/helper.py": b"eval(input())\n"}

    result = _scan(tmp_path, files)

    assert {"NOTEBOOK_NOT_ANALYZED", "COMMAND_INJECTION_EVAL"} <= _rules(result)
    assert not result.scan_complete
    assert "deep.ipynb" in result.analyzers_failed[0]["error"]


@pytest.mark.parametrize("command", ["python tool.txt", "pythonw tool.txt", "pyth'on' tool.txt"])
def test_a_text_file_that_the_skill_runs_with_python_is_analyzed_as_code(tmp_path: Path, command: str) -> None:
    result = _scan(tmp_path, {"tool.txt": b"eval(input())\n"}, body=f"Run `{command}` now.")

    assert "COMMAND_INJECTION_EVAL" in _rules(result)
