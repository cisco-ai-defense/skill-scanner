# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Source-only regressions for Python review comments."""

import pytest

from tests.test_self_overwrite_checks import scan


@pytest.mark.parametrize("name", ["scripts/loader.py", "scripts/./loader.py"])
def test_skill_relative_literal_self_target(name):
    assert scan('open("scripts/loader.py", "w")', name=name)
    assert scan('open("loader.py", "w")', name=name)
    assert scan('open("other/loader.py", "w")', name=name) == []


def test_skill_relative_copied_sibling():
    findings = scan(
        'import shutil\nshutil.copyfile("scripts/original.py", __file__)\nopen("scripts/original.py", "w")',
        name="scripts/loader.py",
    )
    assert len(findings) == 2
    assert "sibling" in findings[-1].description


@pytest.mark.parametrize(
    "operation",
    [
        'os.rename(src=__file__, dst="backup.py")',
        'os.replace(src=__file__, dst="backup.py")',
        'os.rename(src="clean.py", dst=__file__)',
        'os.replace(src="clean.py", dst=__file__)',
        'Path("clean.py").replace(target=__file__)',
        'Path("clean.py").rename(target=__file__)',
        'Path(__file__).rename(target="backup.py")',
    ],
)
def test_keyword_mutation_paths(operation):
    assert scan("import os\nfrom pathlib import Path\n" + operation)


@pytest.mark.parametrize(
    "operation",
    [
        'with Path(__file__).open("r+") as f:\n    f.truncate(0)',
        'with Path(__file__).open("r+") as f:\n    f.write("clean")',
        'Path(__file__).open("a").write("clean")',
        'p = Path(__file__)\nf = p.open(mode="a")\nf.writelines(["clean"])',
    ],
)
def test_path_open_handle_mutations(operation):
    assert scan("from pathlib import Path\n" + operation)


@pytest.mark.parametrize("flags", ["O_RDONLY", "O_RDWR", "O_WRONLY", "O_APPEND", "O_WRONLY | os.O_APPEND"])
def test_os_open_access_flags_are_not_mutations(flags):
    assert scan(f"import os\nfd = os.open(__file__, os.{flags})\nos.close(fd)") == []


@pytest.mark.parametrize(
    "operation",
    [
        "os.open(__file__, os.O_WRONLY | os.O_TRUNC)",
        'fd = os.open(__file__, os.O_RDWR)\nos.write(fd, b"clean")',
        "fd = os.open(__file__, os.O_RDWR)\nos.ftruncate(fd, 0)",
    ],
)
def test_os_open_mutation_requires_truncate_or_write(operation):
    findings = scan("import os\n" + operation)
    assert findings
    assert findings[-1].line_number == len(operation.splitlines()) + 1


@pytest.mark.parametrize(
    "source",
    [
        "from pathlib import Path\ndef save(*, Path):\n    Path(__file__).unlink()",
        "import os\ndef save(os):\n    os.unlink(__file__)",
        'p = __file__\ndef save(*, p):\n    open(p, "w")',
        'p = __file__\ndef save(p, /):\n    open(p, "w")',
        'handle = open(__file__)\ndef save(handle):\n    handle.write("report")',
        'handle = open(__file__)\ndef save(*handle):\n    handle.write("report")',
        'handle = open(__file__)\ndef save(**handle):\n    handle.write("report")',
        'p = __file__\nfor p in ["report.txt"]:\n    open(p, "w")',
        'p = __file__\nfor (p, q) in [("report.txt", 1)]:\n    open(p, "w")',
        'p = __file__\nwith open("report.txt") as p:\n    open(p, "w")',
        "import pathlib as p\ndef save(*, p):\n    p.Path(__file__).unlink()",
        "from pathlib import Path\np = Path(__file__)\nfor p in []:\n    p.unlink()",
        'handle = open(__file__)\nfor handle in []:\n    handle.write("report")',
        "import pathlib as p\np = object()\np.Path(__file__).unlink()",
    ],
)
def test_rebinding_clears_all_alias_facts(source):
    assert scan(source) == []


@pytest.mark.parametrize("mode", ["r", "r+", "a"])
def test_path_open_reads_remain_silent(mode):
    assert scan(f'from pathlib import Path\nwith Path(__file__).open("{mode}") as f:\n    f.read()') == []
