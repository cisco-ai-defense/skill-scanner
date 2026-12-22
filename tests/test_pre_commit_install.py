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

"""``skill-scanner-pre-commit --install`` must write the hook where git runs it."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from skill_scanner.hooks import pre_commit


def _git(cwd: Path, *args: str) -> None:
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *identity, *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # An inherited GIT_DIR (tests run from a git hook) would send every git
    # command here to the caller's repository.
    local_env = subprocess.run(["git", "rev-parse", "--local-env-vars"], check=True, capture_output=True, text=True)
    for name in local_env.stdout.split():
        monkeypatch.delenv(name, raising=False)
    # Keep a developer's own core.hooksPath out of the test.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "no-global-config"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    monkeypatch.chdir(root)
    return root


def _assert_hook(path: Path) -> None:
    assert "skill-scanner-pre-commit" in path.read_text()
    assert path.stat().st_mode & 0o111


def test_install_uses_the_default_hooks_directory(repo: Path) -> None:
    assert pre_commit.main(["--install"]) == 0

    _assert_hook(repo / ".git" / "hooks" / "pre-commit")


@pytest.mark.parametrize("run_from", [".", "nested/dir"])
def test_install_honours_a_relative_hooks_path(repo: Path, monkeypatch: pytest.MonkeyPatch, run_from: str) -> None:
    """Git resolves a relative core.hooksPath from the top of the worktree."""
    _git(repo, "config", "core.hooksPath", ".husky")
    (repo / run_from).mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(repo / run_from)

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(repo / ".husky" / "pre-commit")
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_install_honours_an_absolute_hooks_path(repo: Path, tmp_path: Path) -> None:
    shared = tmp_path / "shared" / "hooks"
    _git(repo, "config", "core.hooksPath", str(shared))

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(shared / "pre-commit")


def test_install_keeps_whitespace_in_the_hooks_path(repo: Path) -> None:
    _git(repo, "config", "core.hooksPath", "hooks ")

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(repo / "hooks " / "pre-commit")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows paths cannot contain a carriage return")
def test_install_keeps_a_carriage_return_in_the_hooks_path(repo: Path) -> None:
    _git(repo, "config", "core.hooksPath", "a\rb")

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(repo / "a\rb" / "pre-commit")


@pytest.mark.parametrize("hooks_path", [None, ".husky"])
def test_install_honours_relative_git_environment_paths(
    repo: Path, monkeypatch: pytest.MonkeyPatch, hooks_path: str | None
) -> None:
    """Git resolves a relative GIT_DIR from the directory the command runs in."""
    if hooks_path:
        _git(repo, "config", "core.hooksPath", hooks_path)
    (repo / "sub").mkdir()
    monkeypatch.chdir(repo / "sub")
    monkeypatch.setenv("GIT_DIR", "../.git")
    monkeypatch.setenv("GIT_WORK_TREE", "..")

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(repo / (hooks_path or ".git/hooks") / "pre-commit")


def test_install_follows_a_symlink_in_the_hooks_path(repo: Path, tmp_path: Path) -> None:
    """``link/..`` is the parent of the link's target, not the repository."""
    (tmp_path / "external" / "child").mkdir(parents=True)
    try:
        (repo / "link").symlink_to(tmp_path / "external" / "child", target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"cannot create symlinks: {exc}")
    _git(repo, "config", "core.hooksPath", "link/../hooks")

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(tmp_path / "external" / "hooks" / "pre-commit")
    assert not (repo / "hooks").exists()


def test_install_works_in_a_linked_worktree(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """In a linked worktree ``.git`` is a file and hooks live in the main repository."""
    _git(repo, "commit", "-q", "--allow-empty", "-m", "init")
    linked = tmp_path / "linked"
    _git(repo, "worktree", "add", "-q", str(linked))
    monkeypatch.chdir(linked)

    assert pre_commit.main(["--install"]) == 0

    _assert_hook(repo / ".git" / "hooks" / "pre-commit")


def test_install_fails_when_the_hooks_path_is_not_a_directory(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """``core.hooksPath=/dev/null`` turns hooks off, so nothing can be installed."""
    (repo / "not-a-directory").write_text("")
    _git(repo, "config", "core.hooksPath", "not-a-directory")

    assert pre_commit.main(["--install"]) == 1

    captured = capsys.readouterr()
    assert "not-a-directory" in captured.err
    assert "installed" not in captured.out


@pytest.mark.parametrize("operation", ["write_text", "chmod"])
def test_install_fails_when_the_hook_cannot_be_written(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], operation: str
) -> None:
    def deny(self: Path, *args: object, **kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, operation, deny)

    assert pre_commit.main(["--install"]) == 1

    captured = capsys.readouterr()
    assert "Permission denied" in captured.err
    assert "installed" not in captured.out
