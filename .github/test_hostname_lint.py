#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for hostname_lint.py, run against an isolated, throwaway `git init` tree, never this
repository's own content."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

LINT = Path(__file__).with_name("hostname_lint.py")

#: A host the lint rejects, built in two parts so this file's own text holds no hit.
STALE_HOST = "verify" + ".actionstate.ai"

#: Tracked names `git ls-files` quotes without `-z` (non-ASCII, newline, double quote), plus a
#: plain name and one with a space as controls. Each must still be scanned.
UNUSUAL_NAMES = ["plain.md", "café.md", "with space.md", "new\nline.md", 'quo"te.md']


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for args in (
        ["init", "-q"],
        ["config", "user.email", "test@example.invalid"],
        ["config", "user.name", "test"],
        # Pin git's default, so a global `core.quotePath false` cannot hide the quoting
        # these tests guard against.
        ["config", "core.quotePath", "true"],
    ):
        subprocess.run(["git", *args], cwd=repo, check=True)
    return repo


def _commit(repo: Path, name: str, content: str) -> None:
    (repo / name).write_text(content)
    subprocess.run(["git", "add", "--", name], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "test"], cwd=repo, check=True)


def _run(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(LINT), str(repo)], capture_output=True, text=True)


def test_a_clean_tree_passes(tmp_path):
    repo = _init_repo(tmp_path)
    _commit(repo, "README.md", "verify.agentactioncapsule.org\n")
    result = _run(repo)
    assert result.returncode == 0, result.stdout
    assert "hostname-lint: clean." in result.stdout


@pytest.mark.parametrize("name", UNUSUAL_NAMES, ids=["plain", "non-ascii", "space", "newline", "quote"])
def test_a_tracked_file_with_an_unusual_name_is_scanned(tmp_path, name):
    repo = _init_repo(tmp_path)
    _commit(repo, name, f"See https://{STALE_HOST}/ for details.\n")
    result = _run(repo)
    assert result.returncode == 1, result.stdout
    assert f"{name}:1: See https://{STALE_HOST}/" in result.stdout


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
