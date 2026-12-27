# SPDX-License-Identifier: Apache-2.0
"""The CI gates fail when they should: no silent pass on an error or a skip.

Each required check here once had a path that reported success without
checking anything (a pipe without pipefail, a negated grep that hid grep's own
error, a commit listing whose failure the loop never saw). These tests pin the
fixed behavior.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"

needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def test_every_workflow_runs_steps_with_pipefail():
    # An unset `shell:` runs `bash -e {0}`, without pipefail, so a failing
    # command piped into another one passes the step.
    files = sorted(WORKFLOWS.glob("*.yml"))
    assert files
    for f in files:
        text = f.read_text(encoding="utf-8")
        if not re.search(r"^\s+(- )?run:", text, re.M):
            continue
        assert re.search(r"^defaults:\n  run:\n    shell: bash\n", text, re.M), (
            f"{f.name} has run steps but no top-level `defaults: run: shell: bash`"
        )


def _run(cmd, cwd=ROOT, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


@needs_bash
def test_neutrality_gate_passes_clean_tree(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    r = _run(["bash", str(ROOT / "scripts/neutrality_gate.sh"), str(tmp_path)])
    assert r.returncode == 0, r.stdout + r.stderr


@needs_bash
def test_neutrality_gate_fails_on_reference(tmp_path):
    (tmp_path / "bad.py").write_text("import " + "goph" + "er_ai\n")
    r = _run(["bash", str(ROOT / "scripts/neutrality_gate.sh"), str(tmp_path)])
    assert r.returncode == 1
    assert "reference found" in r.stdout


@needs_bash
def test_neutrality_gate_fails_on_missing_dir(tmp_path):
    r = _run(["bash", str(ROOT / "scripts/neutrality_gate.sh"), str(tmp_path / "missing")])
    assert r.returncode == 1
    assert "tree not checked" in r.stdout


@needs_bash
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                    reason="root reads a mode-000 file")
def test_neutrality_gate_fails_when_grep_errors(tmp_path):
    unreadable = tmp_path / "secret.py"
    unreadable.write_text("x = 1\n")
    unreadable.chmod(0)
    try:
        r = _run(["bash", str(ROOT / "scripts/neutrality_gate.sh"), str(tmp_path)])
    finally:
        unreadable.chmod(0o644)
    assert r.returncode == 1
    assert "grep failed" in r.stdout


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
         "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True,
    )


def _head(repo):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # In a git hook GIT_DIR and the like name the real repository.
    local = _run(["git", "rev-parse", "--local-env-vars"]).stdout.split()
    assert "GIT_DIR" in local
    for name in local:
        monkeypatch.delenv(name, raising=False)
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "commit", "-q", "--allow-empty", "-m", "base")
    return root


@pytest.fixture
def callers_git_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "caller.git"))
    return tmp_path / "caller.git"


@needs_git
def test_the_fixture_leaves_the_callers_repository_alone(callers_git_dir, repo):
    _git(repo, "commit", "-q", "--allow-empty", "-m", "second")
    assert (repo / ".git").is_dir()
    assert not callers_git_dir.exists()


TRAILER = "Signed-off" + "-by: T <t@example.com>"


@pytest.fixture
def branch(repo):
    """A repository with this check.sh and a branch of two commits: a package
    change, then a test file. Yields plan(base, *args) and the two commits."""
    (repo / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/check.sh", repo / "scripts/check.sh")

    def commit(path):
        (repo / path).parent.mkdir(exist_ok=True)
        (repo / path).write_text("x = 1\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", path)
        return _head(repo)

    commit("LICENSE")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    first, second = commit("scitt_cose/a.py"), commit("tests/test_a.py")

    def plan(base, *args, **more):
        env = {k: v for k, v in os.environ.items() if k != "ASG_CHECK_BASE"} | more
        if base is not None:
            env["ASG_CHECK_BASE"] = base
        return _run(["bash", "scripts/check.sh", *(args or ["--plan"])], cwd=repo, env=env)

    return plan, commit, first, second


@needs_bash
@needs_git
@pytest.mark.parametrize("base", [None, ""])
def test_check_selects_from_the_whole_branch_without_a_base(branch, base):
    r = branch[0](base)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "check.sh: python 3.12; steps: pytest oracle fuzz vectors lints \n"


@needs_bash
@needs_git
def test_check_selects_only_what_changed_since_the_base(branch, repo):
    plan, commit, first, second = branch
    only_test = ("check.sh: python 3.12; steps: lints \n"
                 "check.sh: test file tests/test_packaging.py\ncheck.sh: test file tests/test_a.py\n")
    assert plan(first).stdout == only_test
    assert plan(second).stdout == "check.sh: python 3.12; steps: lints \n"
    # Uncommitted and untracked files count.
    (repo / "tests/test_a.py").write_text("x = 2\n")
    assert plan(second).stdout == only_test
    (repo / "rust").mkdir()
    (repo / "rust/new.rs").write_text("")
    assert " rust " in plan(second).stdout


@needs_bash
@needs_git
def test_check_passes_each_test_file_to_pytest_as_one_argument(branch, tmp_path):
    plan, commit, _, second = branch
    commit("tests/test_[ab] c.py")
    # A uv that makes a python which only records its arguments.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "uv").write_text(
        '#!/bin/sh\nfor last; do :; done\n[ "$1" = venv ] || exit 0\nmkdir -p "$last/bin"\n'
        f"printf '#!/bin/sh\\nprintf \"%%s\\\\n\" \"$@\" >> \"{tmp_path}/args\"\\n' > \"$last/bin/python\"\n"
        'chmod +x "$last/bin/python"\n'
    )
    (bin_dir / "uv").chmod(0o755)
    path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
    plan(second, "", PATH=path)
    args = (tmp_path / "args").read_text().splitlines()
    assert args[args.index("--durations=15") + 1:][:2] == ["tests/test_packaging.py", "tests/test_[ab] c.py"]


@needs_bash
@needs_git
def test_check_runs_the_whole_python_suite_for_a_path_no_rule_names(branch):
    plan, commit, _, second = branch
    commit("somewhere/new.txt")
    assert "steps: pytest lints" in plan(second).stdout


@needs_bash
@needs_git
def test_check_refuses_a_base_head_does_not_descend_from(branch, repo):
    plan, commit, first, _ = branch
    _git(repo, "checkout", "-q", "-b", "side", first)
    side = commit("side.txt")
    _git(repo, "checkout", "-q", "-")
    for base in (side, "0" * 40, "no-such-ref"):
        for mode in ("", "--plan"):
            r = plan(base, mode)
            assert r.returncode != 0
            assert r.stdout == ""
            assert "is not a commit HEAD descends from" in r.stderr


def test_only_the_step_selection_reads_the_check_base():
    # The dependency check keeps the merge base with origin/main, and a --full
    # run never calls changed_files.
    text = (ROOT / "scripts/check.sh").read_text(encoding="utf-8")
    selection = re.search(r"^changed_files\(\) \{\n.*?^\}\n", text, re.M | re.S).group(0)
    code = [x for x in text.replace(selection, "").splitlines() if not x.startswith("#")]
    assert not [x for x in code if "ASG_CHECK_BASE" in x]
    assert [x for x in code if "changed_files" in x] == ['  changed="$(changed_files)"']
    assert 'if [ "$mode" = --full ]; then\n  pythons="3.9 3.12"\n  add pytest release_tests oracle go rust fuzz vectors\nelse\n  changed=' in text


@needs_bash
@needs_git
def test_dco_passes_signed_commits(repo):
    base = _head(repo)
    _git(repo, "commit", "-q", "--allow-empty", "-m", f"feat: a\n\n{TRAILER}")
    r = _run(["bash", str(ROOT / "scripts/dco_check.sh"), base, _head(repo)], cwd=repo)
    assert r.returncode == 0, r.stdout + r.stderr


@needs_bash
@needs_git
def test_dco_fails_unsigned_commit(repo):
    base = _head(repo)
    _git(repo, "commit", "-q", "--allow-empty", "-m", f"feat: a\n\n{TRAILER}")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "feat: unsigned")
    r = _run(["bash", str(ROOT / "scripts/dco_check.sh"), base, _head(repo)], cwd=repo)
    assert r.returncode == 1
    assert "feat: unsigned" in r.stdout


@needs_bash
@needs_git
def test_dco_fails_when_commit_listing_fails(repo):
    bad = "0" * 40
    r = _run(["bash", str(ROOT / "scripts/dco_check.sh"), bad, _head(repo)], cwd=repo)
    assert r.returncode != 0
    assert "All commits signed off" not in r.stdout


def _oracle_without_pycose(tmp_path, require):
    # A `pycose` module that fails to import stands in for a missing oracle.
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "pycose.py").write_text('raise ImportError("blocked for this test")\n')
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(shim), env.get("PYTHONPATH", "")])
    env.pop("SCITT_REQUIRE_PYCOSE", None)
    if require:
        env["SCITT_REQUIRE_PYCOSE"] = "1"
    return _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                 "tests/test_thirdparty_cose.py"], env=env)


def test_oracle_skips_without_pycose_by_default(tmp_path):
    r = _oracle_without_pycose(tmp_path, require=False)
    # Exit 5: the module skipped, so pytest collected no test. Not a failure.
    assert r.returncode == 5, r.stdout + r.stderr
    assert "skipped" in r.stdout


def test_oracle_fails_without_pycose_when_required(tmp_path):
    r = _oracle_without_pycose(tmp_path, require=True)
    assert r.returncode != 0
    assert "SCITT_REQUIRE_PYCOSE=1" in r.stdout


@needs_git
@pytest.mark.skipif(sys.version_info < (3, 11), reason="the neutrality self-test needs Python 3.11")
@pytest.mark.parametrize("variable,inside", [("GIT_DIR", ".git"), ("GIT_INDEX_FILE", ".git/index")])
def test_the_neutrality_self_test_leaves_the_callers_repository_alone(tmp_path, variable, inside):
    local = subprocess.run(
        ["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True, check=True
    ).stdout.split()
    # also for this test's own setup, which must not touch a real repository
    clean = {k: v for k, v in os.environ.items() if k not in local}
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    (decoy / "kept.txt").write_text("kept\n")
    for command in (["init", "-q"], ["add", "-A"]):
        subprocess.run(["git", *command], cwd=decoy, env=clean, check=True)
    before = (decoy / ".git" / "config").read_bytes(), (decoy / ".git" / "index").read_bytes()

    result = subprocess.run(
        [sys.executable, str(ROOT / ".github" / "neutrality_scan.py"), "--self-test"],
        cwd=ROOT, env={**clean, variable: str(decoy / inside)}, capture_output=True, text=True,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert ((decoy / ".git" / "config").read_bytes(), (decoy / ".git" / "index").read_bytes()) == before
