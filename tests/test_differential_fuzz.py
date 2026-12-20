# SPDX-License-Identifier: Apache-2.0
"""Bounded differential-fuzz smoke test wired into the unit suite.

The full corpus runs in the dedicated CI `fuzz` job (scripts/differential_fuzz.py
with a larger iteration budget). This test runs a small deterministic batch so a
NEW Python-vs-Go verifier divergence (one not in tests/fuzz/baseline.json) is
caught even in a plain `pytest` run.

Like test_crosslang_go.py it SKIPS when Go is unavailable and FAILS that skip
when SCITT_REQUIRE_GO=1 (CI), so the cross-language fuzz can never silently
vanish.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import differential_fuzz  # noqa: E402
import fuzz_signed  # noqa: E402

GO_DIR = REPO / "scitt-cose-go-verify"
_REQUIRE_GO = os.environ.get("SCITT_REQUIRE_GO") == "1"


def _skip_or_fail(reason: str) -> None:
    if _REQUIRE_GO:
        pytest.fail(f"SCITT_REQUIRE_GO=1 but differential fuzz unavailable: {reason}")
    pytest.skip(reason)


@pytest.fixture(scope="session")
def go_binary(tmp_path_factory: pytest.TempPathFactory) -> str:
    go = shutil.which("go")
    if go is None:
        _skip_or_fail("go is not on PATH")
    out = tmp_path_factory.mktemp("gv") / "scitt-cose-go-verify"
    try:
        proc = subprocess.run([go, "build", "-o", str(out), "."], cwd=str(GO_DIR),
                              capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:  # pragma: no cover - env
        _skip_or_fail(f"could not run `go build`: {exc}")
    if proc.returncode != 0:  # pragma: no cover - env
        _skip_or_fail(f"go build failed: {proc.stderr}")
    return str(out)


@pytest.fixture(autouse=True)
def empty_corpus(monkeypatch, tmp_path: Path) -> None:
    """What these tests expect must not change when a file joins the corpus."""
    folder = tmp_path / "empty-corpus"
    folder.mkdir()
    monkeypatch.setattr(differential_fuzz, "CORPUS", folder)


def test_no_new_verifier_divergence(go_binary):
    """A small deterministic fuzz batch must surface no divergence outside the
    committed baseline. (The big run is the CI `fuzz` job.)

    The committed seed and the full output are a deliberate exception to the
    nightly run's redaction: a red pull request must be reproducible by its
    author. This is a separate process, so it replays the committed corpus too."""
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "differential_fuzz.py"),
         "--go-binary", go_binary, "--iterations", "120", "--seed", "20250612"],
        capture_output=True, text=True, timeout=600,
    )
    if proc.returncode:
        pytest.fail(f"scripts/differential_fuzz.py --iterations 120 --seed 20250612 exited {proc.returncode}:\n"
                    f"{proc.stdout}{proc.stderr}", pytrace=False)


@pytest.mark.parametrize("limit", fuzz_signed.GO_LIMITS)
def test_statements_past_a_go_limit_are_a_known_divergence(monkeypatch, go_binary, capsys, limit):
    _only(monkeypatch, "statement", limit)
    code = differential_fuzz.main(["--go-binary", go_binary, "--iterations", "64", "--seed", "1", "--redact"])
    out = capsys.readouterr().out
    known, new = out.count(f"[known] conformance:statement:py=VALID:go=INVALID:{limit}"), out.count("[NEW]")
    if (code, known, new) != (2, 1, 0):  # 2: no receipts here
        # Counts only: an assert would show the run's output.
        pytest.fail(f"exit code {code}, {known} known and {new} new differences", pytrace=False)


def test_a_known_limit_hides_no_other_statement():
    known = json.loads(differential_fuzz.BASELINE.read_text())["known"]
    split = {"py": "VALID", "go": "INVALID"}
    assert differential_fuzz._signature("statement", split) not in known
    for limit in fuzz_signed.GO_LIMITS:
        assert differential_fuzz._signature("statement", split, limit) in known
        for other in ({"py": "INVALID", "go": "VALID"}, {"py": "CRASH", "go": "INVALID"}):
            assert differential_fuzz._signature("statement", other, limit) not in known


def test_redact_says_only_that_an_input_differs(monkeypatch, stand_in, capsys):
    _only(monkeypatch, "receipt", "crit")
    argv = ["--go-binary", stand_in(NO_CRIT), "--iterations", "64", "--seed", "77001", "--redact"]
    assert differential_fuzz.main(argv) == 1
    out = capsys.readouterr().out
    assert "[NEW] input sha256 " in out
    # Baseline entries are public already and may be printed.
    for told in ("conformance:receipt", "crit", "mutator", "77001"):
        assert told not in out


def test_redact_takes_a_random_seed(monkeypatch, stand_in, capsys):
    states = []

    def inputs(rng, seeds, keys):
        states.append(rng.getstate())
        return iter(())

    monkeypatch.setattr(differential_fuzz, "_generated", inputs)
    for extra in (["--redact"], ["--redact"], []):
        differential_fuzz.main(["--go-binary", "unused", "--iterations", "0", *extra])
    assert states[0] != states[1]
    assert states[2] == random.Random(1).getstate()


# A second verifier with one check removed: this package's own, taking the Go
# command's arguments, so these tests need neither Go nor Rust.
STAND_IN = """#!{python}
import sys
sys.path.insert(0, {repo!r})
import cbor2
from scitt_cose import cli, cose_sign1, receipt
{defect}
args = sys.argv[1:]
if "--alg" in args:
    at = args.index("--alg")
    del args[at:at + 2]
names = {{"--pubkey": "--statement-pubkey", "--log-pubkey": "--receipt-log-pubkey"}}
sys.exit(cli.main([names.get(a, a) for a in args]))
"""


NO_CRIT = "cose_sign1._check_critical_headers = receipt._check_critical_headers = lambda *a: None"


@pytest.fixture
def stand_in(tmp_path: Path):
    def make(defect: str = "") -> str:
        path = tmp_path / "verifier"
        path.write_text(STAND_IN.format(python=sys.executable, repo=str(REPO), defect=defect))
        path.chmod(0o755)
        return str(path)
    return make


def _only(monkeypatch, kind: str, change: str) -> None:
    """Generate signed inputs of one kind with one change, and unchanged ones."""
    make = getattr(fuzz_signed, kind)

    def inputs(rng, seeds, keys):
        pubkey = keys / "k.pub"
        pubkey.write_bytes(fuzz_signed.PEM)
        while True:
            made, data, *leaf = make(rng)
            if made in ("none", change):
                seed = {"id": "signed", "kind": kind, "pubkey": pubkey, "alg": "EdDSA",
                        "leaf_entry": leaf[0] if leaf else ""}
                if made in fuzz_signed.GO_LIMITS:
                    seed["trait"] = made
                yield seed, made, data

    monkeypatch.setattr(differential_fuzz, "_generated", inputs)


def test_a_verifier_with_no_defect_agrees(stand_in, capsys):
    other = stand_in()
    assert differential_fuzz.main(["--go-binary", other, "--rust-binary", other, "--iterations", "64"]) == 0
    assert "signatures observed: 0" in capsys.readouterr().out


@pytest.mark.parametrize("kind, change, defect", [
    ("statement", "signature", "cose_sign1._ed25519.verify = lambda *a: None"),
    ("statement", "crit", NO_CRIT),
    ("statement", "repeat", "cose_sign1._strict_decode_item = lambda raw, *a, **k: cbor2.loads(raw)"),
    ("receipt", "signature", "cose_sign1._ed25519.verify = lambda *a: None"),
    ("receipt", "depth", "receipt._encoding_rule.MAX_DEPTH = 64"),
    ("receipt", "proofs", "receipt._MAX_INCLUSION_PROOFS = 100"),
])
def test_a_missing_check_is_reported(monkeypatch, stand_in, capsys, kind, change, defect):
    _only(monkeypatch, kind, change)
    code = differential_fuzz.main(["--go-binary", stand_in(defect), "--iterations", "64"])
    out = capsys.readouterr().out
    assert code == 1, out
    assert f"conformance:{kind}:py=INVALID:go=VALID" in out


def test_a_defect_in_the_rust_verifier_is_reported(monkeypatch, stand_in, tmp_path, capsys):
    _only(monkeypatch, "receipt", "crit")
    sound = shutil.copy(stand_in(), tmp_path / "sound")
    wrong = stand_in(NO_CRIT)
    assert differential_fuzz.main(["--go-binary", str(sound), "--rust-binary", wrong, "--iterations", "64"]) == 1
    assert "conformance:receipt:py=INVALID:go=INVALID:rust=VALID" in capsys.readouterr().out


def test_a_written_finding_replays_from_the_corpus(monkeypatch, stand_in, tmp_path, capsys):
    _only(monkeypatch, "receipt", "signature")
    wrong = stand_in("cose_sign1._ed25519.verify = lambda *a: None")
    found = tmp_path / "found"
    assert differential_fuzz.main(["--go-binary", wrong, "--iterations", "64", "--write-findings", str(found)]) == 1
    entry = json.loads(next(found.glob("*.json")).read_text())
    assert bytes.fromhex(entry["input_hex"]) == next(found.glob("*.bin")).read_bytes()
    capsys.readouterr()

    monkeypatch.setattr(differential_fuzz, "CORPUS", found)
    assert differential_fuzz.main(["--go-binary", wrong, "--iterations", "0"]) == 1
    assert "mutator=corpus" in capsys.readouterr().out


def test_accepted_corpus_inputs_do_not_make_a_run_pass(monkeypatch, stand_in, tmp_path, capsys):
    folder = tmp_path / "accepted"
    folder.mkdir()
    rng = random.Random(5)
    for kind in ("statement", "receipt"):
        change = None
        while change != "none":
            change, data, *leaf = getattr(fuzz_signed, kind)(rng)
        (folder / f"{kind}.json").write_text(json.dumps({
            "kind": kind, "alg": "EdDSA", "leaf_entry": leaf[0] if leaf else "",
            "pubkey_pem": fuzz_signed.PEM.decode(), "input_hex": data.hex()}))
    monkeypatch.setattr(differential_fuzz, "CORPUS", folder)
    assert differential_fuzz.main(["--go-binary", stand_in(), "--iterations", "0"]) == 2
    out = capsys.readouterr().out
    assert "2 inputs (2 from the corpus)" in out and "signatures observed: 0" in out
    assert "accepted by every verifier: 0 statements, 0 receipts" in out


@pytest.mark.parametrize("kind", ["statement", "receipt"])
def test_signed_inputs_are_accepted_until_changed(kind, tmp_path):
    """Else every comparison would stop at the signature."""
    make = getattr(fuzz_signed, kind)
    rng, again = random.Random(5), random.Random(5)
    pubkey = tmp_path / "k.pub"
    pubkey.write_bytes(fuzz_signed.PEM)
    verdicts = []
    while len(verdicts) < 5:
        change, data, *leaf = make(rng)
        assert make(again)[1] == data
        if change == "none":
            path = tmp_path / "input"
            path.write_bytes(data)
            seed = {"kind": kind, "pubkey": pubkey, "leaf_entry": leaf[0] if leaf else ""}
            verdicts.append(differential_fuzz._py_verdict(path, seed))
    assert set(verdicts) == {"VALID"}
