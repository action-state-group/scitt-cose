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

import os
import shutil
import subprocess
import sys
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scitt_cose import CoseError, verify_sign1

REPO = Path(__file__).resolve().parents[1]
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


def test_no_new_verifier_divergence(go_binary):
    """A small deterministic fuzz batch must surface no divergence outside the
    committed baseline. (The big run is the CI `fuzz` job.)"""
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "differential_fuzz.py"),
         "--go-binary", go_binary, "--iterations", "120", "--seed", "20250612"],
        capture_output=True, text=True, timeout=600,
    )
    assert proc.returncode == 0, (
        "differential fuzz found a NEW Python<->Go verifier divergence "
        f"not in tests/fuzz/baseline.json:\n{proc.stdout}\n{proc.stderr}"
    )


def test_tagged_protected_header_is_a_known_difference(go_binary, tmp_path):
    """A deliberate split: Python refuses a tag in a statement's protected
    header and Go accepts it. The fuzzer does not exempt it (its mutants are
    not re-signed, so they cannot reach it); this pins it."""
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "issuer.pub").write_bytes(pub)
    protected = cbor2.dumps({1: -8, 99: cbor2.CBORTag(1, 0)})
    signature = key.sign(cbor2.dumps(["Signature1", protected, b"", b"x"]))
    data = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, b"x", signature]))
    (tmp_path / "tagged.cose").write_bytes(data)

    with pytest.raises(CoseError, match="CBOR tag 1"):
        verify_sign1(data, public_key_pem=pub)
    go = subprocess.run(
        [go_binary, "--statement", str(tmp_path / "tagged.cose"),
         "--pubkey", str(tmp_path / "issuer.pub"), "--alg", "EdDSA"],
        capture_output=True, timeout=60,
    )
    assert go.returncode == 0, go.stdout
