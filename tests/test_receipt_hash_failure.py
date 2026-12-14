# SPDX-License-Identifier: Apache-2.0
"""A platform SHA-256 that fails is "could not compute", never an invalid
receipt (scitt-cose#182). A receipt that is really invalid still reads invalid.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from hosted_profiles.hosted import verify_payload
from scitt_cose import HashComputationError, merkle
from scitt_cose.cose_sign1 import CoseError
from scitt_cose.receipt import build_receipt, verify_receipt
from scitt_cose.vectors import check_vector

VECTORS = Path(__file__).parent.parent / "test-vectors"
CCF = VECTORS / "v1" / "valid-ccf-vds2"
ENTRIES = [bytes([i, 7, i]).hex() for i in range(6)]
IDX = 4


class _BadDigest:
    """A hash object whose .digest() fails (a failure at finalization)."""

    def digest(self):
        raise ValueError("digest unavailable")


def _failing(mode, real=hashlib.sha256):
    """A stand-in for hashlib.sha256 that fails on the first call ("ctor"),
    on .digest() ("digest"), or on the second call ("second")."""
    calls = {"n": 0}

    def sha256(data=b"", **kw):
        calls["n"] += 1
        if mode == "ctor" or (mode == "second" and calls["n"] == 2):
            raise ValueError("unsupported hash type sha256")
        if mode == "digest":
            return _BadDigest()
        return real(data, **kw)

    return sha256


def _patch(monkeypatch, mode):
    """Make only merkle's SHA-256 fail; the rest of the process keeps hashlib."""
    monkeypatch.setattr(merkle, "hashlib", SimpleNamespace(sha256=_failing(mode)))


@pytest.fixture
def rfc9162(eddsa_keys):
    priv, pub = eddsa_keys
    receipt = build_receipt(
        leaf_entry_hex=ENTRIES[IDX], leaf_index=IDX, tree_entries_hex=ENTRIES,
        alg="EdDSA", log_private_key_pem=priv, detached=True,
    )
    return receipt, ENTRIES[IDX], pub


@pytest.fixture
def ccf():
    statement = (CCF / "statement.cose").read_bytes()
    return (
        (CCF / "receipt.cose").read_bytes(),
        hashlib.sha256(statement).hexdigest(),
        (CCF / "log-key.pub").read_bytes(),
    )


def _assert_hash_failure(res):
    assert res.ok is False
    assert res.failed_at == "hash"
    assert isinstance(res.hash_error, HashComputationError)
    assert isinstance(res.hash_error.__cause__, ValueError)
    assert res.root is None and res.tree_size is None and res.leaf_index is None
    assert any("could not compute" in e for e in res.errors)


@pytest.mark.parametrize("mode", ["ctor", "digest", "second"])
@pytest.mark.parametrize("which", ["rfc9162", "ccf"])
def test_failing_hash_is_not_an_invalid_receipt(monkeypatch, request, which, mode):
    receipt, leaf, pub = request.getfixturevalue(which)
    # A real hash first, so the receipt is valid when the hash works.
    assert verify_receipt(receipt, leaf_entry_hex=leaf, log_public_key_pem=pub).ok
    _patch(monkeypatch, mode)
    res = verify_receipt(receipt, leaf_entry_hex=leaf, log_public_key_pem=pub)
    _assert_hash_failure(res)


def test_hash_error_is_not_a_cose_error():
    assert not issubclass(HashComputationError, CoseError)


def test_invalid_receipts_stay_invalid(rfc9162, ccf, eddsa_keys, other_eddsa_keys):
    receipt, leaf, pub = rfc9162
    wrong_key = other_eddsa_keys[1]
    res = verify_receipt(receipt, leaf_entry_hex=leaf, log_public_key_pem=wrong_key)
    assert res.ok is False and res.failed_at == "signature" and res.hash_error is None
    assert any("signature did not verify" in e for e in res.errors)

    wrong_leaf = ENTRIES[0]
    res = verify_receipt(receipt, leaf_entry_hex=wrong_leaf, log_public_key_pem=pub)
    assert res.ok is False and res.failed_at != "hash" and res.hash_error is None
    assert res.errors

    crec, cleaf, cpub = ccf
    res = verify_receipt(crec, leaf_entry_hex="00" * 32, log_public_key_pem=cpub)
    assert res.ok is False and res.failed_at != "hash" and res.hash_error is None
    assert res.errors


@pytest.mark.parametrize("which", ["rfc9162", "ccf"])
@pytest.mark.parametrize("bad", [None, 7, "zz", "abc"])
def test_unusable_leaf_hex_is_invalid_input_not_a_raise(request, which, bad):
    receipt, _leaf, pub = request.getfixturevalue(which)
    res = verify_receipt(receipt, leaf_entry_hex=bad, log_public_key_pem=pub)
    assert res.ok is False and res.failed_at != "hash" and res.hash_error is None
    assert any("leaf_entry_hex is not valid hex" in e for e in res.errors)


def test_hosted_verify_reads_a_hash_failure_as_not_checked(monkeypatch, rfc9162):
    receipt, leaf, pub = rfc9162
    req = {
        "receipt_b64": base64.b64encode(receipt).decode(),
        "log_pubkey_pem": pub.decode(),
        "leaf_entry_hex": leaf,
    }
    assert verify_payload(req)["receipt"]["ok"] is True

    _patch(monkeypatch, "ctor")
    out = verify_payload(req)
    assert out["valid"] is False
    assert out["receipt"]["ok"] is False
    assert out["receipt"]["not_checked"]
    assert out["receipt"]["failed_at"] == "hash"

    monkeypatch.undo()
    req["leaf_entry_hex"] = ENTRIES[0]
    bad = verify_payload(req)["receipt"]
    assert bad["ok"] is False and "not_checked" not in bad


def test_a_vector_cannot_pass_on_a_hash_failure(monkeypatch):
    d = VECTORS / "v1" / "fail-tampered-path"
    expected = json.loads((d / "expected.json").read_text())
    assert check_vector(d, expected) == []
    _patch(monkeypatch, "ctor")
    mismatches = check_vector(d, expected)
    assert any("could not be computed" in m for m in mismatches)
