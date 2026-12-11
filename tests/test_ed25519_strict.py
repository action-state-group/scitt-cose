# SPDX-License-Identifier: Apache-2.0
"""Ed25519 is verified strictly (#103): no small-order or non-canonical key or
R, in the signature layer and through every public entry point."""
from __future__ import annotations

import json
from pathlib import Path

import cbor2
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from scitt_cose import CoseError, _ed25519, parse_signed_statement, verify_receipt, verify_sign1

FIXTURES = Path(__file__).parent / "fixtures" / "ed25519"
SHARED = json.loads((FIXTURES / "ed25519-vectors.json").read_text())
ENTRY = json.loads((FIXTURES / "entry-cases.json").read_text())


def _cose_key(raw: bytes) -> dict:
    return {1: 1, -1: 6, -2: raw}


def _pem(raw: bytes) -> bytes:
    return ed25519.Ed25519PublicKey.from_public_bytes(raw).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def test_every_shared_case_is_there():
    assert len(SHARED["ed25519_cases"]) == 54 and len(SHARED["cose_cases"]) == 14


@pytest.mark.parametrize("case", SHARED["ed25519_cases"], ids=lambda c: c["name"])
def test_shared_signature_case(case):
    try:
        key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(case["public_key_hex"]))
        _ed25519.verify(key, bytes.fromhex(case["signature_hex"]), bytes.fromhex(case["message_hex"]))
        accepted = True
    except (InvalidSignature, ValueError):
        accepted = False
    assert accepted is case["valid"]


@pytest.mark.parametrize("case", SHARED["cose_cases"], ids=lambda c: c["name"])
def test_shared_cose_case(case):
    message = bytes.fromhex(case["cose_hex"])
    kid = cbor2.loads(cbor2.loads(message).value[0])[4]
    if case["valid"]:
        verify_sign1(message, cose_key=_cose_key(kid))
    else:
        with pytest.raises(CoseError):
            verify_sign1(message, cose_key=_cose_key(kid))


@pytest.mark.parametrize("case", ENTRY["statements"], ids=lambda c: c["alg"])
def test_statement_entries(case):
    honest = bytes.fromhex(case["honest_hex"])
    forged = bytes.fromhex(case["forged_hex"])
    honest_pem = ENTRY["honest_key_pem"].encode()
    identity = bytes.fromhex(ENTRY["identity_key_hex"])

    verify_sign1(honest, public_key_pem=honest_pem)
    assert parse_signed_statement(honest, public_key_pem=honest_pem)["signature_verified"] is True
    for key in ({"public_key_pem": _pem(identity)}, {"cose_key": _cose_key(identity)}):
        with pytest.raises(CoseError, match="signature verification FAILED"):
            verify_sign1(forged, **key)
    assert parse_signed_statement(forged, public_key_pem=_pem(identity))["signature_verified"] is False


def test_receipt_entry():
    leaf = ENTRY["leaf_entry_hex"]
    assert verify_receipt(
        bytes.fromhex(ENTRY["receipt_honest_hex"]),
        leaf_entry_hex=leaf,
        log_public_key_pem=ENTRY["honest_key_pem"].encode(),
    ).ok
    forged = verify_receipt(
        bytes.fromhex(ENTRY["receipt_forged_hex"]),
        leaf_entry_hex=leaf,
        log_public_key_pem=ENTRY["identity_key_pem"].encode(),
    )
    assert not forged.ok and forged.failed_at == "signature", forged


def test_forged_cases_are_refused_only_by_the_new_check():
    """Plain OpenSSL accepts them, so a path that skips the check would too.
    Not every OpenSSL build does; there this proves nothing and is skipped."""
    identity = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(ENTRY["identity_key_hex"]))
    forged = cbor2.loads(bytes.fromhex(ENTRY["statements"][0]["forged_hex"])).value
    tbs = cbor2.dumps(["Signature1", forged[0], b"", forged[2]])
    try:
        identity.verify(forged[3], tbs)
    except InvalidSignature:
        pytest.skip("this OpenSSL build already refuses a small-order key")
