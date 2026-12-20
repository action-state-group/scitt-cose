# SPDX-License-Identifier: Apache-2.0
"""The Signed Statement limits (docs/verification-trust-model.md): no array or
map nested more than 32 levels, counted with the header map and the outer
array, and every integer within -2^63 .. 2^63-1. The Go verifier enforces the
same; tests/test_crosslang_go.py runs the shared vectors through both."""
from __future__ import annotations

import cbor2
import pytest

from scitt_cose.cose_sign1 import CoseError, sign_sign1, strict_decode


def _nested(levels: int) -> object:
    value: object = 0
    for _ in range(levels):
        value = [value]
    return value


def _message(protected: dict | None = None, unprotected: dict | None = None) -> bytes:
    protected_bstr = cbor2.dumps({1: -8, **(protected or {})})
    return cbor2.dumps(cbor2.CBORTag(18, [protected_bstr, unprotected or {}, b"p", bytes(64)]))


@pytest.mark.parametrize("levels, ok", [(31, True), (32, False)])
def test_protected_header_value_nests_31_levels(levels, ok):
    msg = _message(protected={99: _nested(levels)})
    if ok:
        assert strict_decode(msg).tag == 18
    else:
        with pytest.raises(CoseError, match="more than 32 levels"):
            strict_decode(msg)


@pytest.mark.parametrize("levels, ok", [(30, True), (31, False)])
def test_unprotected_header_value_nests_30_levels(levels, ok):
    msg = _message(unprotected={99: _nested(levels)})
    if ok:
        assert strict_decode(msg).tag == 18
    else:
        with pytest.raises(CoseError, match="more than 32 levels"):
            strict_decode(msg)


@pytest.mark.parametrize("header", ["protected", "unprotected"])
def test_signing_refuses_a_header_past_the_depth_limit(header):
    def signer(*_):
        raise AssertionError("signed a header the verifier refuses")

    levels = 31 if header == "unprotected" else 32
    with pytest.raises(CoseError, match="more than 32 levels"):
        sign_sign1(b"p", alg="EdDSA", signer=signer, **{header: {99: _nested(levels)}})
    deepest = 30 if header == "unprotected" else 31
    msg = sign_sign1(b"p", alg="EdDSA", signer=lambda *_: bytes(64), **{header: {99: _nested(deepest)}})
    assert strict_decode(msg).tag == 18


@pytest.mark.parametrize("value, ok", [
    (2**63 - 1, True), (-(2**63), True), (2**63, False), (-(2**63) - 1, False), (2**64 - 1, False),
])
def test_integers_stay_within_64_signed_bits(value, ok):
    for where in ("value", "label", "unprotected"):
        header = {99: value} if where == "value" else {value: 0}
        msg = _message(**({"unprotected": header} if where == "unprotected" else {"protected": header}))
        if ok:
            assert strict_decode(msg).tag == 18
        else:
            with pytest.raises(CoseError, match="64 signed bits"):
                strict_decode(msg)


def test_receipt_decoding_keeps_its_own_rule():
    msg = _message(protected={99: 2**63})
    assert strict_decode(msg, statement=False).tag == 18


def test_a_receipt_is_signed_and_verified_under_its_own_rule(eddsa_keys):
    from scitt_cose.receipt import build_receipt, verify_receipt

    priv, pub = eddsa_keys
    entries = ["aa", "bb", "cc"]
    receipt = build_receipt(
        leaf_entry_hex="bb", leaf_index=1, tree_entries_hex=entries, alg="EdDSA",
        log_private_key_pem=priv, iat=2**63,
    )
    assert verify_receipt(receipt, leaf_entry_hex="bb", log_public_key_pem=pub).ok


def test_the_ml_dsa_peek_reads_a_receipt_the_statement_limits_would_refuse():
    from hosted_profiles.mldsa_backend import message_alg

    protected = cbor2.dumps({1: -49, 99: 2**63})
    msg = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, None, bytes(64)]))
    assert message_alg(msg, payload="detached") == -49
