# SPDX-License-Identifier: Apache-2.0
"""The Signed Statement limits (docs/verification-trust-model.md): no array or
map nested more than 32 levels, counted with the header map and the outer
array, every integer within -2^63 .. 2^63-1, and no array of more than 131072
elements or map of more than 131072 pairs. The Go verifier enforces the same; tests/test_crosslang_go.py runs the shared vectors through both."""
from __future__ import annotations

import cbor2
import pytest

from scitt_cose.cose_sign1 import MAX_STATEMENT_COUNT, CoseError, sign_sign1, strict_decode
from scitt_cose.statement import attach_receipts, extract_receipts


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



def _array(size: int) -> bytes:
    return b"\x9a" + size.to_bytes(4, "big") + b"\x00" * size


def _wrap(protected_value: bytes = b"\x00", unprotected: bytes = b"\xa0") -> bytes:
    protected = bytes.fromhex("a201271863") + protected_value
    return (b"\xd2\x84" + cbor2.dumps(protected) + unprotected + b"\x41p" + b"\x58\x40" + bytes(64))


def test_the_limit_is_131072():
    assert MAX_STATEMENT_COUNT == 131072


@pytest.mark.parametrize("size, ok", [(131072, True), (131073, False)])
def test_an_array_or_map_may_hold_131072_elements(size, ok):
    pairs = b"\xba" + size.to_bytes(4, "big") + b"".join(cbor2.dumps(i) + b"\x00" for i in range(size))
    for where, msg in {
        "protected array": _wrap(_array(size)),
        "protected map": _wrap(pairs),
        "unprotected array": _wrap(unprotected=b"\xa1\x18\x63" + _array(size)),
        "unprotected map": _wrap(unprotected=b"\xa1\x18\x63" + pairs),
    }.items():
        if ok:
            assert strict_decode(msg).tag == 18, where
        else:
            with pytest.raises(CoseError, match="more than 131072 elements"):
                strict_decode(msg)


def test_a_head_cut_inside_its_count_is_truncated_not_over_the_limit():
    # The three octets present would read as a count of 196608, over the limit,
    # but the head itself is cut, so the refusal is for the truncation.
    with pytest.raises(CoseError, match="truncated"):
        strict_decode(_wrap(b"\x9a\x03\x00\x00"))


def test_a_complete_head_over_the_limit_is_refused_for_the_count_whatever_follows():
    with pytest.raises(CoseError, match="more than 131072 elements"):
        strict_decode(_wrap(b"\x9a\x00\x03\x00\x00"))


def test_receipts_decoding_keeps_its_own_rule():
    assert strict_decode(_wrap(_array(131073)), statement=False).tag == 18


@pytest.mark.parametrize("header", ["protected", "unprotected"])
def test_signing_refuses_a_header_past_the_count_limit(header):
    def signer(*_):
        raise AssertionError("signed a header the verifier refuses")

    with pytest.raises(CoseError, match="more than 131072 elements"):
        sign_sign1(b"p", alg="EdDSA", signer=signer, **{header: {99: [0] * 131073}})
    msg = sign_sign1(b"p", alg="EdDSA", signer=lambda *_: bytes(64), **{header: {99: [0] * 131072}})
    assert strict_decode(msg).tag == 18


def test_attach_receipts_refuses_to_leave_the_receipt_array_over_the_limit():
    # Label 394 is 0x19 0x01 0x8a.
    base = _wrap(unprotected=b"\xa1\x19\x01\x8a\x9a" + (131071).to_bytes(4, "big") + b"\x40" * 131071)
    full = attach_receipts(base, [b""])
    assert len(extract_receipts(full)) == 131072
    with pytest.raises(CoseError, match="more than 131072 elements"):
        attach_receipts(full, [b""])


def test_attach_receipts_refuses_to_leave_the_unprotected_map_over_the_limit():
    def table(size: int) -> bytes:  # keys 1000.. keep clear of label 394
        return b"\xba" + size.to_bytes(4, "big") + b"".join(cbor2.dumps(1000 + i) + b"\x00" for i in range(size))

    below = _wrap(unprotected=table(131071))
    full = attach_receipts(below, [b""])
    assert len(strict_decode(full).value[1]) == 131072
    with pytest.raises(CoseError, match="more than 131072 elements"):
        attach_receipts(_wrap(unprotected=table(131072)), [b""])
