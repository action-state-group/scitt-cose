# SPDX-License-Identifier: Apache-2.0
"""A small unsigned input must not make the strict decoder allocate far more
than it holds: it is refused before cbor2 builds any value."""
from __future__ import annotations

import cbor2
import pytest

from scitt_cose.cose_sign1 import CoseError, sign_sign1, strict_decode
from scitt_cose.receipt import verify_receipt

SHARE, REF = b"\xd8\x1c", b"\xd8\x1d"  # tags 28 and 29


def _uint(n: int) -> bytes:
    return cbor2.dumps(n)


def _nested_sharing(levels: int = 4) -> bytes:
    """Arrays that each reference the previous one twice: 2**levels leaves."""
    items = [SHARE + b"\x81\x48" + b"A" * 8]
    items += [SHARE + b"\x82" + (REF + _uint(i - 1)) * 2 for i in range(1, levels)]
    return bytes([0x80 | 24, levels]) + b"".join(items)


def _repeated_sharing() -> bytes:
    """One string, then references to it."""
    return b"\x84" + SHARE + cbor2.dumps(bytes(16)) + (REF + b"\x00") * 3


HOSTILE = {
    "nested value sharing": _nested_sharing(),
    "repeated value sharing": _repeated_sharing(),
    # tag 256 (string reference namespace), tag 25 (reference)
    "string references": b"\xd9\x01\x00\x82\x43abc\xd8\x19\x00",
    # tag 30 over a tag 4 decimal, which cbor2 converts to a rational
    "rational of a decimal": b"\xd8\x1e\x82\xc4\x82\x01\x01\x01",
    "wide-encoded sharing tag": b"\xdb" + (28).to_bytes(8, "big") + b"\x00",
    "inner tag 18": b"\xd2\x00",
    "array count beyond the input": b"\x9a\x00\xff\xff\xff",
    "map count beyond the input": b"\xba\x00\xff\xff\xff",
    "nested counts beyond the input": b"\x84\x84\x84\x84\x00\x00\x00",
    "string length beyond the input": b"\x5a\xff\xff\xff\xff",
    "indefinite length": b"\x9f\x00\xff",
    "reserved head": b"\x1c",
}


def _message(protected: bytes = b"", unprotected: bytes = b"\xa0") -> bytes:
    return b"\xd2\x84" + cbor2.dumps(protected) + unprotected + b"\x41p\x41s"


@pytest.fixture
def decoded(monkeypatch):
    """Every input handed to a cbor2 decoder. A decode not listed in ``allow``
    is stopped, so a broken guard fails the test without expanding anything."""
    seen: list[bytes] = []
    allow: list[bytes] = []
    real_loads, real_decoder = cbor2.loads, cbor2.CBORDecoder

    def record(data: bytes) -> None:
        seen.append(data)
        if data not in allow:
            raise AssertionError("decoded before it was refused")

    def loads(data, *args, **kwargs):
        record(bytes(data))
        return real_loads(data, *args, **kwargs)

    def decoder(stream, *args, **kwargs):
        record(stream.getvalue())
        return real_decoder(stream, *args, **kwargs)

    monkeypatch.setattr(cbor2, "loads", loads)
    monkeypatch.setattr(cbor2, "CBORDecoder", decoder)
    return seen, allow


@pytest.mark.parametrize("item", HOSTILE.values(), ids=HOSTILE.keys())
def test_refused_in_the_message_before_any_decode(item, decoded):
    msg = _message(unprotected=b"\xa1\x04" + item)
    with pytest.raises(CoseError):
        strict_decode(msg)
    assert decoded[0] == []


@pytest.mark.parametrize("item", HOSTILE.values(), ids=HOSTILE.keys())
def test_refused_in_the_protected_header_before_it_is_decoded(item, decoded):
    msg = _message(protected=b"\xa1\x04" + item)
    seen, allow = decoded
    allow.append(msg)
    with pytest.raises(CoseError):
        strict_decode(msg)
    assert seen == [msg]  # the outer message only


def test_refused_by_the_receipt_verifier(decoded):
    result = verify_receipt(
        _message(unprotected=b"\xa1\x04" + _nested_sharing()),
        leaf_entry_hex="00" * 32,
        log_public_key_pem=b"unused",
    )
    assert not result.ok
    assert "CBOR tag 28" in result.errors[0]
    assert decoded[0] == []


def test_tag_like_octets_inside_a_string_are_accepted():
    msg = _message(unprotected=b"\xa1\x04" + cbor2.dumps(SHARE + REF + b"\x9f"))
    assert strict_decode(msg).tag == 18


@pytest.mark.parametrize("header", ["protected", "unprotected"])
def test_signing_refuses_a_tagged_header(header):
    def signer(*_):
        raise AssertionError("signed a header the verifier refuses")

    with pytest.raises(CoseError, match="CBOR tag 1"):
        sign_sign1(b"p", alg="EdDSA", signer=signer, **{header: {99: cbor2.CBORTag(1, 0)}})


def test_signer_cannot_add_a_tag_after_the_header_check():
    nested: dict = {}

    def signer(*_):
        nested[1] = cbor2.CBORTag(1, 0)
        return bytes(64)

    msg = sign_sign1(b"p", alg="EdDSA", signer=signer, unprotected={99: nested})
    assert strict_decode(msg).tag == 18


@pytest.mark.parametrize("detached", [False, True])
def test_signed_octets_match_a_whole_message_encoding(detached):
    unprotected = {99: [cbor2.undefined, cbor2.CBORSimpleValue(5), {1: None}], 4: b"kid"}
    msg = sign_sign1(
        b"p" * 300, alg="EdDSA", signer=lambda *_: bytes(64),
        unprotected=unprotected, detached=detached,
    )
    payload = None if detached else b"p" * 300
    whole = cbor2.CBORTag(18, [cbor2.dumps({1: -8}), unprotected, payload, bytes(64)])
    assert msg == cbor2.dumps(whole)
