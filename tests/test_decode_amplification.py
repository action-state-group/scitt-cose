# SPDX-License-Identifier: Apache-2.0
"""A small unsigned input must not make the strict decoder allocate far more
than it holds: it is refused before cbor2 builds any value."""
from __future__ import annotations

import sys
from pathlib import Path

import cbor2
import pytest

from scitt_cose.cose_sign1 import CoseError, strict_decode
from scitt_cose.receipt import verify_receipt

SHARE, REF = b"\xd8\x1c", b"\xd8\x1d"  # tags 28 and 29


def _uint(n: int) -> bytes:
    return cbor2.dumps(n)


def _nested_sharing(levels: int = 20) -> bytes:
    """Arrays that each reference the previous one twice: 2**levels leaves."""
    items = [SHARE + b"\x81\x48" + b"A" * 8]
    items += [SHARE + b"\x82" + (REF + _uint(i - 1)) * 2 for i in range(1, levels)]
    return bytes([0x80 | 24, levels]) + b"".join(items)


def _repeated_sharing() -> bytes:
    """One 10,000-byte string referenced 1,000 times: about 13 KB, 10 MB out."""
    return b"\x99\x03\xe9" + SHARE + cbor2.dumps(bytes(10_000)) + (REF + b"\x00") * 1000


HOSTILE = {
    "nested value sharing": _nested_sharing(),
    "repeated value sharing": _repeated_sharing(),
    # tag 256 (string reference namespace), tag 25 (reference)
    "string references": b"\xd9\x01\x00\x82\x43abc\xd8\x19\x00",
    # tag 30 over a tag 4 decimal: a rational conversion of 10**100000000
    "rational of a huge decimal": b"\xd8\x1e\x82\xc4\x82\x1a\x05\xf5\xe1\x00\x01\x01",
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
    """Every input handed to a cbor2 decoder, in order."""
    seen: list[bytes] = []
    real_loads, real_decoder = cbor2.loads, cbor2.CBORDecoder

    def loads(data, *args, **kwargs):
        seen.append(bytes(data))
        return real_loads(data, *args, **kwargs)

    def decoder(stream, *args, **kwargs):
        seen.append(stream.getvalue())
        return real_decoder(stream, *args, **kwargs)

    monkeypatch.setattr(cbor2, "loads", loads)
    monkeypatch.setattr(cbor2, "CBORDecoder", decoder)
    return seen


@pytest.mark.parametrize("item", HOSTILE.values(), ids=HOSTILE.keys())
def test_refused_in_the_message_before_any_decode(item, decoded):
    msg = _message(unprotected=b"\xa1\x04" + item)
    with pytest.raises(CoseError):
        strict_decode(msg)
    assert decoded == []


@pytest.mark.parametrize("item", HOSTILE.values(), ids=HOSTILE.keys())
def test_refused_in_the_protected_header_before_it_is_decoded(item, decoded):
    msg = _message(protected=b"\xa1\x04" + item)
    with pytest.raises(CoseError):
        strict_decode(msg)
    assert decoded == [msg]  # the outer message only


def test_refused_by_the_receipt_verifier(decoded):
    result = verify_receipt(
        _message(unprotected=b"\xa1\x04" + _nested_sharing()),
        leaf_entry_hex="00" * 32,
        log_public_key_pem=b"unused",
    )
    assert not result.ok
    assert "CBOR tag 28" in result.errors[0]
    assert decoded == []


def test_hosted_alg_peek_does_not_decode(decoded, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "hosted_profiles"))
    monkeypatch.delitem(sys.modules, "mldsa_backend", raising=False)
    import mldsa_backend

    assert mldsa_backend.message_alg(_message(unprotected=b"\xa1\x04" + _nested_sharing())) is None
    assert decoded == []


def test_tag_like_octets_inside_a_string_are_accepted():
    msg = _message(unprotected=b"\xa1\x04" + cbor2.dumps(SHARE + REF + b"\x9f"))
    assert strict_decode(msg).tag == 18
