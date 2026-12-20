# SPDX-License-Identifier: Apache-2.0
"""Signed inputs for ``differential_fuzz.py``.

A mutation of a committed vector nearly always breaks its signature, so both
verifiers refuse it whatever else they think of it. Here the change is made
first and the message is signed afterwards, with a fixed test key: only the
check on the change itself can refuse it. Nothing here imports ``scitt_cose``.
"""
from __future__ import annotations

import hashlib
import random
from typing import Any

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"scitt-cose fuzz test key").digest())
PEM = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
PRIVATE = -65538  # a label neither verifier reads

#: One CBOR item each: odd numbers, floats, simple values, tags and strings.
ITEMS = [bytes.fromhex(h) for h in (
    "1800", "190001", "1b0000000000000001", "3800", "1b7fffffffffffffff", "1bffffffffffffffff", "3bffffffffffffffff",
    "f90000", "f97e00", "fb3ff0000000000000", "f4", "f6", "f7", "f0", "f820", "f818", "c24101", "c101", "1c",
    "61ff", "62c080", "63eda080", "780161", "7f6161ff", "580161", "5f4161ff", "9f01ff", "bf0101ff", "a201000100",
    "a20100180100", "a2616101614102", "a261610178016102", "a1f600", "a1410100")]

#: The Go verifier's COSE library refuses a statement nested more than 32 levels
#: deep, and an integer outside 64 signed bits anywhere in a statement's
#: headers. Python reads both. Each is a change of its own, so that
#: ``tests/fuzz/baseline.json`` can list it and nothing else.
GO_LIMITS = ("past-go-depth", "past-int64")
STATEMENT_DEPTHS = [1, 13, 14, 15, 16, 17, 28, 29, 30]
PAST_GO_DEPTHS = [31, 32, 33, 64]
PAST_INT64 = [item for item in ITEMS if item[1:] == b"\xff" * 8]
STATEMENT_ITEMS = [item for item in ITEMS if item not in PAST_INT64]

Pairs = list[tuple[bytes, bytes]]


def _enc(value: Any) -> bytes:
    return cbor2.dumps(value)


def _head(major: int, count: int) -> bytes:
    return bytes([major << 5 | count]) if count < 24 else bytes([major << 5 | 24, count])


def _map(pairs: Pairs) -> bytes:
    """Written member by member, so a label may repeat."""
    return _head(5, len(pairs)) + b"".join(k + v for k, v in pairs)


def _array(items: list[bytes]) -> bytes:
    return _head(4, len(items)) + b"".join(items)


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _nested(rng: random.Random, depths: list[int]) -> bytes:
    opening = rng.choice([b"\x81", b"\xa1\x00"])
    return opening * rng.choice(depths) + b"\x00"


def _change(rng: random.Random, change: str, protected: Pairs, unprotected: Pairs, claims: Pairs,
            depths: list[int], items: list[bytes]) -> None:
    """Apply a change both kinds of message share."""
    if change == "repeat":
        pairs = rng.choice([protected, unprotected, claims])
        if pairs:
            label, value = rng.choice(pairs)
            # The same label again, half of the time in a longer encoding.
            longer = {b"\x01": b"\x18\x01", b"\x02": b"\x18\x02", b"\x03": b"\x18\x03", b"\x0f": b"\x18\x0f"}
            twin = longer.get(label, label) if rng.random() < 0.5 else label
            pairs.insert(rng.randrange(len(pairs) + 1), (twin, value if rng.random() < 0.5 else _enc(0)))
    elif change == "case":
        pairs = rng.choice([protected, unprotected])
        pairs += [(_enc("note"), _enc(1)), (_enc(rng.choice(["Note", "NOTE", "note"])), _enc(2))]
    elif change == "item":
        rng.choice([protected, unprotected, claims]).append((_enc(PRIVATE), rng.choice(items)))
    elif change == "depth":
        rng.choice([protected, unprotected, claims]).append((_enc(PRIVATE), _nested(rng, depths)))
    elif change == "label":
        protected.append((rng.choice(items), _enc(0)))
    elif change == "alg":
        protected[0] = (_enc(1), rng.choice([_enc(-7), _enc(8), _enc("EdDSA"), b"\x38\x07", b"\xf6"]))
    elif change == "crit":
        listed = rng.choice([[], [1], [2], [15], [395], [PRIVATE], ["alg"], [1, 1], [395, 1], 1, [b"1"]])
        protected.append((_enc(2), _enc(listed)))


SHARED = ["none", "repeat", "case", "item", "depth", "label", "alg", "crit", "signature"]


def _signed(rng: random.Random, change: str, protected: Pairs, unprotected: Pairs, signed_payload: bytes,
            payload: bytes) -> bytes:
    header = _map(protected)
    signature = KEY.sign(_enc(["Signature1", header, b"", signed_payload]))
    if change == "signature":
        signature = rng.choice([b"", bytes(64), signature[:-1], signature + b"\x00"])
    return b"\xd2" + _array([_enc(header), _map(unprotected), payload, _enc(signature)])


def statement(rng: random.Random) -> tuple[str, bytes]:
    """A change and the Signed Statement that has it."""
    change = rng.choice([*SHARED, *GO_LIMITS, "payload", "claims"])
    claims = [(_enc(1), _enc("https://issuer.invalid")), (_enc(2), _enc("urn:fuzz"))]
    protected = [(_enc(1), _enc(-8)), (_enc(3), _enc("application/json"))]
    unprotected: Pairs = []
    payload = b'{"a":1}'
    encoded = _enc(payload)
    if change == "past-go-depth":
        _change(rng, "depth", protected, unprotected, claims, PAST_GO_DEPTHS, [])
    elif change == "past-int64":
        _change(rng, rng.choice(["item", "label"]), protected, unprotected, claims, [], PAST_INT64)
    else:
        _change(rng, change, protected, unprotected, claims, STATEMENT_DEPTHS, STATEMENT_ITEMS)
    if change == "payload":
        encoded = rng.choice([b"\xf6", _enc("x"), b"\x58\x07" + payload, b"\x5f" + encoded + b"\xff", _enc([1])])
    if change == "claims":
        claims = rng.choice([[], claims[:1], claims[1:], [claims[0], (_enc(2), rng.choice(STATEMENT_ITEMS))],
                             [(_enc(1), _enc("")), claims[1]]])
    protected.append((_enc(15), _map(claims)))
    return change, _signed(rng, change, protected, unprotected, payload, encoded)


def receipt(rng: random.Random) -> tuple[str, bytes, str]:
    """A change, the Receipt that has it, and its leaf entry as hex. The leaf
    has index 0, so its path is every sibling on the right and the root follows
    from the path alone, for a tree of any size."""
    change = rng.choice([*SHARED, "ed25519", "vds", "proofs", "path", "size", "index", "payload", "proof-item"])
    entry = rng.randbytes(16)
    size = rng.choice([1, 2, 3, 5, 8, 33])
    if change == "size":
        size = rng.choice([2**53, 2**61, 2**62 - 1, 2**62, 2**62 + 1, 2**63 - 1, 2**63, 2**64 - 1])
    path = [rng.randbytes(32) for _ in range((size - 1).bit_length())]
    if change == "path":
        path = [bytes(32)] * rng.choice([len(path) + 1, 62, 63, 64, 65])
    root = hashlib.sha256(b"\x00" + entry).digest()
    for sibling in path:
        root = _node(root, sibling)

    parts = [_enc(size), _enc(0), _array([_enc(p) for p in path])]
    if change == "index":
        parts[1] = rng.choice([_enc(size), _enc(size + 1), _enc(-1), _enc(2**63), b"\x18\x00"])
    elif change == "proof-item":
        at = rng.randrange(4)
        parts[at:at + 1] = [rng.choice([*ITEMS, _nested(rng, [13, 14, 15, 16])])]
    proof = _enc(_array(parts))
    proofs = [proof]
    if change == "proofs":
        proofs = rng.choice([[], [proof] * 15, [proof] * 16, [proof] * 17, [proof, _enc(b"")], [proof, _enc(0)]])
    vdp = [(_enc(-1), _array(proofs))]
    protected = [(_enc(1), _enc(-8)), (_enc(395), _enc(1))]
    if change == "vds":
        protected[1] = (_enc(395), rng.choice([_enc(0), _enc(2), _enc(-1), _enc("1"), b"\x18\x01", b"\xf9\x3c\x00"]))
    if change == "ed25519":
        # Receipts only: the Go command takes no -19 statement under any --alg.
        protected[0] = (_enc(1), _enc(-19))
    claims = [(_enc(6), _enc(rng.randrange(2**31)))]
    unprotected: Pairs = []
    _change(rng, change, protected, unprotected, claims if rng.random() < 0.5 else vdp,
            [11, 12, 13, 14, 15, 16, 17, 18], ITEMS)
    if len(claims) > 1 or rng.random() < 0.5:
        protected.append((_enc(15), _map(claims)))
    unprotected.append((_enc(396), _map(vdp)))
    payload = rng.choice([_enc(root), _enc(b""), b"\xf7"]) if change == "payload" else b"\xf6"
    return change, _signed(rng, change, protected, unprotected, root, payload), entry.hex()
