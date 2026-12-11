# SPDX-License-Identifier: Apache-2.0
"""Strict Ed25519 verification, the same in the Python, Rust and Go verifiers
here (vectors: ``tests/fixtures/ed25519/``).

OpenSSL, which ``cryptography`` verifies with, accepts a signature by a
small-order public key on some builds. Anyone can make such a signature without
a private key: when ``[k]A`` is the identity, ``R = rB`` and ``S = r`` satisfy
``[S]B = R + [k]A``. It also accepts an identity ``R``.

So before OpenSSL checks the cofactorless equation, this refuses an ``A`` or
``R`` whose ``y`` is not below ``p`` or is that of a small-order point, and
``S >= L``. Ported from checkpointed-local-log's ``python/ed25519.py``.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_ORDER_8_Y = 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826
# The y coordinates of the eight small-order points: 0 (order 4), 1 (the
# identity), p - 1 (order 2) and the order-8 pair. A canonical encoding with
# one of these is of small order whatever its sign bit.
_SMALL_ORDER_Y = frozenset({0, 1, _P - 1, _ORDER_8_Y, _P - _ORDER_8_Y})

#: What a refusal says.
REFUSED = "the Ed25519 key or R is not canonical or is of small order, or S >= L"


def _acceptable_point(encoded: bytes) -> bool:
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    return y < _P and y not in _SMALL_ORDER_Y


def acceptable(public_key: bytes, signature: bytes) -> bool:
    """Whether a raw public key and signature pass the checks OpenSSL leaves
    out. The signature still has to verify."""
    return (
        len(public_key) == 32
        and len(signature) == 64
        and _acceptable_point(public_key)
        and _acceptable_point(signature[:32])
        and int.from_bytes(signature[32:], "little") < _L
    )


def verify(public_key: Ed25519PublicKey, signature: bytes, message: bytes) -> None:
    """Verify strictly; raise :class:`cryptography.exceptions.InvalidSignature`."""
    if not acceptable(public_key.public_bytes_raw(), signature):
        raise InvalidSignature(REFUSED)
    public_key.verify(signature, message)
