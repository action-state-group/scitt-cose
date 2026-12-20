# SPDX-License-Identifier: Apache-2.0
"""ML-DSA (COSE -49 / -50) availability for the hosted verifier's Python paths.

``scitt_cose.verify_sign1`` verifies ML-DSA-65 and ML-DSA-87 when the
``cryptography`` backend supports them. A backend without ML-DSA makes the
signature step fail inside ``verify_sign1``, and the callers here
(``parse_signed_statement``, ``verify_receipt``) fold every failure into "the
signature did not verify". For a record that carries an ML-DSA algorithm that
would report a verifier gap as a bad signature, so each hosted entry asks
this module first and says "not checked" instead. It adds no cryptography.
"""
from __future__ import annotations

import functools

import cbor2

#: COSE algorithm code points this module names (RFC 9964).
ML_DSA_ALGS = {-49: "ML-DSA-65", -50: "ML-DSA-87"}


def message_alg(msg: bytes, *, payload: str = "attached") -> int | None:
    """The ``alg`` of a well-formed COSE_Sign1's protected header, or ``None``
    when the message is not one (wrong tag, not four items, trailing bytes,
    a protected header that is not a map): the normal verify path then reports
    the structural fault, so a malformed message is never "not checked". A
    receipt (``payload="detached"``) is read under its own rule, a statement
    under the Signed Statement limits."""
    try:
        from scitt_cose.cose_sign1 import _decode_envelope

        protected_bstr, unprotected, payload_slot, signature = _decode_envelope(msg, statement=payload != "detached")
        if not (
            isinstance(protected_bstr, (bytes, bytearray))
            and isinstance(unprotected, dict)
            and isinstance(signature, (bytes, bytearray))
        ):
            return None
        if payload == "detached":
            if payload_slot is not None:
                return None
        elif not isinstance(payload_slot, (bytes, bytearray)):
            return None
        protected = cbor2.loads(protected_bstr)
        alg = protected.get(1) if isinstance(protected, dict) else None
        return alg if type(alg) is int else None
    except Exception:  # noqa: BLE001 - a peek never raises
        return None


@functools.lru_cache(maxsize=1)
def backend_supports_ml_dsa() -> bool:
    """Whether the installed ``cryptography`` backend can run ML-DSA."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa

        try:
            mldsa.MLDSA65PrivateKey.generate()
        except UnsupportedAlgorithm:
            return False
    except ImportError:
        return False
    return True


def ml_dsa_not_checked(msg: bytes, *, payload: str = "attached") -> str | None:
    """A "not checked" reason when ``msg`` is signed with ML-DSA and this
    backend cannot verify it, else ``None`` (the normal verify path decides)."""
    alg = message_alg(msg, payload=payload)
    if alg in ML_DSA_ALGS and not backend_supports_ml_dsa():
        return (
            f"{ML_DSA_ALGS[alg]} ({alg}) signature not checked: "
            "this server's cryptography backend does not support ML-DSA"
        )
    return None
