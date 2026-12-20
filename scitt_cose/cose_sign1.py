# SPDX-License-Identifier: Apache-2.0
"""Clean-room COSE_Sign1 sign + verify (RFC 9052 §4.4).

This module builds the COSE ``Sig_structure`` and signs / verifies it directly
with :mod:`cryptography`. It does **not** depend on any COSE library: the only
imports are :mod:`cbor2`, :mod:`cryptography`, and the standard library. The
point is to be a second, independent implementation — the kind that catches the
bug class where an emitter and its own round-trip reader are self-consistently
wrong.

Supported algorithms (RFC 9053):

* ``EdDSA`` — code point ``-8``; signature is the raw Ed25519 signature,
  verified strictly (see :mod:`scitt_cose._ed25519`).
* ``Ed25519`` — code point ``-19`` (RFC 9864 fully-specified Ed25519); the
  same key type and raw signature as ``EdDSA``, verified identically.
* ``ES256`` / ``ES384`` — code points ``-7`` / ``-35``; COSE carries the
  signature as raw ``r || s`` (64 / 96 bytes), *not* DER. We convert to/from DER
  on the :mod:`cryptography` boundary via :func:`encode_dss_signature` /
  :func:`decode_dss_signature`.
* ``ML-DSA-65`` / ``ML-DSA-87`` — code points ``-49`` / ``-50`` (RFC 9964):
  pure ML-DSA (FIPS 204) with the empty context, AKP keys (``kty`` 7). HashML-DSA
  and a non-empty context are not accepted. ML-DSA-44 (``-48``) is not supported.

Signing goes through a *signer*: a callable ``signer(sig_structure, alg)`` that
receives the RFC 9052 §4.4 ``Sig_structure`` bytes and the algorithm name and
returns the raw COSE signature, so a KMS or HSM can sign without this library
holding the key. :func:`local_signer` is the default, in-process implementation.

``external_aad`` is always ``b""`` here (the common SCITT case).
"""
from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Callable, Union

import cbor2
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from . import _ed25519

#: COSE_Sign1 CBOR tag (RFC 9052 §2).
COSE_SIGN1_TAG = 18

#: COSE header parameter label for the algorithm (RFC 9052 §3.1).
HDR_ALG = 1

#: COSE "critical headers" parameter (RFC 9052 §3.1, label 2). Lists header
#: labels a recipient MUST understand or else reject the whole message.
HDR_CRIT = 2

#: Largest COSE message this library will decode. Generous for real statements
#: and receipts, but stops a tiny message from steering an unbounded decode. The
#: deeper allocation/recursion bounds live in the Merkle/receipt layer; this is
#: the message-level guard at the trust boundary.
MAX_MESSAGE_BYTES = 10 * 1024 * 1024  # 10 MiB

#: The Signed Statement limits, the Go COSE library's own (go-cose 1.3.0 over
#: fxamacker/cbor 2.9.2), so that one statement gets one verdict from both
#: verifiers. No array or map nests more than 32 levels deep, counted from the
#: message and from the protected header item alone (the outer tag does not
#: count, the outer array and a header map do), every integer lies in
#: -2^63 .. 2^63-1, and no array has more than 131072 elements and no map more
#: than 131072 pairs. Receipts keep their own encoding rule.
MAX_STATEMENT_DEPTH = 32
MAX_STATEMENT_COUNT = 131072
_INT_ARGUMENT_LIMIT = 1 << 63  # an integer's argument, major 0 or 1, stays below it

#: COSE algorithm code points (RFC 9053).
COSE_ALG_EDDSA = -8
#: RFC 9864 fully-specified Ed25519; verifies exactly like EdDSA (-8) on an
#: Ed25519 key.
COSE_ALG_ED25519 = -19
COSE_ALG_ES256 = -7
#: ES384: ECDSA with P-384 curve and SHA-384; used by CCF service keys.
COSE_ALG_ES384 = -35
#: ML-DSA-65 and ML-DSA-87 (RFC 9964): pure ML-DSA, empty context.
COSE_ALG_ML_DSA_65 = -49
COSE_ALG_ML_DSA_87 = -50

#: Map of the algorithm names this module can sign/verify to code points.
ALG_NAME_TO_CODE = {
    "EdDSA": COSE_ALG_EDDSA,
    "Ed25519": COSE_ALG_ED25519,
    "ES256": COSE_ALG_ES256,
    "ES384": COSE_ALG_ES384,
    "ML-DSA-65": COSE_ALG_ML_DSA_65,
    "ML-DSA-87": COSE_ALG_ML_DSA_87,
}
ALG_CODE_TO_NAME = {v: k for k, v in ALG_NAME_TO_CODE.items()}

#: ECDSA code point -> (curve, hash, byte width of r and s). RFC 9053 §2.1
#: binds each algorithm to one curve.
_ECDSA = {
    COSE_ALG_ES256: (ec.SECP256R1, hashes.SHA256, 32),
    COSE_ALG_ES384: (ec.SECP384R1, hashes.SHA384, 48),
}
_CURVE_NAME = {ec.SECP256R1: "P-256", ec.SECP384R1: "P-384"}

#: ML-DSA code point -> (private key class, public key class, raw public key
#: length, signature length). Lengths are FIPS 204 Table 2 (RFC 9964 Table 1).
_MLDSA = {
    COSE_ALG_ML_DSA_65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    COSE_ALG_ML_DSA_87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}

#: Exact length of the raw COSE signature each algorithm fixes (ML-DSA from
#: :data:`_MLDSA`, so signing and verifying share one number).
_SIG_LEN = {
    COSE_ALG_EDDSA: 64,
    COSE_ALG_ED25519: 64,
    COSE_ALG_ES256: 64,
    COSE_ALG_ES384: 96,
    **{code: spec[3] for code, spec in _MLDSA.items()},
}

#: COSE_Key (RFC 9052 §7) labels and values used here, plus RFC 9964's AKP.
KEY_KTY, KEY_ALG, KEY_OPS = 1, 3, 4
KTY_OKP, KTY_AKP = 1, 7
OKP_CRV, OKP_X = -1, -2
CRV_ED25519 = 6
AKP_PUB, AKP_PRIV = -1, -2
KEY_OP_SIGN, KEY_OP_VERIFY = 1, 2

#: A signer receives the ``Sig_structure`` bytes and the algorithm name (a key of
#: :data:`ALG_NAME_TO_CODE`) and returns the raw COSE signature: Ed25519 64
#: bytes, ES256/ES384 raw ``r || s`` (the adapter converts from DER), ML-DSA the
#: FIPS 204 signature. The library checks only that the result is bytes of the
#: exact length the algorithm fixes.
Signer = Callable[[bytes, str], bytes]

PemLike = Union[bytes, str]


class CoseError(Exception):
    """Raised on a malformed COSE_Sign1 structure or a bad signature."""


@dataclass
class Sign1:
    """A decoded COSE_Sign1 message.

    ``protected`` is the decoded protected-header map; ``unprotected`` the
    unprotected-header map; ``payload`` the (possibly externally supplied)
    detached payload bytes.
    """

    protected: dict
    unprotected: dict
    payload: bytes


def _as_bytes(pem: PemLike) -> bytes:
    return pem.encode("utf-8") if isinstance(pem, str) else bytes(pem)


def _sig_structure(protected_bstr: bytes, payload: bytes) -> bytes:
    """RFC 9052 §4.4 Sig_structure for COSE_Sign1.

    ``["Signature1", body_protected, external_aad, payload]`` with
    ``external_aad == b""``.
    """
    return cbor2.dumps(["Signature1", protected_bstr, b"", payload])


def _snapshot_key(key) -> dict:
    """Copy a caller-supplied COSE_Key map once, freezing its mutable values
    (arrays to tuples, byte arrays to bytes), so every later read sees one
    consistent key even if the caller changes its own map meanwhile."""
    if not isinstance(key, dict):
        raise CoseError("a COSE_Key must be a map")
    return {
        k: tuple(v) if isinstance(v, (list, tuple)) else bytes(v) if isinstance(v, bytearray) else v
        for k, v in key.items()
    }


def _key_constraints(key: dict, what: str):
    """Validate a COSE_Key's ``alg`` (label 3) and ``key_ops`` (label 4) and
    return ``(alg, key_ops)`` with ``None`` for an absent label. A label that is
    present must be well typed (an integer ``alg``; ``key_ops`` an array of
    integers and text strings, RFC 9052 §7.1), so a malformed key is refused with :class:`CoseError` rather than
    slipping past a comparison or raising another exception type."""
    alg = key.get(KEY_ALG) if KEY_ALG in key else None
    if KEY_ALG in key and type(alg) is not int:
        raise CoseError(f"{what} key alg label (3) must be an integer")
    ops = None
    if KEY_OPS in key:
        raw = key[KEY_OPS]
        if not isinstance(raw, (list, tuple)) or any(type(o) not in (int, str) for o in raw):
            raise CoseError(f"{what} key key_ops (label 4) must be an array of integers or text strings")
        ops = tuple(raw)
    return alg, ops


def _check_key_use(key: dict, alg: int, op: int, what: str) -> None:
    """RFC 9052 §7.1 constraints on a COSE_Key: a present ``alg`` must be the
    message algorithm and a present ``key_ops`` must allow the operation."""
    key_alg, ops = _key_constraints(key, what)
    if key_alg is not None and key_alg != alg:
        raise CoseError(
            f"{what} key alg label is {key_alg!r} but the message alg is {alg}"
        )
    if ops is not None and op not in ops:
        raise CoseError(f"{what} key key_ops {ops!r} does not allow operation {op}")


def _private_from_cose_key(key: dict):
    """Load an AKP private COSE_Key ``{1: 7, 3: alg, -1: pub, -2: seed}``
    (RFC 9964 §3; the private key is the 32-byte seed) as a :mod:`cryptography`
    key, refusing a ``pub`` that the seed does not derive."""
    if key.get(KEY_KTY) != KTY_AKP:
        raise CoseError("a COSE_Key private key must be an AKP key (kty 7)")
    key_alg, _ = _key_constraints(key, "private")
    if key_alg not in _MLDSA:
        raise CoseError(f"AKP key alg label {key_alg!r} is not ML-DSA-65 (-49) or ML-DSA-87 (-50)")
    seed, pub = key.get(AKP_PRIV), key.get(AKP_PUB)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise CoseError("AKP private key (label -2) must be a 32-byte seed")
    if not isinstance(pub, (bytes, bytearray)):
        raise CoseError("AKP key must carry its public key (label -1)")
    priv_cls = _MLDSA[key_alg][0]
    try:
        private = priv_cls.from_seed_bytes(bytes(seed))
    except UnsupportedAlgorithm as exc:
        raise CoseError(f"{ALG_CODE_TO_NAME[key_alg]} is not supported by this cryptography backend") from exc
    if private.public_key().public_bytes_raw() != bytes(pub):
        raise CoseError("AKP public key (label -1) does not match the key derived from the seed")
    return private


def local_signer(key: PemLike | dict) -> Signer:
    """The default signer: an in-process :mod:`cryptography` key.

    ``key`` is a PEM private key (PKCS#8; Ed25519, P-256, P-384, ML-DSA-65 or
    ML-DSA-87) or an AKP private COSE_Key map ``{1: 7, 3: alg, -1: pub,
    -2: seed}``. The returned callable is a :data:`Signer`: it refuses an
    algorithm the key does not fit and returns the raw COSE signature.
    """
    # A COSE_Key's alg and key_ops are read once, here, so changing the caller's
    # map after the signer exists cannot change what the key may sign.
    frozen = None
    if isinstance(key, dict):
        key = _snapshot_key(key)  # one snapshot serves the import and the constraints
        private = _private_from_cose_key(key)
        frozen = _key_constraints(key, "private")
    else:
        private = serialization.load_pem_private_key(_as_bytes(key), password=None)

    def signer(sig_structure: bytes, alg: str) -> bytes:
        if alg not in ALG_NAME_TO_CODE:
            raise CoseError(f"unsupported alg {alg!r}; expected one of {sorted(ALG_NAME_TO_CODE)}")
        code = ALG_NAME_TO_CODE[alg]
        if frozen is not None:
            key_alg, ops = frozen
            if key_alg is not None and key_alg != code:
                raise CoseError(f"private key alg label is {key_alg!r} but the message alg is {code}")
            if ops is not None and KEY_OP_SIGN not in ops:
                raise CoseError(f"private key key_ops {ops!r} does not allow operation {KEY_OP_SIGN}")
        if alg in ("EdDSA", "Ed25519"):
            if not isinstance(private, ed25519.Ed25519PrivateKey):
                raise CoseError(f"alg {alg} requires an Ed25519 private key")
            return private.sign(sig_structure)
        if code in _MLDSA:
            if not isinstance(private, _MLDSA[code][0]):
                raise CoseError(f"alg {alg} requires an {alg} private key")
            try:
                return private.sign(sig_structure)
            except UnsupportedAlgorithm as exc:
                raise CoseError(f"{alg} is not supported by this cryptography backend") from exc
        curve, digest, width = _ECDSA[code]
        if not (isinstance(private, ec.EllipticCurvePrivateKey) and isinstance(private.curve, curve)):
            raise CoseError(f"alg {alg} requires an EC ({_CURVE_NAME[curve]}) private key")
        r, s = decode_dss_signature(private.sign(sig_structure, ec.ECDSA(digest())))
        return r.to_bytes(width, "big") + s.to_bytes(width, "big")

    return signer


def sign_sign1(
    payload: bytes,
    *,
    alg: str,
    private_key_pem: PemLike | None = None,
    signer: Signer | None = None,
    protected: dict | None = None,
    unprotected: dict | None = None,
    detached: bool = False,
    statement: bool = True,
) -> bytes:
    """Produce a COSE_Sign1 message (CBOR tag-18) over ``payload``.

    ``statement`` refuses, before signing, a header past the Signed Statement
    limits (``MAX_STATEMENT_DEPTH``, ``MAX_STATEMENT_COUNT``, integers in 64
    signed bits), as :func:`verify_sign1` would; a receipt passes ``False``.

    ``alg`` is ``"EdDSA"``, ``"Ed25519"``, ``"ES256"``, ``"ES384"``,
    ``"ML-DSA-65"`` or ``"ML-DSA-87"``. Give exactly one of ``private_key_pem``
    (signed in process by :func:`local_signer`; the key must fit the algorithm)
    and ``signer`` (a :data:`Signer`, for example one that calls a KMS or HSM, so
    this library never holds the key). The algorithm's code point is forced into
    ``protected[1]`` regardless of any caller-supplied value, so the signed
    protected header always declares the algorithm actually used. Any other
    entries in ``protected`` / ``unprotected`` are passed through verbatim, except
    that a value encoding to a CBOR tag, or a header label or CWT claim key
    that is not an integer or a text string, raises :class:`CoseError`, as the
    verifier refuses it.

    A ``signer`` must return the raw COSE signature (a DER ECDSA signature is the
    adapter's to convert to ``r || s``); a result that is not bytes of the exact
    length ``alg`` fixes raises :class:`CoseError`.

    When ``detached`` is true the payload slot in the emitted structure is CBOR
    ``nil`` (the bytes still being what was signed); the verifier must supply the
    payload out of band.
    """
    if alg not in ALG_NAME_TO_CODE:
        raise CoseError(f"unsupported alg {alg!r}; expected one of {sorted(ALG_NAME_TO_CODE)}")
    if (private_key_pem is None) == (signer is None):
        raise CoseError("give exactly one of private_key_pem and signer")

    protected = dict(protected or {})
    unprotected = dict(unprotected or {})
    # On the caller's own keys: setting protected[1] below would write through
    # a True key, which Python takes for 1.
    _check_header_labels(protected, "protected header")
    _check_header_labels(unprotected, "unprotected header")
    protected[HDR_ALG] = ALG_NAME_TO_CODE[alg]

    protected_bstr = cbor2.dumps(protected) if protected else b""
    # Refuse, before anything is signed, headers the verifier would refuse.
    if protected_bstr:
        _prescan(protected_bstr, "the protected header", outer_tag=False, limits=statement)
    # Encoded once: the bytes checked here are the bytes emitted, whatever the
    # signer does to the caller's objects.
    unprotected_cbor = cbor2.dumps(unprotected)
    _prescan(unprotected_cbor, "the unprotected header", outer_tag=False, limits=statement, levels=1)
    tbs = _sig_structure(protected_bstr, payload)

    if signer is None:
        signer = local_signer(private_key_pem)
    signature = signer(tbs, alg)
    if not isinstance(signature, (bytes, bytearray)):
        raise CoseError(f"signer for {alg} must return bytes, got {type(signature).__name__}")
    signature = bytes(signature)
    want = _SIG_LEN[ALG_NAME_TO_CODE[alg]]
    if len(signature) != want:
        raise CoseError(f"signer for {alg} must return a {want}-byte raw signature, got {len(signature)}")

    payload_slot = None if detached else payload
    # Tag 18, then an array of four items.
    return b"".join((
        b"\xd2\x84",
        cbor2.dumps(protected_bstr),
        unprotected_cbor,
        cbor2.dumps(payload_slot),
        cbor2.dumps(signature),
    ))


def _plain(v):
    """Normalize cbor2 output across versions: cbor2>=6 returns CBOR maps as
    ``frozendict`` (not a ``dict`` subclass) and arrays as ``tuple``. Convert to
    plain ``dict``/``list`` so structural checks are cbor2-version-independent."""
    if isinstance(v, (bytes, bytearray, str)):
        return v
    if hasattr(v, "items"):  # dict or cbor2>=6 frozendict
        return {k: _plain(val) for k, val in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v


#: CWT Claims header parameter (RFC 9597), whose map keys are claim keys.
_HDR_CWT_CLAIMS = 15


def _is_label(key) -> bool:
    """An integer or a text string, the only header labels (RFC 9052 §3) and
    claim keys (RFC 8392 §3). A bool is an int to Python but not to CBOR."""
    return isinstance(key, (int, str)) and not isinstance(key, bool)


def _check_header_labels(header, what: str) -> None:
    """Refuse a header map, or the CWT claims map in it, with a key that is not
    an integer or a text string: ``True`` would otherwise be read as label 1."""
    if not hasattr(header, "items"):
        return
    if not all(map(_is_label, header)):
        raise CoseError(f"{what} has a label that is not an integer or a text string")
    claims = header.get(_HDR_CWT_CLAIMS)
    if hasattr(claims, "items") and not all(map(_is_label, claims)):
        raise CoseError(f"{what} has a CWT claim key that is not an integer or a text string")


def _decoded_pairs(value) -> int:
    """The number of map entries anywhere in a decoded value."""
    pairs, pending = 0, [value]
    while pending:
        item = pending.pop()
        if isinstance(item, cbor2.CBORTag):
            pending.append(item.value)
        elif hasattr(item, "items"):  # dict or cbor2>=6 frozendict
            pairs += len(item)
            for key, val in item.items():
                pending += (key, val)
        elif isinstance(item, (list, tuple)):
            pending += item
    return pairs


def _prescan(raw: bytes, what: str, *, outer_tag: bool, limits: bool = False, levels: int = 0) -> int:
    """Walk the CBOR heads of ``raw`` and refuse, before cbor2 builds any value,
    what a small input could use to make the decoder or the later re-encoding
    allocate far more than the input holds: any tag (value-sharing and
    string-reference tags expand exponentially; some others convert compact
    numbers into huge ones), and a length or item count the remaining bytes
    cannot hold. ``outer_tag`` admits tag 18 on the top item only.

    Indefinite lengths, truncation and trailing bytes are refused here too,
    since the walk has to decide where the item ends.

    ``limits`` also enforces the Signed Statement limits (see
    ``MAX_STATEMENT_DEPTH`` and ``MAX_STATEMENT_COUNT``); ``levels`` is how many containers already enclose
    ``raw`` (the unprotected header sits in the message array).

    Returns the number of map entries the input declares.
    """
    pos, owed = 0, 1  # owed: items still needed to complete the top item
    pairs = 0
    open_containers: list = []  # items still owed by each open array or map
    while owed:
        if pos >= len(raw):
            raise CoseError(f"{what} is not valid CBOR (truncated)")
        start = pos
        major, info = raw[pos] >> 5, raw[pos] & 0x1F
        pos += 1
        owed -= 1
        if info == 31:
            raise CoseError(f"non-deterministic {what} (indefinite-length) — rejected as malleable")
        if info > 27:
            raise CoseError(f"{what} is not valid CBOR (reserved additional information)")
        argument = info
        if info >= 24:
            width = 1 << (info - 24)
            if pos + width > len(raw):
                raise CoseError(f"{what} is not valid CBOR (truncated)")
            argument = int.from_bytes(raw[pos:pos + width], "big")
            pos += width
        if limits and major in (0, 1) and argument >= _INT_ARGUMENT_LIMIT:
            raise CoseError(f"{what} carries an integer outside 64 signed bits")
        if limits and open_containers:
            open_containers[-1] -= 1
        if major in (2, 3):
            pos += argument
        elif major in (4, 5):
            if limits and argument > MAX_STATEMENT_COUNT:
                raise CoseError(
                    f"{what} has an array or map of more than {MAX_STATEMENT_COUNT} elements"
                )
            count = argument if major == 4 else 2 * argument
            owed += count
            if major == 5:
                pairs += argument
            if limits:
                if levels + len(open_containers) + 1 > MAX_STATEMENT_DEPTH:
                    raise CoseError(
                        f"{what} nests an item more than {MAX_STATEMENT_DEPTH} levels deep"
                    )
                open_containers.append(count)
        elif major == 6:
            if not (outer_tag and start == 0 and argument == COSE_SIGN1_TAG):
                raise CoseError(
                    f"{what} carries CBOR tag {argument}; only the outer COSE_Sign1 "
                    "tag 18 is accepted"
                )
            owed += 1
        while open_containers and open_containers[-1] == 0:
            open_containers.pop()
        # Every item takes at least one byte.
        if owed > len(raw) - pos:
            raise CoseError(f"{what} is not valid CBOR (truncated)")
    if pos < len(raw):
        raise CoseError(
            f"trailing bytes after {what} ({len(raw) - pos} extra) — rejected as malleable"
        )
    return pairs


def _strict_decode_item(raw: bytes, what: str, *, outer_tag: bool = False, limits: bool = False):
    """Decode one self-contained CBOR item under deterministic-encoding rules,
    returning the decoded value. Rejects (CoseError): malformed CBOR, trailing
    bytes, any tag (except, with ``outer_tag``, tag 18 on the top item), map
    keys that decode to one Python key (a repeated key, or keys CBOR keeps
    apart such as ``1``, ``true`` and ``1.0``, at any depth), and any other
    non-deterministic encoding — indefinite length or non-minimal
    integers/lengths — by requiring the input length to equal its own
    canonical re-encoding. :func:`_prescan`
    runs first, so what it refuses (tags, indefinite lengths, impossible
    lengths, trailing bytes) is never decoded.

    Crucially this is **order-tolerant**: re-ordering the keys of a unique-key
    map does not change the encoded length, so a validly-signed message whose
    header maps are not canonically *ordered* is accepted (COSE does not require
    deterministic ordering of the unprotected header). Only genuinely ambiguous
    or non-minimal encodings — which always change the length — are rejected.
    """
    declared = _prescan(raw, what, outer_tag=outer_tag, limits=limits)
    try:
        value = cbor2.CBORDecoder(io.BytesIO(raw)).decode()
    except Exception as exc:  # noqa: BLE001 - any parser error -> typed CoseError
        raise CoseError(f"{what} is not valid CBOR ({type(exc).__name__})") from exc
    # A decoded dict keeps one of two keys Python finds equal, and drops the
    # other without a word.
    if _decoded_pairs(value) != declared:
        raise CoseError(
            f"non-deterministic {what} (duplicate keys, or keys that collide "
            "once decoded) — rejected as malleable"
        )
    try:
        recanonical = cbor2.dumps(value, canonical=True)
    except Exception as exc:  # noqa: BLE001
        raise CoseError(f"{what} could not be re-encoded ({type(exc).__name__})") from exc
    # Length, not bytes, is the equality check: a key re-ordering preserves
    # length (and is benign for a unique-key map), so a validly-signed message
    # whose header maps are not in canonical *order* is accepted.
    if len(recanonical) != len(raw):
        raise CoseError(
            f"non-deterministic {what} (indefinite-length, non-minimal, or "
            "duplicate keys) — rejected as malleable"
        )
    return value


def strict_decode(data: bytes, *, statement: bool = True) -> cbor2.CBORTag:
    """Decode attacker-controlled COSE bytes under strict, malleability-resistant
    rules, returning the decoded :class:`cbor2.CBORTag`.

    Plain ``cbor2.loads`` is too lenient for a verifier trust boundary: it
    silently ignores trailing bytes and accepts indefinite-length / non-minimal
    encodings and duplicate map keys, so two distinct byte strings can decode to
    "the same" message and one signature can be presented in many encodings.
    It also expands value-sharing tags, so a small unsigned input can exhaust
    memory. In the message and its protected header, only the outer tag 18 is
    accepted; any other tag is refused before decoding. This rejects all of those with a typed :class:`CoseError`, at the outer
    structure **and** inside the (otherwise opaque) protected-header bstr — so a
    duplicate key or indefinite encoding inside the signed header is caught too.

    Deterministic *ordering* of header maps is **not** required: a validly-signed
    third-party message whose unprotected (or protected) map keys are not in
    canonical order is accepted (verified against the RFC 9052 reference vector
    and multi-key unprotected headers). The check keys on encoded *length*, which
    a re-ordering of a unique-key map leaves unchanged.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise CoseError("COSE message must be bytes")
    data = bytes(data)
    if len(data) > MAX_MESSAGE_BYTES:
        raise CoseError(f"COSE message too large ({len(data)} > {MAX_MESSAGE_BYTES} bytes)")

    value = _strict_decode_item(data, "the COSE_Sign1 message", outer_tag=True, limits=statement)
    if not isinstance(value, cbor2.CBORTag):
        raise CoseError("top-level value is not a CBOR tag; expected COSE_Sign1 (tag 18)")

    # The protected header is an opaque bstr at the outer level, so re-validate
    # its inner CBOR under the same strict rules (catches a duplicate key or
    # indefinite/non-minimal encoding inside the signed header, and rejects a
    # pathologically nested protected header before any downstream decode can
    # raise on it).
    if isinstance(value.value, (list, tuple)) and len(value.value) == 4:
        prot = value.value[0]
        if isinstance(prot, (bytes, bytearray)) and prot:
            _check_header_labels(
                _strict_decode_item(bytes(prot), "the protected header", limits=statement), "protected header"
            )
        _check_header_labels(value.value[1], "unprotected header")
    return value


def _decode_envelope(msg: bytes, statement: bool = True):
    """Decode the COSE_Sign1 outer structure strictly; return its four elements."""
    outer = strict_decode(msg, statement=statement)
    if outer.tag != COSE_SIGN1_TAG:
        raise CoseError(f"wrong CBOR tag {outer.tag}; expected COSE_Sign1 (tag 18)")
    value = _plain(outer.value)
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise CoseError(
            "COSE_Sign1 value must be a 4-element array "
            "[protected, unprotected, payload, signature]"
        )
    return value


def _check_critical_headers(protected: dict, understood_labels) -> None:
    """Enforce RFC 9052 §3.1 critical-header processing.

    If the protected header carries ``crit`` (label 2), it MUST be a non-empty
    array; every listed label MUST also be present in the protected header; and
    every listed label MUST be one this verifier understands — otherwise the
    whole message is rejected. This is the conservative, spec-faithful behaviour:
    a verifier that silently ignores a header someone marked *critical* is the
    kind of subtle non-conformance that costs a community verifier its trust.
    """
    if HDR_CRIT not in protected:
        return
    crit = protected[HDR_CRIT]
    if not isinstance(crit, (list, tuple)) or len(crit) == 0:
        raise CoseError("crit (label 2) must be a non-empty array (RFC 9052 §3.1)")
    for label in crit:
        # RFC 9052 labels are integers or text. type(), not isinstance: true
        # would otherwise compare equal to the alg label 1.
        if type(label) not in (int, str):
            raise CoseError("crit lists a label that is not an integer or a text string")
        if label not in protected:
            raise CoseError(
                f"crit lists header {label!r} which is absent from the protected header"
            )
        if label not in understood_labels:
            raise CoseError(
                f"crit marks header {label!r} as critical, but this verifier does "
                f"not understand it; rejecting (RFC 9052 §3.1)"
            )


def _public_from_cose_key(key: dict, alg: int):
    """Load a public COSE_Key (OKP Ed25519 or AKP ML-DSA) for message alg ``alg``,
    refusing a key whose type, ``alg`` label, ``key_ops`` or length does not fit."""
    if not isinstance(key, dict):
        raise CoseError("cose_key must be a COSE_Key map")
    key = _snapshot_key(key)
    kty = key.get(KEY_KTY)
    if kty not in (KTY_OKP, KTY_AKP):
        raise CoseError(f"unsupported COSE_Key kty {kty!r}; expected OKP (1) or AKP (7)")
    name = f"{ALG_CODE_TO_NAME.get(alg, alg)} ({alg})"
    if kty == KTY_AKP:
        # RFC 9964 §3: an AKP key always carries its alg, and §7.4 binds it to
        # the signature's alg.
        key_alg, _ = _key_constraints(key, "public")
        if key_alg is None:
            raise CoseError("AKP key has no alg label (3)")
        if alg not in _MLDSA or key_alg != alg:
            raise CoseError(f"alg is {name} but the AKP key alg label is {key_alg!r}")
        _check_key_use(key, alg, KEY_OP_VERIFY, "public")
        pub = key.get(AKP_PUB)
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != _MLDSA[alg][2]:
            raise CoseError(f"alg is {name} but the AKP pub is not a {_MLDSA[alg][2]}-byte public key")
        try:
            return _MLDSA[alg][1].from_public_bytes(bytes(pub))
        except UnsupportedAlgorithm as exc:
            raise CoseError(f"{name} is not supported by this cryptography backend") from exc
        except ValueError as exc:
            raise CoseError(f"could not load AKP public key: {exc}") from exc
    if key.get(OKP_CRV) != CRV_ED25519:
        raise CoseError("OKP key is not Ed25519 (crv 6)")
    _check_key_use(key, alg, KEY_OP_VERIFY, "public")
    x = key.get(OKP_X)
    if not isinstance(x, (bytes, bytearray)):
        raise CoseError("OKP key has no x coordinate (label -2)")
    try:
        return ed25519.Ed25519PublicKey.from_public_bytes(bytes(x))
    except ValueError as exc:
        raise CoseError(f"could not load OKP public key: {exc}") from exc


def verify_sign1(
    msg: bytes,
    *,
    public_key_pem: PemLike | None = None,
    cose_key: dict | None = None,
    detached_payload: bytes | None = None,
    understood_labels=frozenset({HDR_ALG, HDR_CRIT}),
    statement: bool = True,
) -> Sign1:
    """Verify a COSE_Sign1 message and return its decoded :class:`Sign1`.

    ``statement`` applies the Signed Statement limits (``MAX_STATEMENT_DEPTH``,
    ``MAX_STATEMENT_COUNT``, integers in 64 signed bits); a receipt passes ``False`` and keeps its own
    encoding rule.

    Raises :class:`CoseError` on a structural problem or a bad signature. When
    the message carries a detached (``nil``) payload, ``detached_payload`` must
    be supplied — that is the payload whose signature is checked.

    ``understood_labels`` is the set of protected-header labels this caller can
    process; it governs RFC 9052 §3.1 ``crit`` enforcement. The generic default
    covers only alg (1) and crit (2) itself — a higher layer that processes more
    headers (e.g. the statement parser, which reads content-type / kid / CWT
    claims) passes a wider set so legitimately-critical headers are accepted.

    Give exactly one key: ``public_key_pem`` (SPKI PEM, ML-DSA included) or
    ``cose_key``, a public COSE_Key map: OKP Ed25519 ``{1: 1, -1: 6, -2: x}`` or
    AKP ``{1: 7, 3: alg, -1: pub}`` (RFC 9964). A key whose type, ``alg`` label
    (required on AKP), ``key_ops`` or length does not fit the message's alg is
    refused, as is an ML-DSA signature not made with pure ML-DSA and the empty
    context (HashML-DSA, a non-empty context).
    """
    if (public_key_pem is None) == (cose_key is None):
        raise CoseError("give exactly one of public_key_pem and cose_key")
    protected_bstr, unprotected, payload_slot, signature = _decode_envelope(msg, statement)

    if not isinstance(protected_bstr, (bytes, bytearray)):
        raise CoseError("protected header must be a bstr-wrapped map")
    protected_bstr = bytes(protected_bstr)
    if protected_bstr:
        # strict_decode (called via _decode_envelope) has already validated the
        # protected bstr's inner CBOR; this decode is wrapped anyway so no parser
        # exception can escape the documented contract on any path.
        try:
            protected = _plain(cbor2.loads(protected_bstr))
        except Exception as exc:  # noqa: BLE001
            raise CoseError(f"protected header is not valid CBOR ({type(exc).__name__})") from exc
        if not isinstance(protected, dict):
            raise CoseError("decoded protected header is not a map")
    else:
        protected = {}

    if not isinstance(unprotected, dict):
        unprotected = {} if unprotected is None else unprotected
        if not isinstance(unprotected, dict):
            raise CoseError("unprotected header is not a map")

    if payload_slot is None:
        if detached_payload is None:
            raise CoseError(
                "payload is detached (nil); supply detached_payload to verify"
            )
        payload = bytes(detached_payload)
    else:
        if not isinstance(payload_slot, (bytes, bytearray)):
            raise CoseError("attached payload must be a byte string")
        payload = bytes(payload_slot)

    if not isinstance(signature, (bytes, bytearray)):
        raise CoseError("signature element is not a byte string")
    signature = bytes(signature)

    alg = protected.get(HDR_ALG)
    if type(alg) is not int:
        raise CoseError("protected header has no integer alg (label 1)")

    # RFC 9052 §3.1: reject any header marked critical that we do not understand.
    _check_critical_headers(protected, understood_labels)

    tbs = _sig_structure(protected_bstr, payload)
    if cose_key is not None:
        pubkey = _public_from_cose_key(cose_key, alg)
    else:
        try:
            pubkey = serialization.load_pem_public_key(_as_bytes(public_key_pem))
        except Exception as exc:  # noqa: BLE001
            raise CoseError(f"could not load public key: {exc}") from exc

    try:
        if alg in (COSE_ALG_EDDSA, COSE_ALG_ED25519):
            if not isinstance(pubkey, ed25519.Ed25519PublicKey):
                raise CoseError(
                    f"alg is {ALG_CODE_TO_NAME[alg]} ({alg}) but the public key is not Ed25519"
                )
            _ed25519.verify(pubkey, signature, tbs)
        elif alg in _ECDSA:
            # RFC 9053 §2.1 fixes the curve with the algorithm: ES256 is
            # ECDSA over P-256 and ES384 over P-384. A key on another curve
            # is refused before the signature is checked.
            curve, digest, width = _ECDSA[alg]
            name = f"{ALG_CODE_TO_NAME[alg]} ({alg})"
            if not isinstance(pubkey, ec.EllipticCurvePublicKey):
                raise CoseError(f"alg is {name} but the public key is not EC")
            if not isinstance(pubkey.curve, curve):
                raise CoseError(f"alg is {name} but the public key is not {_CURVE_NAME[curve]}")
            if len(signature) != 2 * width:
                raise CoseError(
                    f"{ALG_CODE_TO_NAME[alg]} COSE signature must be {2 * width} raw bytes (r||s), got {len(signature)}"
                )
            r = int.from_bytes(signature[:width], "big")
            s = int.from_bytes(signature[width:], "big")
            der = encode_dss_signature(r, s)
            pubkey.verify(der, tbs, ec.ECDSA(digest()))
        elif alg in _MLDSA:
            # RFC 9964 §5: pure ML-DSA with the empty context. A key of the
            # other parameter set (or another type) is refused before the
            # signature length and the signature are checked.
            _, pub_cls, _, sig_len = _MLDSA[alg]
            name = f"{ALG_CODE_TO_NAME[alg]} ({alg})"
            if not isinstance(pubkey, pub_cls):
                raise CoseError(f"alg is {name} but the public key is not {ALG_CODE_TO_NAME[alg]}")
            if len(signature) != sig_len:
                raise CoseError(
                    f"{ALG_CODE_TO_NAME[alg]} COSE signature must be {sig_len} bytes, got {len(signature)}"
                )
            try:
                pubkey.verify(signature, tbs)
            except UnsupportedAlgorithm as exc:
                raise CoseError(f"{name} is not supported by this cryptography backend") from exc
        else:
            raise CoseError(f"unsupported alg code point {alg} for verification")
    except InvalidSignature as exc:
        raise CoseError("signature verification FAILED (InvalidSignature)") from exc

    return Sign1(protected=protected, unprotected=unprotected, payload=payload)


__all__ = [
    "CoseError",
    "Sign1",
    "sign_sign1",
    "verify_sign1",
    "strict_decode",
    "MAX_MESSAGE_BYTES",
    "COSE_SIGN1_TAG",
    "HDR_ALG",
    "HDR_CRIT",
    "COSE_ALG_EDDSA",
    "COSE_ALG_ED25519",
    "COSE_ALG_ES256",
    "COSE_ALG_ES384",
    "COSE_ALG_ML_DSA_65",
    "COSE_ALG_ML_DSA_87",
    "Signer",
    "local_signer",
    "ALG_NAME_TO_CODE",
    "ALG_CODE_TO_NAME",
]
