# SPDX-License-Identifier: Apache-2.0
"""COSE Receipt build (primitive) + verify.

A *Receipt* is a COSE_Sign1, signed by a transparency log, whose payload is the
Merkle tree root and whose unprotected header carries a *verifiable data proof*
(vdp) — here an RFC 9162 SHA-256 inclusion proof for one leaf. This is the
plumbing a transparency service would emit; operating such a service (a hosted
registration endpoint) is **out of scope** for this library, but the primitive
to mint and to verify a Receipt is included.

Encoding (RFC 9942 COSE Receipts; unchanged from draft-ietf-cose-merkle-tree-proofs-18):

* protected header:
    * label ``1``   = alg code point (signed by the log key)
    * label ``395`` = verifiable-data-structure (vds); ``1`` = RFC9162_SHA256
* unprotected header:
    * label ``396`` = verifiable-data-proofs (vdp) map; key ``-1``
      ("inclusion proofs") -> array of inclusion-proof bstrs
* payload = the Merkle root bytes, always detached (``nil``): the verifier
  rebuilds the root from the leaf and the proof. A receipt that carries an
  attached payload is rejected, since nothing ties those bytes to the leaf.

Each inclusion-proof bstr is ``cbor([tree_size, leaf_index, [audit_path bstrs]])``.

The vds value is read from the **protected** header only (it is security-relevant
and must be integrity-protected by the signature). See the README for the honest
caveat that this vdp shape tracks the draft and is validated here by round-trip,
not against a frozen RFC.
"""
from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Union

import cbor2

from . import _encoding_rule, merkle
from .cose_sign1 import (
    COSE_SIGN1_TAG,
    HDR_ALG,
    HDR_CRIT,
    CoseError,
    _check_critical_headers,
    sign_sign1,
    strict_decode,
    verify_sign1,
)
from .errors import HashComputationError

#: Protected header label carrying the verifiable-data-structure identifier.
HDR_VDS = 395
#: Unprotected header label carrying the verifiable-data-proofs map.
HDR_VDP = 396
#: vds value: RFC 9162 SHA-256 Merkle tree.
VDS_RFC9162_SHA256 = 1
#: vds value: CCF ccf.v1 Merkle format (used by scitt-ccf-ledger v7+).
VDS_CCF_LEDGER_SHA256 = 2
#: vdp map key for the inclusion-proofs array.
VDP_INCLUSION_PROOFS = -1

#: A receipt carries one inclusion proof per leaf; an array longer than this is
#: hostile padding, capped before any per-element work (paired with the bstr
#: type-check that prevents bytes(int) over-allocation).
_MAX_INCLUSION_PROOFS = 16

#: CWT Claims protected-header label (RFC 8392 §3.1 / COSE header label 15).
#: When present in the receipt's protected header, the map may include RFC 8392
#: claim 6 (``iat``, issued-at, an integer Unix timestamp), claim 1 (``iss``,
#: issuer) and claim 2 (``sub``, subject) -- RFC 9943 §6 makes ``iss``/``sub``
#: MUST for a Receipt (a Receipt IS a Signed Statement). This library
#: surfaces these values as-is; interpretation is the caller's responsibility.
HDR_CWT_CLAIMS = 15
#: CWT claim number for issued-at (RFC 8392 §3.1.6).
CWT_CLAIM_IAT = 6
#: CWT claim numbers for issuer / subject (RFC 8392 §3.1.1 / §3.1.2).
CWT_CLAIM_ISS = 1
CWT_CLAIM_SUB = 2
#: COSE header label for the key identifier (RFC 9052 §3.1). RFC 9943 line 912
#: makes this a MUST on a Receipt when neither ``x5t`` nor ``x5chain`` is
#: present -- this library carries neither, so a conformant caller always
#: supplies ``kid``.
HDR_KID = 4

#: Protected-header label for a witness's private-use "grade" claim (e.g.
#: capsule-anchor's ``mmr-verified`` / ``observed-only``). This is
#: NOT an IANA-registered COSE header label -- ``-65537`` is a negative
#: integer in COSE's private-use space (RFC 9052 §2, "Values less than -65536
#: are reserved for Private Use"), picked to avoid collision with any
#: registered label. This library does not interpret grade values; it is
#: surfaced like any other unrecognized protected label via
#: ``ReceiptResult.protected_header_ext``.
#:
#: SINGLE SOURCE: this value was previously defined independently in
#: capsule-anchor (``_COSE_GRADE_LABEL``) and (per report) in a downstream
#: verifier's ``PRIVATE_GRADE``. capsule-anchor now imports ``HDR_GRADE`` from
#: here instead of hand-maintaining its own copy, so the label has exactly
#: one definition.
#:
#: MIGRATION PLAN: if this value is ever reassigned (e.g. IANA registers
#: ``-65537`` for an unrelated purpose, or a spec-required registration for a
#: "grade" claim lands under a different label), the deploying party posts a
#: label-table migration note to every known downstream verifier BEFORE
#: changing this constant in a release -- the same discipline used for the
#: 2026-09 iat/grade rollout (capsule-anchor's signed-time-and-grade
#: receipt change). Never silently reassigned.
HDR_GRADE = -65537

#: Protected-header labels the receipt layer understands, for RFC 9052 §3.1
#: crit enforcement: alg (1), crit (2) itself, vds (395) which this layer
#: actively reads, and CWT_CLAIMS (15) which this layer reads for ``iat``.
#: A receipt marking any of these critical is accepted; an unknown critical
#: label is still rejected.
_RECEIPT_UNDERSTOOD = frozenset({HDR_ALG, HDR_CRIT, HDR_VDS, HDR_CWT_CLAIMS})

#: Extended understood set for CCF receipts: adds kid (4), CWT_Claims (15)
#: (already in _RECEIPT_UNDERSTOOD), and the ccf.v1 label. CCF does not
#: currently mark these critical, but declaring them understood
#: future-proofs against that changing.
_CCF_RECEIPT_UNDERSTOOD = _RECEIPT_UNDERSTOOD | frozenset({4, "ccf.v1"})

PemLike = Union[bytes, str]

#: Finding appended when the signature fails: the protected-header claims
#: (iat/iss/sub and ``protected_header_ext``, which carries any grade) are
#: left unset because nothing in an unverified header may be surfaced.
_CLAIMS_WITHHELD = (
    "protected header claims withheld (iat/iss/sub/protected_header_ext): "
    "receipt signature did not verify"
)


@dataclass
class ReceiptResult:
    """Outcome of :func:`verify_receipt`.

    ``ok`` is ``True`` only when the inclusion proof reconstructs a root *and*
    the COSE_Sign1 over that root verifies under the log key. On any failure
    ``ok`` is ``False`` and ``errors`` explains why.

    ``root`` / ``tree_size`` / ``leaf_index`` come from the proof the
    signature verified under when ``ok`` is ``True``. When every proof is
    well-formed but the signature step fails under each (a wrong key, an
    alg/key mismatch, a bad signature), they hold the first proof that
    rebuilds a root, as an unauthenticated diagnostic: the proof sits in the
    unprotected header, so they are never a log root, size or position. They
    tell a malformed receipt from one signed by a key the caller does not
    hold. On any earlier failure they stay ``None``. For RFC 9162 receipts the
    Rust crate and the Go verifier report the same (scitt-cose#91), except
    for a key Go cannot load, a non-integer alg, or an unknown ``crit``
    label, which they handle before reading proofs or not at all. The CCF
    path keeps the rebuilt root on any signature-step failure.

    New in 0.3.0:

    ``iat`` — the ``iat`` (issued-at) integer from the protected header's CWT
    claims map (label 15, claim 6 per RFC 8392 §3.1.6), or ``None`` if absent.
    Present only when the receipt's signer included it; this library surfaces
    the raw value without interpretation.

    ``issuer`` / ``subject`` — the CWT claims map's ``iss`` (claim 1) / ``sub``
    (claim 2), or ``None`` if absent. Same discipline as ``iat``: surfaced
    as-is, no interpretation. RFC 9943 §6 makes both MUST on a Receipt; this
    library still returns ``None`` for a receipt that omits them rather than
    failing verification, since enforcing that MUST is a profile decision, not
    a wire-parsing one.

    ``protected_header_ext`` — a ``dict`` of any protected-header labels that
    are not in the set this verifier actively processes (alg/1, crit/2,
    vds/395, CWT_Claims/15). This gives callers transparent access to
    profile-specific or private-use labels (e.g. ``kid``/4, or negative
    private-use label numbers like a grade claim) that were signed into the
    receipt without the neutral lib needing to understand their semantics.
    Keys are the raw integer or string labels; values are the decoded CBOR
    values.

    ``iat``, ``issuer``, ``subject`` and ``protected_header_ext`` are populated
    ONLY when ``ok`` is ``True``. On any failure they stay ``None``/empty; a
    failed signature additionally adds a "claims withheld" entry to ``errors``.

    Added by scitt-cose#93:

    ``failed_at`` — the step a failed verify stopped at: ``"signature"`` when
    the receipt is shaped right for this leaf (a proof rebuilt a root) and the
    signature step failed, ``"structure"`` on any earlier failure, and
    ``None`` when ``ok`` is ``True``. Use it, not whether ``root`` is set, to
    tell a malformed receipt from one signed by a key the caller does not
    hold. ``"signature"`` is never evidence of anything: the signature did
    not verify. Compare against ``"signature"`` rather than ``"structure"``,
    so that a finer split of the earlier steps stays compatible. The Rust
    crate and the Go verifier report the same.

    Added by scitt-cose#182:

    ``failed_at == "hash"`` means the platform could not compute a SHA-256
    while the inclusion proof was evaluated, and ``hash_error`` holds the
    :class:`~scitt_cose.errors.HashComputationError` (its ``__cause__`` is the
    platform's exception). Nothing was verified, so ``ok`` is False, but the
    receipt was not found invalid: treat it as "not checked", never as a
    finding about the receipt. ``root``, ``tree_size`` and ``leaf_index`` stay
    ``None``. ``hash_error`` is ``None`` on every other outcome.

    Added by scitt-cose#110:

    ``ok`` authenticates inclusion under the signed root only. RFC 9942 carries
    ``tree_size`` and ``leaf_index`` outside the signed bytes, and more than one
    size and position can rebuild the same root from the same path, so they are
    authenticated only when ``position_authenticated`` is ``True``. That happens
    only when the caller passed ``trusted_tree_head`` and the proof used has
    exactly that size and rebuilds exactly that root. A tree head that does not
    match fails the receipt with ``failed_at == "tree_head"``.
    """

    ok: bool = False
    root: str | None = None
    tree_size: int | None = None
    leaf_index: int | None = None
    errors: list = field(default_factory=list)
    iat: int | None = None
    issuer: str | None = None
    subject: str | None = None
    protected_header_ext: dict = field(default_factory=dict)
    failed_at: str | None = None
    position_authenticated: bool = False
    hash_error: HashComputationError | None = None


@dataclass(frozen=True)
class TreeHead:
    """A trusted ``(root, tree_size)`` pair for the RFC 9162 tree a receipt
    belongs to. The caller authenticates it first, by whatever scheme the log
    uses for its signed tree head; this library has no checkpoint format of
    its own. ``root_hex`` is the 32-byte root as hex."""

    root_hex: str
    tree_size: int


def _encode_inclusion_proof(tree_size: int, leaf_index: int, audit_path_hex: list[str]) -> bytes:
    return cbor2.dumps(
        [tree_size, leaf_index, [bytes.fromhex(h) for h in audit_path_hex]]
    )


def _plain(v):
    """Normalize cbor2 output across versions: cbor2>=6 returns CBOR maps as
    ``frozendict`` (not a ``dict`` subclass) and arrays as ``tuple``. Convert to
    plain ``dict``/``list`` so structural checks are cbor2-version-independent.
    ``bytes``/``str`` pass through unchanged."""
    if isinstance(v, (bytes, bytearray, str)):
        return v
    if hasattr(v, "items"):  # dict or cbor2>=6 frozendict
        return {k: _plain(val) for k, val in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v


#: An inclusion path longer than this cannot belong to any tree we accept
#: (MAX_TREE_SIZE = 2**63 → depth <= 63). Reject early, before building the path.
_MAX_AUDIT_PATH = 64


def _decode_inclusion_proof(blob: bytes):
    try:
        stream = io.BytesIO(blob)
        arr = _plain(cbor2.CBORDecoder(stream).decode())
    except Exception as exc:  # noqa: BLE001 - map any parser error to CoseError
        raise CoseError(f"inclusion proof is not valid CBOR: {type(exc).__name__}") from exc
    if stream.read(1):
        raise CoseError("inclusion proof contains trailing CBOR bytes")
    if not isinstance(arr, (list, tuple)) or len(arr) != 3:
        raise CoseError("inclusion proof must be [tree_size, leaf_index, [path]]")
    tree_size, leaf_index, path = arr
    # bool is an int subclass; exclude it explicitly so True/False can't pose as
    # a size/index.
    if not isinstance(tree_size, int) or isinstance(tree_size, bool):
        raise CoseError("inclusion proof tree_size must be an int")
    if not isinstance(leaf_index, int) or isinstance(leaf_index, bool):
        raise CoseError("inclusion proof leaf_index must be an int")
    if not isinstance(path, (list, tuple)):
        raise CoseError("inclusion proof path must be an array")
    if len(path) > _MAX_AUDIT_PATH:
        raise CoseError(f"inclusion proof path too long ({len(path)} > {_MAX_AUDIT_PATH})")
    audit_path_hex = []
    for node in path:
        if not isinstance(node, (bytes, bytearray)):
            raise CoseError("inclusion proof path element is not a byte string")
        audit_path_hex.append(bytes(node).hex())
    if not 0 <= leaf_index < tree_size or tree_size > merkle.MAX_TREE_SIZE:
        raise CoseError("invalid tree size or leaf index")
    if len(path) != merkle._expected_inclusion_path_len(tree_size, leaf_index):
        raise CoseError("invalid inclusion proof path length")
    if any(len(node) != 32 for node in path):
        raise CoseError("inclusion proof path node must be 32 bytes")
    return tree_size, leaf_index, audit_path_hex


def _verify_ccf_v1_proof(proof_blob: bytes, claim_digest: bytes) -> bytes:
    """Decode a CCF ccf.v1 inclusion proof and compute the Merkle root.

    The proof blob is a CBOR map
    ``{1: [write_set_digest, ce_string, claim_digest], 2: [[left, hash], ...]}``.
    Returns the root as 32 raw bytes. Raises :class:`CoseError` on any structural
    problem or if the embedded claim digest does not match the supplied value.

    Algorithm (from ``ccf.cose.verify_receipt``):
    ``leaf_hash = SHA-256(write_set_digest ‖ SHA-256(ce_string.encode()) ‖ claim_digest)``
    then for each ``(left, sibling)`` in the path:
    ``accumulator = SHA-256(sibling ‖ acc)`` if left else ``SHA-256(acc ‖ sibling)``.
    """
    try:
        proof = _plain(cbor2.loads(proof_blob))
    except Exception as exc:  # noqa: BLE001
        raise CoseError(f"CCF proof is not valid CBOR: {type(exc).__name__}") from exc
    if not isinstance(proof, dict):
        raise CoseError("CCF proof must be a CBOR map (keys 1 and 2)")
    leaf = proof.get(1)
    if not isinstance(leaf, (list, tuple)) or len(leaf) != 3:
        raise CoseError("CCF proof leaf (key 1) must be a 3-element array")
    write_set_digest, ce_string, proof_claim_digest = leaf[0], leaf[1], leaf[2]
    if not isinstance(write_set_digest, (bytes, bytearray)) or len(write_set_digest) != 32:
        raise CoseError("CCF proof write_set_digest must be 32 bytes")
    if not isinstance(ce_string, str):
        raise CoseError("CCF proof ce_string must be a text string")
    if not isinstance(proof_claim_digest, (bytes, bytearray)) or len(proof_claim_digest) != 32:
        raise CoseError("CCF proof claim_digest must be 32 bytes")
    if bytes(proof_claim_digest) != claim_digest:
        raise CoseError("CCF proof claim_digest does not match the supplied leaf_entry_hex")

    accumulator = merkle._sha256(
        bytes(write_set_digest)
        + merkle._sha256(ce_string.encode())
        + bytes(proof_claim_digest)
    )

    path = proof.get(2, [])
    if not isinstance(path, (list, tuple)):
        raise CoseError("CCF proof path (key 2) must be an array")
    if len(path) > _MAX_AUDIT_PATH:
        raise CoseError(f"CCF proof path too long ({len(path)} > {_MAX_AUDIT_PATH})")
    for step in path:
        if not isinstance(step, (list, tuple)) or len(step) != 2:
            raise CoseError("CCF proof path step must be [left: bool, hash: bytes]")
        left, sibling = step[0], step[1]
        if not isinstance(left, bool):
            raise CoseError("CCF proof path step left must be a bool")
        if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32:
            raise CoseError("CCF proof path sibling must be 32 bytes")
        if left:
            accumulator = merkle._sha256(bytes(sibling) + accumulator)
        else:
            accumulator = merkle._sha256(accumulator + bytes(sibling))

    return accumulator


def build_receipt(
    *,
    leaf_entry_hex: str,
    leaf_index: int,
    tree_entries_hex: list[str],
    alg: str,
    log_private_key_pem: PemLike,
    detached: bool = True,
    iss: str | None = None,
    sub: str | None = None,
    kid: bytes | None = None,
    iat: int | None = None,
    grade: str | None = None,
) -> bytes:
    """Mint a COSE Receipt for one leaf of an RFC 9162 Merkle tree.

    Computes the root and the inclusion proof over ``tree_entries_hex`` for the
    entry at ``leaf_index`` (which must equal ``leaf_entry_hex``), then signs a
    COSE_Sign1 over the root with the log key. The payload (the root) is
    detached; ``detached=False`` raises :class:`CoseError`, because
    :func:`verify_receipt` rejects an attached payload.

    ``iss``/``sub``/``kid`` are ADDITIVE and OPTIONAL (``None`` omits each) --
    a call passing none of them produces the exact pre-existing wire shape,
    byte-identical to before. RFC 9943 §6 makes ``iss`` (CWT claim 1) and
    ``sub`` (CWT claim 2) MUST for a Receipt, and line 912 makes ``kid`` a MUST
    when neither ``x5t`` nor ``x5chain`` is present (this library never sets
    either) -- so a caller aiming for RFC 9943 conformance must supply all
    three. This library does not enforce that; it stays profile-agnostic, the
    same discipline as ``statement.build_signed_statement``.

    ``sub`` in particular: RFC 9943 Figure 10 + §3 define it as the
    REGISTERED STATEMENT'S OWN subject -- what the Statement (and therefore
    the Receipt) is made about -- never the identity of whoever submitted
    it (that belongs in the Statement's own ``iss``, a separate concern this
    library also does not interpret). A caller conflating "subject" with
    "submitter" produces a receipt that asserts the wrong thing about the
    entry it covers; this library will happily sign whatever string is
    passed here, so getting that distinction right is the caller's job.

    ``iat``/``grade`` are likewise ADDITIVE and OPTIONAL (``None`` omits each;
    both ``None`` is byte-identical to the pre-existing wire shape). ``iat``
    (an integer Unix timestamp) goes into the same protected CWT claims map
    (label 15, claim 6 per RFC 8392 §3.1.6) alongside any ``iss``/``sub``;
    ``grade`` goes under the private-use protected label ``HDR_GRADE``
    (-65537). Both are signed by the log key; this library does not
    interpret either value. On verify they are surfaced only after the
    signature checks (``ReceiptResult.iat`` / ``protected_header_ext``).
    """
    if not 0 <= leaf_index < len(tree_entries_hex):
        raise CoseError(f"leaf_index {leaf_index} out of range for {len(tree_entries_hex)} entries")
    if tree_entries_hex[leaf_index] != leaf_entry_hex:
        raise CoseError("leaf_entry_hex does not match tree_entries_hex[leaf_index]")
    if not detached:
        raise CoseError("a receipt's payload must be detached")

    root_hex = merkle.merkle_root(tree_entries_hex)
    audit_path = merkle.inclusion_proof(tree_entries_hex, leaf_index)
    inclusion_blob = _encode_inclusion_proof(len(tree_entries_hex), leaf_index, audit_path)

    protected: dict = {HDR_VDS: VDS_RFC9162_SHA256}
    claims: dict = {}
    if iss is not None:
        claims[CWT_CLAIM_ISS] = iss
    if sub is not None:
        claims[CWT_CLAIM_SUB] = sub
    if iat is not None:
        claims[CWT_CLAIM_IAT] = iat
    if claims:
        protected[HDR_CWT_CLAIMS] = claims
    if grade is not None:
        protected[HDR_GRADE] = grade
    if kid is not None:
        protected[HDR_KID] = kid
    unprotected = {HDR_VDP: {VDP_INCLUSION_PROOFS: [inclusion_blob]}}

    return sign_sign1(
        bytes.fromhex(root_hex),
        alg=alg,
        private_key_pem=log_private_key_pem,
        protected=protected,
        unprotected=unprotected,
        detached=True,
        statement=False,
    )


def verify_receipt(
    receipt: bytes,
    *,
    leaf_entry_hex: str,
    log_public_key_pem: PemLike,
    trusted_tree_head: TreeHead | None = None,
) -> ReceiptResult:
    """Verify a COSE Receipt for ``leaf_entry_hex``.

    Handles two verifiable data structures:

    * **vds=1 (RFC9162_SHA256)** — the default: inclusion proof carried as
      ``cbor([tree_size, leaf_index, [audit_path]])``; root reconstructed via
      the RFC 6962 Merkle fold; COSE_Sign1 verified over that root.
    * **vds=2 (CCF ccf.v1)** — Microsoft CCF: proof carried as
      ``cbor({1: [write_set_digest, ce_string, claim_digest], 2: [[left, hash], ...]})``;
      root computed by SHA-256 over the CCF leaf formula then walked up an
      RFC 6962–style sibling path; COSE_Sign1 (ES384) verified over that root.

    The receipt's octets, its protected header and every inclusion-proof
    blob must meet the receipt encoding rule of agent-action-capsule's
    interop profile v1 §6.2.2 (see ``scitt_cose._encoding_rule``); a header
    label this function does not read is otherwise ignored.

    ``ok: True`` authenticates inclusion under the signed root only. The
    result's ``tree_size`` and ``leaf_index`` are authenticated only when
    ``position_authenticated`` is true, which requires ``trusted_tree_head``:
    the caller's already-verified ``(root, tree_size)`` for the same RFC 9162
    tree. The proof used must then have exactly that size and rebuild exactly
    that root, else the receipt fails at ``"tree_head"``. A head for a later,
    larger tree does not authenticate an earlier receipt (that needs a
    consistency proof, which this library does not check). A head with a CCF
    receipt fails closed.

    Never raises — failures land in :attr:`ReceiptResult.errors`, and
    :attr:`ReceiptResult.failed_at` names the step that failed.
    """
    result = _verify_receipt(
        receipt,
        leaf_entry_hex=leaf_entry_hex,
        log_public_key_pem=log_public_key_pem,
        trusted_tree_head=trusted_tree_head,
    )
    if not result.ok and result.failed_at is None:
        result.failed_at = "structure"
    return result


def _verify_receipt(
    receipt: bytes,
    *,
    leaf_entry_hex: str,
    log_public_key_pem: PemLike,
    trusted_tree_head: TreeHead | None = None,
) -> ReceiptResult:
    """:func:`verify_receipt` without the default ``failed_at``: the
    signature-step failures set ``"signature"``, and every other failure is
    left for the caller to mark ``"structure"``."""
    result = ReceiptResult()

    # Strict decode at the trust boundary: rejects trailing bytes, indefinite-
    # length / non-canonical encodings, and duplicate protected-header keys
    # (the same gate the statement path uses). verify_receipt never raises, so
    # the structural CoseError is captured into errors rather than propagated.
    try:
        outer = strict_decode(receipt, statement=False)
    except CoseError as exc:
        result.errors.append(f"receipt rejected: {exc}")
        return result
    if outer.tag != COSE_SIGN1_TAG or not isinstance(outer.value, (list, tuple)) or len(outer.value) != 4:
        result.errors.append("receipt is not a COSE_Sign1 message")
        return result

    protected_bstr, unprotected, payload_slot, _signature = outer.value
    # The signature must cover the root rebuilt from the leaf. COSE verifies an
    # attached payload as given, so one would bind nothing to the leaf; a
    # Receipt's payload is detached, and anything else is refused.
    if payload_slot is not None:
        result.errors.append("receipt payload is attached; a receipt's payload must be detached")
        return result
    # The receipt encoding rule (see _encoding_rule) then decides the octets,
    # so this verifier accepts exactly what every verifier that applies the
    # rule accepts. It runs before any header or proof is read; the checks
    # above only name the more specific failure for a receipt it also refuses.
    try:
        _encoding_rule.check(bytes(receipt), "the receipt", outer_tag=True)
    except CoseError as exc:
        result.errors.append(f"receipt rejected: {exc}")
        return result
    unprotected = _plain(unprotected)
    if not isinstance(protected_bstr, (bytes, bytearray)):
        result.errors.append("protected header is not a byte string")
        return result
    try:
        if protected_bstr:
            _encoding_rule.check(bytes(protected_bstr), "the protected header")
    except CoseError as exc:
        result.errors.append(f"receipt rejected: {exc}")
        return result
    try:
        protected = _plain(cbor2.loads(protected_bstr)) if protected_bstr else {}
    except Exception as exc:  # noqa: BLE001 - name only, never echo input bytes
        result.errors.append(f"protected header is not valid CBOR ({type(exc).__name__})")
        return result
    if not isinstance(protected, dict):
        result.errors.append("protected header is not a map")
        return result

    # vds MUST come from the protected (integrity-protected) header. type(),
    # not isinstance: a CBOR true would otherwise compare equal to vds 1.
    vds = protected.get(HDR_VDS)
    if type(vds) is not int:
        vds = None
    # RFC 9052 §3.1 crit is a structural check: it runs before any proof is
    # read, as in the Rust and Go verifiers, so a bad crit fails at
    # "structure" with no diagnostic root. verify_sign1 repeats it.
    try:
        _check_critical_headers(
            protected,
            _CCF_RECEIPT_UNDERSTOOD if vds == VDS_CCF_LEDGER_SHA256 else _RECEIPT_UNDERSTOOD,
        )
    except CoseError as exc:
        result.errors.append(str(exc))
        return result
    if HDR_ALG not in protected:
        result.errors.append("protected header missing alg (label 1)")
        return result

    if not isinstance(unprotected, dict):
        result.errors.append("unprotected header is not a map")
        return result
    vdp = unprotected.get(HDR_VDP)
    if not isinstance(vdp, dict):
        result.errors.append("unprotected vdp (label 396) missing or not a map")
        return result
    inclusion_proofs = vdp.get(VDP_INCLUSION_PROOFS)
    if not isinstance(inclusion_proofs, (list, tuple)) or not inclusion_proofs:
        result.errors.append("vdp has no inclusion proofs (key -1)")
        return result
    if len(inclusion_proofs) > _MAX_INCLUSION_PROOFS:
        result.errors.append(
            f"too many inclusion proofs ({len(inclusion_proofs)} > {_MAX_INCLUSION_PROOFS})"
        )
        return result
    # Never coerce an unvalidated decoded value to bytes: a CBOR integer here
    # would make bytes(int) allocate a multi-gigabyte zero buffer from a tiny
    # receipt. Require an actual byte string first.
    first_proof = inclusion_proofs[0]
    # Every blob meets the encoding rule, whichever structure reads it, so a
    # proof the verifier would skip cannot carry a form another verifier reads
    # differently.
    for proof in inclusion_proofs:
        if not isinstance(proof, (bytes, bytearray)):
            result.errors.append("inclusion proof entry is not a byte string")
            return result
        try:
            _encoding_rule.check(bytes(proof), "an inclusion proof")
        except CoseError as exc:
            result.errors.append(f"receipt rejected: {exc}")
            return result

    if vds == VDS_RFC9162_SHA256:
        # Parse every candidate before verifying: a valid proof must not hide a
        # malformed later entry in this unauthenticated array.
        try:
            candidates = []
            for proof in inclusion_proofs:
                if not isinstance(proof, (bytes, bytearray)):
                    raise CoseError("inclusion proof entry is not a byte string")
                candidates.append(_decode_inclusion_proof(bytes(proof)))
        except CoseError as exc:
            result.errors.append(str(exc))
            return result

        # Everything else _reconstruct_root reads is already validated (the
        # path hex comes from bytes.hex()), so only the leaf can be bad input;
        # no broad except is needed to keep the verifier from raising.
        if _bad_leaf_hex(leaf_entry_hex, result):
            return result

        last_error = None
        # The first candidate that reconstructs a root is still reported as a
        # diagnostic when no signature verifies (ok stays False), as before
        # 0.4.1 and as the CCF branch does: callers tell a malformed receipt
        # from one signed by a key they do not hold by checking ``root``.
        diagnostic = None
        head_mismatch = False
        for tree_size, leaf_index, audit_path_hex in candidates:
            try:
                reconstructed = _reconstruct_root(leaf_entry_hex, leaf_index, tree_size, audit_path_hex)
            except HashComputationError as exc:
                return _hash_failed(result, exc)
            if reconstructed is None:
                continue
            if diagnostic is None:
                diagnostic = (tree_size, leaf_index, reconstructed)
            try:
                verify_sign1(
                    receipt,
                    public_key_pem=log_public_key_pem,
                    detached_payload=bytes.fromhex(reconstructed),
                    understood_labels=_RECEIPT_UNDERSTOOD,
                    statement=False,
                )
            except CoseError as exc:
                last_error = exc
                continue
            if trusted_tree_head is not None and (
                tree_size != trusted_tree_head.tree_size
                or reconstructed != str(trusted_tree_head.root_hex).lower()
            ):
                head_mismatch = True
                continue
            result.position_authenticated = trusted_tree_head is not None
            result.tree_size = tree_size
            result.leaf_index = leaf_index
            result.root = reconstructed
            break
        else:
            if diagnostic is not None:
                result.tree_size, result.leaf_index, result.root = diagnostic
                result.failed_at = "signature"
            if head_mismatch:
                result.failed_at = "tree_head"
                result.errors.append(
                    "no inclusion proof matches the trusted tree head "
                    "(tree_size and root must both match)"
                )
            else:
                result.errors.append(f"receipt signature did not verify: {last_error}")
            result.errors.append(_CLAIMS_WITHHELD)
            return result

    elif vds == VDS_CCF_LEDGER_SHA256:
        # --- vds=2: CCF ccf.v1 ---
        if trusted_tree_head is not None:
            result.failed_at = "tree_head"
            result.errors.append("tree head binding is not supported for ccf.v1")
            return result
        if _bad_leaf_hex(leaf_entry_hex, result):
            return result
        claim_digest = bytes.fromhex(leaf_entry_hex)
        try:
            root_bytes = _verify_ccf_v1_proof(bytes(first_proof), claim_digest)
        except CoseError as exc:
            result.errors.append(str(exc))
            return result
        except HashComputationError as exc:
            return _hash_failed(result, exc)
        result.root = root_bytes.hex()
        try:
            verify_sign1(
                receipt,
                public_key_pem=log_public_key_pem,
                detached_payload=root_bytes,
                understood_labels=_CCF_RECEIPT_UNDERSTOOD,
                statement=False,
            )
        except CoseError as exc:
            result.failed_at = "signature"
            result.errors.append(f"receipt signature did not verify: {exc}")
            result.errors.append(_CLAIMS_WITHHELD)
            return result

    else:
        # The error does NOT echo the attacker-supplied vds value back (no input
        # reflection in responses); it names only the supported structures.
        result.errors.append(
            "unsupported verifiable data structure (protected label 395); "
            "expected RFC9162_SHA256 (vds=1) or CCF_LEDGER_SHA256 (vds=2)"
        )
        return result

    # Header claims (iat/iss/sub, and the unrecognized labels incl. the -65537
    # grade) are surfaced ONLY once the signature has verified under the pinned
    # key: a claim from a receipt that failed verification is attacker-chosen
    # and must never reach a caller, not even alongside ok=False.
    # Read-only — no interpretation; None when absent.
    cwt_claims = protected.get(HDR_CWT_CLAIMS)
    if isinstance(cwt_claims, dict):
        iat_val = cwt_claims.get(CWT_CLAIM_IAT)
        # Within int64 only, as the Rust crate reports it; a larger iat is
        # not reported.
        if type(iat_val) is int and -(2**63) <= iat_val < 2**63:
            result.iat = iat_val
        iss_val = cwt_claims.get(CWT_CLAIM_ISS)
        if isinstance(iss_val, str):
            result.issuer = iss_val
        sub_val = cwt_claims.get(CWT_CLAIM_SUB)
        if isinstance(sub_val, str):
            result.subject = sub_val

    # Collect unrecognized protected-header labels so callers can inspect any
    # profile-specific or private-use labels the signer added, without the
    # neutral lib ascribing any meaning to them (same discipline as vds/395).
    _KNOWN_PROTECTED = frozenset({HDR_ALG, HDR_CRIT, HDR_VDS, HDR_CWT_CLAIMS})
    result.protected_header_ext = {
        k: v for k, v in protected.items() if k not in _KNOWN_PROTECTED
    }

    result.ok = True
    return result


def _bad_leaf_hex(leaf_entry_hex, result: ReceiptResult) -> bool:
    """Record an unusable ``leaf_entry_hex`` (not a string, or not hex)."""
    if not isinstance(leaf_entry_hex, str):
        result.errors.append("leaf_entry_hex is not valid hex: not a string")
        return True
    try:
        bytes.fromhex(leaf_entry_hex)
    except ValueError as exc:
        result.errors.append(f"leaf_entry_hex is not valid hex: {exc}")
        return True
    return False


def _hash_failed(result: ReceiptResult, exc: HashComputationError) -> ReceiptResult:
    """The platform could not compute a SHA-256: say so, and nothing else.

    ``ok`` stays False because nothing was verified, but this is not a finding
    about the receipt (see ``ReceiptResult.failed_at``)."""
    result.failed_at = "hash"
    result.hash_error = exc
    result.errors.append(
        f"could not compute the inclusion proof hash ({exc}); "
        "this is not a verdict on the receipt"
    )
    return result


def _reconstruct_root(
    leaf_entry_hex: str, leaf_index: int, tree_size: int, audit_path_hex: list[str]
) -> str | None:
    """Fold a leaf up its audit path to the root (RFC 6962 §2.1.1), or None."""
    return merkle.root_from_inclusion_proof(
        leaf_entry_hex, leaf_index, tree_size, audit_path_hex
    )


__all__ = [
    "ReceiptResult",
    "TreeHead",
    "build_receipt",
    "verify_receipt",
    "HDR_VDS",
    "HDR_VDP",
    "HDR_CWT_CLAIMS",
    "HDR_KID",
    "HDR_GRADE",
    "CWT_CLAIM_IAT",
    "CWT_CLAIM_ISS",
    "CWT_CLAIM_SUB",
    "VDS_RFC9162_SHA256",
    "VDS_CCF_LEDGER_SHA256",
    "VDP_INCLUSION_PROOFS",
]
