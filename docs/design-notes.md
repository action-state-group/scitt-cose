<!-- SPDX-License-Identifier: Apache-2.0 -->
# scitt-cose design notes

Reference material moved out of the [README](../README.md): why the library
exists, provenance and governance, wire-encoding details, CLL verification,
standards status, independence, and the correctness evidence. The README keeps
install, the quickstart, the API table and the guarantees.

## Why this exists

This is a **standalone, profile-opaque, cross-validated** generic SCITT/COSE
verifier: it verifies *anyone's* SCITT Signed Statements and COSE Receipts, treats
the payload as opaque bytes, and its conformance is checked against independent,
external references (the published RFC 6962/9162 Merkle vectors, a third-party
COSE library, and a separate Go implementation — see
[Correctness & cross-implementation evidence](#correctness--cross-implementation-evidence)).

It is intended to be useful as **neutral substrate**: the parts that exist today
don't fit that gap cleanly — `python-cwt` is COSE-only (no SCITT/Receipts), and a
transparency-service emulator is a server, not a verification library you depend
on. So this is the small building block — a second, independent implementation
you can verify against, with no profile baked in. (No primacy is claimed; the
value is neutrality and verifiable conformance.)

An agent-action profile is **one** example consumer that builds its
statement/claim semantics *on top of* this substrate — but nothing
profile-specific lives here.

## Provenance, neutrality & governance

Four things an adopter should know up front:

1. **Maintainer.** Maintained by Action State Group and published under
   Apache-2.0.
2. **Neutral by design.** No application profile, no vendor coupling,
   payload-opaque. The package imports only `cbor2`, `cryptography`, and the
   standard library — it does not import any Action State code, and a test
   gate (`tests/test_iana_codepoints.py`) enforces that this stays true.
3. **Foundation intent.** We intend to contribute this project to a neutral
   open-source foundation so its governance does not rest with any single
   vendor. Which foundation is deliberately not yet decided; until then it is
   governed in the open under DCO + Apache-2.0 (see
   [CONTRIBUTING.md](../CONTRIBUTING.md)).
4. **Development.** This project is built and maintained by Action State
   Group, with AI-assisted engineering (Claude Code) used as a development
   tool. Every contribution is human-reviewed and DCO-signed. Correctness
   does not rest on trusting any author — human or otherwise: conformance is
   enforced in CI by the published RFC 6962/9162 test vectors, an independent
   clean-room Go implementation, and cross-checks against a third-party COSE
   library, none of which can be skipped.

## Scope

In scope (library plumbing):

- Build / parse / verify **Signed Statements** and **Transparent Statements**.
- Verify **Receipts** + RFC 9162 **inclusion** and **consistency** proofs.
- RFC 9162 SHA-256 **Merkle primitives** and the **receipt-signing** primitive
  (`build_receipt`) — so you *can* mint receipts as a building block.

Out of scope (documented, deliberately not built):

- **Operating a transparency log / service.** A hosted registration endpoint,
  log storage, monitoring, witnessing, gossip — none of that is here. The
  primitives needed to build one (Merkle tree, receipt signing) **are** included.

## Algorithms

`sign_sign1` / statements support `"EdDSA"` (code point −8) and `"ES256"`
(−7). On `main`, not yet released: `"Ed25519"` (−19, RFC 9864's
fully-specified Ed25519; verified identically to −8). For ES256, COSE carries the signature as **raw `r || s`** (64 bytes), not
DER; the conversion happens at the `cryptography` boundary. ML-DSA code points
(RFC 9964) are *recognized* in the status notice but signing is **not**
implemented here.

ES256 signatures are accepted in their canonical form as verified by
`cryptography`; **`s`-value malleability (high-`s`) is not rejected** — see the
Security Considerations in [`docs/hardening-review.md`](hardening-review.md)
for why that is a documented, accepted property rather than a bug.

## Why CWT Claims at label 15 (not 13)

Signed-Statement CWT Claims are placed in the protected header at **label 15**,
the "CWT Claims" header parameter registered by **RFC 9597 §2**. Label **13** is
a different parameter (`kcwt`, RFC 9528) and is sometimes mistakenly used for the
claims map; this library always reads and writes the claims at **15**.

## Receipt vdp encoding (honest caveat)

The Receipt's verifiable-data-proof shape is
**[RFC 9942](https://www.rfc-editor.org/rfc/rfc9942)** (COSE Receipts; unchanged
from draft-ietf-cose-merkle-tree-proofs-18, which this library was first built against):

- protected `1` = alg, protected `395` = vds (`1` = `RFC9162_SHA256`);
- unprotected `396` = vdp map with key `-1` → array of inclusion-proof bstrs;
- each inclusion-proof bstr = `cbor([tree_size, leaf_index, [audit_path bstrs]])`;
- payload = the Merkle root, always detached; `verify_receipt` rejects a receipt
  with an attached payload.

`verify_receipt` reads **vds from the protected header only** (it is
security-relevant and must be integrity-protected), reconstructs the root from
the proof, and verifies the COSE_Sign1 over that root with the log key. This
exact CBOR shape is **validated by round-trip in this library's own tests** and
against the code points RFC 9942 registers (vds 395, vdp 396, `RFC9162_SHA256` = 1).

## CLL verification (`scitt_cose.cll`)

A Checkpointed Local Log appends records locally, commits to them with a
Merkle Mountain Range (MMR), and registers a signed **checkpoint** of that
MMR with a Transparency Service. `scitt_cose.cll` is the verifier for it: a
third party holding a record digest, a proof and a checkpoint can check,
offline,

- that the leaf is under the checkpoint's MMR root (inclusion);
- that a later checkpoint extends an earlier one, with no rollback
  (consistency);
- that a run of leaves is complete, with none left out (range);
- and that the checkpoint was registered, through the checkpoint's own COSE
  Receipt and the unchanged `verify_receipt`.

Every result reports "witnessed up to size S at time T", never a bare
boolean, and shows the lag when it is known.

**What it is not, honestly:**

- **It is not RFC 9162.** An MMR is a different tree construction, which is
  why the module keeps its own namespace and is not exported at the top
  level: its `verify_inclusion` would otherwise collide with the RFC 9162
  one.
- **It knows one format.** `Checkpoint.digest()` is a byte-identical port of
  the checkpoint record that
  [checkpointed-local-log](https://github.com/action-state-group/checkpointed-local-log)
  and `capsule-emit` produce. It is a port, not an import, so this package
  still depends only on `cbor2` and `cryptography`. The records under the
  leaves stay opaque: the module sees only their digests.
- **It does not check the checkpoint's own signature.** The producer signs
  checkpoints with a scheme it chooses, which a neutral verifier cannot
  check generically. The receipt is what this module verifies.

It is checked against the vectors in [`test-vectors/mmr/`](../test-vectors/mmr/)
(KAT39, proof and range vectors) and in `tests/test_cll.py`.

## Standards status / honesty

The **SCITT Architecture** is now **[RFC 9943](https://www.rfc-editor.org/rfc/rfc9943)**
(published June 2026). This library implements RFC 9943 as its normative SCITT base.

**COSE Receipts** is **[RFC 9942](https://www.rfc-editor.org/rfc/rfc9942)**
(formerly `draft-ietf-cose-merkle-tree-proofs-18`). This library implements its
Receipt encoding and the `RFC9162_SHA256` verifiable data structure.

No unassigned RFC number is claimed anywhere (enforced by a test that scans
shipped source + docs).

Published RFCs whose mechanisms this library implements / relies on (titles
verified against the RFC Editor / IANA registries):

- **RFC 9052** — *CBOR Object Signing and Encryption (COSE): Structures and
  Process* (COSE_Sign1, Sig_structure).
- **RFC 9053** — *COSE: Initial Algorithms* (EdDSA −8, ES256 −7).
- **RFC 9864** — *Fully-Specified Algorithms for JOSE and COSE* (Ed25519 −19,
  accepted for verification alongside EdDSA −8; on `main`, not in 0.5.0).
- **RFC 9162** — *Certificate Transparency Version 2* (SHA-256 Merkle tree;
  inclusion and consistency proofs; reuses the RFC 6962 tree hash).
- **RFC 9597** — *CBOR Web Token (CWT) Claims in COSE Headers* — the **CWT Claims**
  header parameter at **label 15** (IANA COSE Header Parameters registry). Label
  **13** is `kcwt` and **14** is `kccs`, both from **RFC 9528** (EDHOC) — *not* the
  CWT Claims map; using 13 for claims is the python-cwt bug this library avoids.
- **RFC 9964** — *ML-DSA for JOSE and COSE* (code points recognized; ML-DSA
  signing not implemented here).

## Independence

`scitt_cose/` imports **only** `cbor2`, `cryptography`, and the standard library.
It does **not** import `cwt` / `python-cwt`, `pycose`, or any consuming
product/profile package. Verify:

```bash
grep -rnE 'import (cwt|pycose)\b' scitt_cose/   # → nothing
```

Two tests keep this true: the COSE-library import guard and the
no-downstream-code neutrality gate (both in `tests/test_iana_codepoints.py`).

## Correctness & cross-implementation evidence

For a *community* verifier, "trust me, it's conformant" is worthless. The
correctness story rests on agreement with things **outside this library**, not on
self-consistency:

- **Cross-language agreement (in CI).** An independent Go verifier
  (the `scitt-cose-go-verify` directory, built on `veraison/go-cose` + `fxamacker/cbor`,
  with a clean-room Merkle fold) verifies the statements *and receipts* this
  library emits, agrees on the reconstructed Merkle root, and rejects tampered
  inputs. CI runs it with `SCITT_REQUIRE_GO=1`, so the cross-check can never
  silently skip. (`tests/test_crosslang_go.py`)
- **A second, receipt-only cross-language check: Rust.** `rust/scitt-cose`
  (on `ciborium` + `ed25519-dalek`/`p256`, with its own clean-room RFC 9162
  Merkle fold in `rust/scitt-cose/src/merkle.rs`) independently verifies
  receipts this library emits, including the `iat`/`grade` protected-header
  labels and the two booleans (`witness_time_established`,
  `grade_cryptographically_bound`) derived from them. Receipt-only by
  design — it never reads a Signed Statement. CI runs it with
  `SCITT_REQUIRE_RUST=1`. (`tests/test_crosslang_rust.py`)
- **The standard's own test vectors.** The Merkle code is checked against the
  published RFC 6962 / RFC 9162 reference vectors (8-leaf root `5dc9da79…`, the
  canonical inclusion/consistency proofs) — external values, not ours.
  (`tests/test_rfc9162_vectors.py`)
- **A third-party COSE library.** `pycose` (independent of us, and *not*
  `python-cwt`) both verifies our statements and emits statements *we* verify —
  so the round-trip isn't self-referential. (`tests/test_thirdparty_cose.py`)
- **The COSE standard's own reference-signed vector.** We verify the canonical
  COSE_Sign1 the COSE WG published (RFC 9052 §C.2.1, ES256, from the
  `cose-wg/Examples` corpus) — anchoring the *signature* layer to the spec's
  reference output, just as the RFC 6962 vectors anchor the Merkle layer.
  (`tests/test_cose_wg_vectors.py`)
- **A real Transparency-Service verifier.** A downstream Transparency
  Service's own verifier — written independently of this package, on a
  *different* COSE stack (`python-cwt`, vs this package's from-scratch
  `cbor2`/`cryptography`) — cross-verifies the same Signed Statements and the
  same TS-issued Receipts and agrees on the reconstructed Merkle root, in both
  directions. This exercises the real register→issue→verify shape; the
  integration test lives in the consuming repo (so this package stays
  standalone). This is **not** the hosted verify endpoint: that endpoint runs
  this package unchanged (a convenience deployment, deliberately the *same*
  library), so it is not an independent oracle — the python-cwt verifier is.
- **IANA values, not library enums.** Every wire code point is asserted against
  its registry/RFC number (CWT Claims **15**, not python-cwt's `13`).
  (`tests/test_iana_codepoints.py`)
- **Spec-driven negative suite.** The MUST-reject conditions — alg confusion,
  critical-header (`crit`) handling, `vds` downgrade, wrong-leaf/wrong-log
  receipts, Merkle edge cases, malformed CBOR — each have a test.
  (`tests/test_negative_conformance.py`)

> **Evaluated and not used: the SCITT API emulator.** The `scitt-community/`
> `scitt-api-emulator` was considered as an ecosystem oracle and rejected: it is
> archived/unmaintained (final "pre-archive" tag, Nov 2024) and emits the
> *obsolete* pre-standard receipt format (`draft-birkholz-scitt-receipts` —
> string labels `service_id`/`tree_alg`, not a COSE_Sign1 receipt, not the
> `vds`=395 / `vdp`=396 RFC 9162 structure this library verifies); its statements
> use `pycose`, already covered above. Pinning a non-conformant, drift-prone
> implementation would be a *misleading* oracle, so the COSE WG spec vector is
> used in its place.

## Cross-implementation validation

At IETF 126 (Vienna, Jul 2026), receipt verification was cross-validated:
[microsoft/scitt-ccf-ledger PR #424](https://github.com/microsoft/scitt-ccf-ledger/pull/424)
pins the published `pyscitt` test inputs as `vectors-ietf126`; `ccf.v1` + RFC 9162
SHA-256 receipts were verified under one dispatch path against this library's
`verify_receipt()`.

### More vector sets in this repository

| Set | What it pins | Checked by |
|---|---|---|
| [`test-vectors/mmr/`](../test-vectors/mmr/) | MMR known answers (KAT39), inclusion and consistency proofs, and range proofs | `scitt_cose.cll` (`tests/test_cll.py`) and the browser range check |
| [`test-vectors/capsule-id/`](../test-vectors/capsule-id/) | the browser port of the Agent Action Capsule id recompute, against that library's Python reference | the hosted viewers only (`hosted_profiles/`); not the package |
| [`test-vectors/tamper-states/`](../test-vectors/tamper-states/) | four bundle states (offline pass, digest mismatch, chain gap, witness downgrade) for the bundle viewer's checks | the hosted viewers only (`hosted_profiles/`); not the package |

The last two exist for the hosted viewers, which render one application
profile. The package itself never reads them.

## What else is in this repository

The published package is `scitt_cose/` alone. Everything else is here for
cross-checking, hosting or history, and stays out of the wheel:

| Path | What it is |
|---|---|
| `scitt-cose-go-verify/` | the independent Go verifier CI cross-checks against ([above](#correctness--cross-implementation-evidence)) |
| `rust/scitt-cose/` | the independent, receipt-only Rust verifier ([above](#correctness--cross-implementation-evidence)) |
| `hosted_profiles/` | the hosted HTTP verifier and its viewers ([hosted-verifier-design.md](hosted-verifier-design.md)). Unlike the package, it renders application profiles: `aac.py` for Agent Action Capsules and `machine_mandate.py`, plus `published-witnesses.json` |
| `viewer/` | the source of the hosted viewers' bundled browser checks (`aac-crypto.js`, `witness-check.js`), built from vendored copies of the agent-action-capsule and CLL TypeScript libraries |
| `demo/` | a synthetic, worked example: a fictional bank's three-capsule refund chain registered on a live Transparency Service. It shows one application profile on top of this substrate; nothing in it is part of the package |
| `interop/ccf/` | the IETF 126 cross-service check: one statement with receipts from two independent Transparency Services (an RFC 9162 log and a CCF node), both verified by `verify_receipt` |
| `interop/vcp/` | an envelope probe: a VeritasChain VCP event payload wrapped in a Signed Statement verifies through `parse_signed_statement` as opaque bytes |
| `scripts/` | one-time vector generators (each says what it pins), the Python-vs-Go differential fuzzer, and `smoke_verify.py`, which checks a running verifier |
| `docs/` | the hardening review, the hosted-verifier design, the verification trust model and the launch checklist |
| `INTEROP.md` | a pointer: the interop registry moved to agent-action-capsule |

