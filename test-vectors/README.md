<!-- SPDX-License-Identifier: Apache-2.0 -->
# scitt-cose cross-implementation test vectors

A stable, reproducible vector set for SCITT Signed Statements and COSE
Receipts (RFC 9162 SHA-256 verifiable data structure), built for
cross-implementation conformance: run the same committed bytes through *your*
verifier and compare against `expected.json`.

**A mismatch against your implementation is exactly the report we want** —
please open an issue with your runner's output. Agreement on *rejection* is as
load-bearing as agreement on acceptance.

## Stability promise

`v1/` is **append-only**: once merged, the published vector bytes and expected
values are never mutated. Corrections or additions ship as *new* vectors (or a
new version directory) plus a note in `manifest.json` — never as edits to
existing files. You can pin this directory and your pin will stay valid.

The promise is **enforced, not just stated**: [`SHA256SUMS`](SHA256SUMS) pins
the digest of every published file, CI verifies it (`sha256sum -c SHA256SUMS`)
on every push, and the test suite additionally checks that every file under a
published version is listed. New vectors append new lines; existing lines
never change.

## One-command verify (clean checkout)

From source:

```bash
git clone https://github.com/action-state-group/scitt-cose
cd scitt-cose && pip install -e . && python -m scitt_cose.vectors
```

From the published package (the runner ships in **scitt-cose ≥ 0.1.0**;
download this `test-vectors/` directory, then):

```bash
pip install "scitt-cose>=0.1.0"
python -m scitt_cose.vectors path/to/test-vectors          # add --json for machines
```

The Go and Rust clean-room implementations run the same manifest:

```bash
(cd scitt-cose-go-verify && go test ./...)        # includes vectors_test.go
(cd rust && cargo test --test vectors)             # receipt half; valid-ccf-vds2 is asserted rejected
```

All three runners exit non-zero on any mismatch — including a negative vector that
unexpectedly verifies. No network access is needed anywhere in the vector path.

## Layout

```
manifest.json          machine-readable index (version, stability, vectors[])
SHA256SUMS             digest of every published file (CI-enforced immutability)
v1/<vector-id>/
  statement.cose       COSE_Sign1 Signed Statement bytes
  payload.bin          the statement's payload bytes (opaque)
  receipt.cose         COSE Receipt bytes
  issuer-key.pub       PEM public key for the statement signature
  log-key.pub          PEM public key of the (simulated) transparency log
  expected.json        every value a verifier needs + the expected verdict
```

### Shared receipt vectors

`cll-receipt/receipt-vectors.json` is a pinned copy of
checkpointed-local-log's receipt vectors (see `cll-receipt/PROVENANCE.md`):
receipts that agent-action-capsule's receipt encoding rule accepts or refuses.
The Python, Rust and Go verifiers each decide every case as pinned
(`tests/test_receipt_encoding_rule.py`,
`rust/scitt-cose/tests/cll_receipt_vectors.rs`,
`scitt-cose-go-verify/receipt_encoding_test.go`).

### The vectors

| id | result | failure_code |
|---|---|---|
| `valid-eddsa` | VALID | — |
| `valid-es256` | VALID | — |
| `valid-eddsa-multi-proof` | VALID | — |
| `valid-ccf-vds2` | VALID | — |
| `fail-zero-size-proof` | INVALID | `MALFORMED_INCLUSION_PROOF` |
| `fail-tampered-path` | INVALID | `TAMPERED_INCLUSION_PATH` |
| `fail-unsupported-vds` | INVALID | `UNSUPPORTED_VDS` |
| `fail-bad-statement-sig` | INVALID | `BAD_STATEMENT_SIGNATURE` |

Each negative vector isolates exactly one failure: `fail-tampered-path` and
`fail-unsupported-vds` carry an honest statement (only the receipt must be
rejected); `fail-bad-statement-sig` carries a verifying receipt minted over the
digest of the tampered statement bytes (only the statement signature must be
rejected).

### Statement encoding vectors

`statement-encoding/` holds validly signed Signed Statements (payload
`statement-encoding`, key `issuer-key.pub`) that differ only in how they are
encoded; `outer-*` cases vary the COSE_Sign1 around a plain protected header. They are outside `manifest.json`, which is for statement and
receipt pairs. `cases.json` gives each case's protected header (a large one, in the
`array-*` and `map-*` cases at the element-count limit, by its `protected_sha256`)
and the Python and Go verdicts; `python_cbor2_5` is the Python verdict under `cbor2` 5 where it
differs. Cases named `go-only-*` were refused by the Go verifier's COSE library and
accepted by Python; the Signed Statement limits (see
`docs/verification-trust-model.md`) now make Python refuse two of them,
`go-only-uint-over-int64` and `go-only-nested-40`, so `cases.json` is the
verdict. Rebuild with
`scripts/generate_statement_encoding_vectors.py`.

## `expected.json` fields

| field | meaning |
|---|---|
| `payload_sha256` | SHA-256 (hex) of `payload.bin` |
| `protected_header.statement` | decoded statement protected header: `alg` (name) + `alg_code` (COSE code point), `content_type` (label 3), CWT Claims at label 15 → `issuer` (claim 1) and `subject` (claim 2) |
| `protected_header.receipt` | decoded receipt protected header: `alg`/`alg_code`, `vds` at label 395 (`1` = RFC9162_SHA256) |
| `leaf_entry` | hex of the log's leaf entry for this statement (see below) |
| `leaf_index`, `tree_size` | position of the leaf and size of the log |
| `inclusion_path` | the RFC 9162 audit path, outermost-last, hex per node (for `fail-tampered-path` this is the path *as committed*, i.e. with the flipped byte) |
| `reconstructed_root` | the Merkle root (hex) a correct verifier reconstructs; `null` when the receipt must be rejected before/without root agreement |
| `statement_signature_valid` | must the statement signature verify? |
| `receipt_valid` | must the receipt verify? |
| `result` | `VALID` \| `INVALID` (overall) |
| `failure_code` | present on INVALID vectors only |

## Deterministic tree construction (rebuild the log state yourself)

* **Leaf entry definition:** the transparency log's leaf entry for a registered
  Signed Statement is the **SHA-256 digest of the complete COSE_Sign1 statement
  bytes** (for `fail-bad-statement-sig`, the digest of the tampered bytes as
  committed — the log registered what it was given). This is not just prose:
  both runners recompute the digest from `statement.cose` and assert it equals
  `expected.json`'s `leaf_entry`, so an implementation that derives the leaf
  differently fails the suite.
* **Tree** (every vector except `valid-ccf-vds2`, a real scitt-ccf-ledger v7
  receipt with vds=2 and ES384 and no RFC 9162 tree fields): RFC 9162 SHA-256
  Merkle tree, `tree_size = 8`, leaves in index
  order. The statement's digest sits at `leaf_index = 2`; every other leaf `i`
  is `SHA-256("scitt-cose test vectors v1 :: <vector-id> :: filler leaf <i>")`
  (ASCII).
* The receipt's payload is the Merkle root (detached); its unprotected header
  carries the inclusion proof as `cbor([tree_size, leaf_index, [audit_path]])`
  at vdp (label 396) key `-1`, per RFC 9942.

## Keys

All keys were freshly generated for this vector set and are **TEST-ONLY** — never
used anywhere else. The public halves (`*.pub`) are included here; the private
generation keys (`*.test-private`) are kept outside the published tree.

## Provenance

Minted once by [`scripts/generate_test_vectors.py`](../scripts/generate_test_vectors.py)
(kept for documentation and future versions; it refuses to overwrite a
published version). The expected values were self-checked at mint time and are
continuously verified in CI by three independent runtimes: this repo's Python
library and the clean-room Go and Rust implementations (the Rust verifier
supports vds=1 only, so it asserts that `valid-ccf-vds2` is rejected).

### Proof-array derivatives

`valid-eddsa-multi-proof` and `fail-zero-size-proof` reuse the immutable
`valid-eddsa` tree, statement, public keys and receipt signature. Only the
unprotected VDP changes. Their filler labels therefore use `valid-eddsa`,
not the derivative vector id. `scripts/append_multi_proof_vectors.py` documents
the deterministic construction without private keys.

The multi-proof receipt places a valid proof for another leaf first and the
target proof second. `receipt-reordered.cose` swaps them as a positive control.
Both must authenticate the target entry. `[0, 0, []]` must be diagnosed as a
malformed inclusion proof before binding or signature verification.
