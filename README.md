<!-- SPDX-License-Identifier: Apache-2.0 -->
# scitt-cose

[![CI](https://github.com/action-state-group/scitt-cose/actions/workflows/ci.yml/badge.svg)](https://github.com/action-state-group/scitt-cose/actions/workflows/ci.yml)

A small Python library that signs and checks SCITT Signed Statements and
verifies a transparency log's COSE Receipt offline, without trusting the log
operator.

It is not a transparency service: it does not run a log, register statements
or store anything (`build_receipt` is a building block, not a service). It has
no application profile: the statement payload is opaque bytes. Its only dependencies are
[`cbor2`](https://pypi.org/project/cbor2/) and
[`cryptography`](https://pypi.org/project/cryptography/); COSE_Sign1 (RFC 9052)
is implemented here, not taken from a COSE library.

## Who this is for

- Anyone who needs to check SCITT Signed Statements and COSE Receipts
  ([RFC 9943](https://www.rfc-editor.org/rfc/rfc9943),
  [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942)) from any log.
- Implementers who want an independent second implementation, and a frozen
  vector set, to check their own against.
- Profile authors who want the SCITT/COSE layer done once and to put their own
  statement semantics on top.

## Install

```bash
pip install scitt-cose          # Python 3.9+; latest release 0.5.0
```

The Rust receipt verifier is a separate crate:

```bash
cargo add scitt-cose-receipt    # latest release 0.2.0
```

The Go cross-verifier in [`scitt-cose-go-verify/`](scitt-cose-go-verify/) is
not published as a Go module (its module path is `scitt-cose-go-verify`, so
`go get` cannot fetch it). Build it from a checkout:
`cd scitt-cose-go-verify && go build .`

## 5-minute quickstart

Runs as-is against `pip install scitt-cose` (0.5.0). It signs a statement,
builds a four-entry log, issues and verifies a receipt for one entry, and
writes the files the CLI example below reads.

```python
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from scitt_cose import (
    build_signed_statement, parse_signed_statement,
    merkle_root, inclusion_proof, verify_inclusion,
    consistency_proof, verify_consistency,
    build_receipt, verify_receipt,
    attach_receipts, extract_receipts,
)

# --- a key (caller supplies everything) ---
sk = ed25519.Ed25519PrivateKey.generate()
priv = sk.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption())
pub = sk.public_key().public_bytes(serialization.Encoding.PEM,
                                    serialization.PublicFormat.SubjectPublicKeyInfo)

# --- Signed Statement (generic; no profile) ---
stmt = build_signed_statement(
    b'{"hello":"world"}',
    alg="EdDSA", private_key_pem=priv,
    issuer="https://issuer.example",
    subject="my-artifact",
    content_type="application/json",
    extra_cwt_claims={"my_claim": "x", 99: 1},  # str- or int-keyed
)
parsed = parse_signed_statement(stmt, public_key_pem=pub)
assert parsed["signature_verified"] is True
assert parsed["issuer"] == "https://issuer.example"

# --- Merkle (RFC 9162 SHA-256; hex in/out) ---
entries = [b"a".hex(), b"b".hex(), b"c".hex(), b"d".hex()]
root = merkle_root(entries)
path = inclusion_proof(entries, 2)
assert verify_inclusion(entries[2], 2, len(entries), path, root)

cproof = consistency_proof(entries, 2, 4)
assert verify_consistency(merkle_root(entries[:2]), root, 2, 4, cproof)

# --- Receipt (primitive) + verify ---
receipt = build_receipt(
    leaf_entry_hex=entries[2], leaf_index=2, tree_entries_hex=entries,
    alg="EdDSA", log_private_key_pem=priv,     # here the "log" key is our key
)
res = verify_receipt(receipt, leaf_entry_hex=entries[2], log_public_key_pem=pub)
assert res.ok and res.root == root

# --- Transparent Statement = Signed Statement + Receipts ---
transparent = attach_receipts(stmt, [receipt])
assert extract_receipts(transparent) == [receipt]

# --- files for the CLI example ---
Path("stmt.cose").write_bytes(stmt)
Path("receipt.cose").write_bytes(receipt)
Path("issuer.pem").write_bytes(pub)
Path("log.pem").write_bytes(pub)
print("ok")
```

Then, in the same directory, the CLI checks the same bytes (`63` is the hex of
the leaf entry `b"c"`):

```bash
scitt-cose --statement stmt.cose --statement-pubkey issuer.pem
scitt-cose --receipt receipt.cose --receipt-log-pubkey log.pem --leaf-entry-hex 63
scitt-cose --statement stmt.cose --statement-pubkey issuer.pem \
           --receipt receipt.cose --receipt-log-pubkey log.pem \
           --leaf-entry-hex 63 --json
```

## What you get

| Area | Functions / types |
|---|---|
| COSE_Sign1 | `sign_sign1`, `verify_sign1`, `Sign1`, `CoseError` |
| Statements | `build_signed_statement`, `parse_signed_statement`, `attach_receipts`, `extract_receipts` |
| Merkle | `leaf_hash`, `merkle_root`, `inclusion_proof`, `verify_inclusion`, `consistency_proof`, `verify_consistency` |
| Receipts | `build_receipt`, `verify_receipt`, `ReceiptResult`; `TreeHead` is [unreleased](#unreleased-on-main) |
| CLL (`scitt_cose.cll`, its own namespace) | `verify_leaf_against_checkpoint`, `verify_checkpoint_chain`, `verify_range_against_checkpoint`, `witness_status_line`, the proof types and the MMR primitives; see [docs/design-notes.md](docs/design-notes.md#cll-verification-scitt_cosecll) |
| Status | `DRAFT_TRACKING_NOTICE`, `RFC_SCITT_ARCHITECTURE`, `RFC_COSE_RECEIPTS`, `SUBSTRATE_RFCS` (`DRAFT_*` names kept as aliases) |

Algorithms: `"EdDSA"` (−8) and `"ES256"` (−7, raw `r || s` signatures).
Receipts carry either `RFC9162_SHA256` (vds 1) or CCF `ccf.v1` (vds 2); any
other vds is rejected.

## Guarantees and limits

- **`parse_signed_statement` and `verify_receipt` never raise on input.** Every
  outcome (bad signature, malformed CBOR, truncation, a hostile length or tree
  size) is reported in the returned value. Only the low-level `verify_sign1`
  raises `CoseError`, by design.
- **Identity is authenticated-only.** `issuer`, `subject`, `content_type`, `alg`
  and `claims` are filled only when `signature_verified is True`; otherwise the
  decoded values sit under an explicit `unverified` sub-dict.
- **Strict, bounded decoding.** Trailing bytes, indefinite-length or
  non-deterministic encodings and duplicate protected-header keys are rejected;
  sizes and proof lengths are checked before any hashing or allocation.
- **A verified receipt proves inclusion under the log's signed root. In 0.5.0 it
  does not authenticate `tree_size` or `leaf_index`**: RFC 9942 carries them
  outside the signed bytes. Treat them as unauthenticated unless you check them
  against a signed tree head you verified yourself.
- ES256 high-`s` signatures are not rejected; ML-DSA code points are recognized
  but not implemented.

The review behind these, the accepted items and the trust model:
[docs/hardening-review.md](docs/hardening-review.md),
[docs/verification-trust-model.md](docs/verification-trust-model.md).

## Unreleased (on main)

`main` has changes that are not in the 0.5.0 release on PyPI; see
[CHANGELOG.md](CHANGELOG.md#unreleased). Install from a checkout
(`pip install -e .`) to use them.

- `verify_receipt(..., trusted_tree_head=TreeHead(root_hex, tree_size))` and
  `ReceiptResult.position_authenticated`. `position_authenticated` is `False`
  unless the receipt is for exactly the trusted head's size and root, which it
  must be or it fails at `tree_head`.
- alg −19 (RFC 9864 fully-specified Ed25519) for statements and receipts,
  verified exactly as −8. The Go and Rust cross-verifiers still accept −8
  only.

## Test vectors

[`test-vectors/`](test-vectors/) is a frozen, append-only vector set (happy
path and negative cases, with TEST-ONLY keys and an `expected.json` per
vector), pinned by `test-vectors/SHA256SUMS`. Check an implementation against
it from a checkout:

```bash
git clone https://github.com/action-state-group/scitt-cose
cd scitt-cose && pip install scitt-cose && python -m scitt_cose.vectors test-vectors
```

Add `--json` for a machine-readable report. A mismatch against your
implementation is a useful report: please open an issue. Details:
[test-vectors/README.md](test-vectors/README.md).

## More documentation

- [docs/design-notes.md](docs/design-notes.md): why this exists, provenance and
  governance, wire encoding (CWT Claims at label 15, the receipt vdp shape),
  CLL verification, standards status, independence, correctness and
  cross-implementation evidence, the other vector sets, and a tour of the
  repository.
- [docs/hosted-verifier-design.md](docs/hosted-verifier-design.md): the
  stateless HTTP verifier in `hosted_profiles/` (not part of the package) and
  how to run it; a hosted instance is at <https://verify.agentactioncapsule.org>.
- [demo/](demo/): a synthetic worked example of one application profile on top
  of this library.

## Links

- [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943) (SCITT Architecture),
  [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942) (COSE Receipts),
  [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) (Merkle trees and proofs).
- [checkpointed-local-log](https://github.com/action-state-group/checkpointed-local-log):
  the log format `scitt_cose.cll` verifies.
- [agent-action-capsule](https://github.com/action-state-group/agent-action-capsule)
  (<https://agentactioncapsule.org>): one profile built on this library.

## Tests

```bash
pip install -e ".[dev,serve]"
python3 -m pytest -q                     # unit + conformance suite
SCITT_REQUIRE_GO=1 python3 -m pytest -q  # also forces the Go cross-check
python3 -m ruff check .
```

`scripts/check.sh` runs everything CI runs.

## Contributing, security and license

Apache-2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Contributions are
accepted under the Developer Certificate of Origin (`git commit -s`); scope
rules and the standards-honesty gates are in [CONTRIBUTING.md](CONTRIBUTING.md),
governance in [GOVERNANCE.md](GOVERNANCE.md), the code of conduct in
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and how to report a vulnerability in
[SECURITY.md](SECURITY.md). Releases are cut through a reviewed version-bump
pull request; see [RELEASING.md](RELEASING.md).
