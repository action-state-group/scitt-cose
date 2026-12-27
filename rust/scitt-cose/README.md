# scitt-cose-receipt (Rust)

An **independent, non-Python, profile-opaque** verifier for generic SCITT
RFC 9162 COSE Receipts. The Rust sibling of the Python `scitt_cose.receipt`
module and the Go `scitt-cose-go-verify` tool — **receipt-only**: it never
reads a Signed Statement.

Verifies, offline, with no network code and no receipt issuance:

1. COSE_Sign1 signature over the receipt's (detached) payload, under a
   caller-supplied pinned public key (EdDSA -8 or Ed25519 -19, ES256, ML-DSA-65 or ML-DSA-87). An
   ML-DSA key is a PEM SPKI or an AKP COSE_Key, given through
   `verify_receipt_with_key` (CLI `--log-akp-key`).
2. RFC 9162 SHA-256 inclusion proof reconstruction (leaf =
   `SHA-256(0x00 || entry-hash)`), clean-room — the log operator is not
   trusted.
3. Two protected-header labels beyond the base proof: `iat` (CWT Claims,
   protected header label 15, RFC 9597 → claim 6, RFC 8392 §3.1.6) and the
   private-use grade label `-65537`. Both surface as `Option`s plus two
   derived booleans, `witness_time_established` and
   `grade_cryptographically_bound`, that are `true` **only** when the value
   is present *and* the receipt's signature verifies — never inferred.

`vds=2` (CCF `ccf.v1`) is **out of scope** and rejected the same way any
other unsupported vds is (never silently mis-verified) — see
`src/receipt.rs`'s module docs. `cll`/MMR checkpoint bytes are never read
here: receipts are SCITT, not CLL.

## Why a cross-language check exists

Round-tripping through the same library that produced the bytes can be
*self-consistently wrong*. A clean-room implementation in a different
language, with its own CBOR/COSE/Merkle stack, is the strongest guard: if our
bytes verify here **and** the reconstructed Merkle root matches, the artifact
is genuinely conformant, not just internally consistent. This check runs in
CI (`SCITT_REQUIRE_RUST=1` in the Python suite; `cargo test` on its own) so
it can never silently disappear.

## Install

```bash
# the library, from crates.io
cargo add scitt-cose-receipt

# the scitt-cose-rust-verify CLI
cargo install --locked scitt-cose-receipt
```

## Usage (library)

```rust
let result = scitt_cose_receipt::verify_receipt(&receipt_bytes, &leaf_entry, &log_public_key_pem);
if result.ok {
    println!("root={:?} witness_time_established={}", result.root, result.witness_time_established);
}
```

`tree_size` and `leaf_index` are not authenticated by a verified receipt (RFC
9942 carries them outside the signed bytes), so `position_authenticated` is
`false`. Verify the log's signed tree head yourself and call
`verify_receipt_with_tree_head` with its `TreeHead` (root, tree size): the
proof must be for exactly that size and root, or the result fails at
`FailedAt::TreeHead`. A later, larger head does not authenticate an earlier
receipt.

## Usage (CLI)

```bash
scitt-cose-rust-verify \
  --receipt        receipt.cose \
  --log-pubkey     log.pem \
  --leaf-entry-hex 02
```

Prints one JSON object to stdout and exits `0` iff the receipt verifies:

```json
{
  "ok": true,
  "root": "fe14…",
  "tree_size": 5,
  "leaf_index": 2,
  "position_authenticated": false,
  "iat": 1700000000,
  "grade": "mmr-verified",
  "witness_time_established": true,
  "grade_cryptographically_bound": true,
  "failed_at": null,
  "errors": []
}
```

On a failure, `failed_at` is `"signature"` when a proof rebuilt a root for the
leaf and the signature step failed, and `"structure"` on any earlier failure.

## Tests

Run from `rust/` (the Cargo workspace root, which holds `Cargo.lock`) in a
checkout of the repository: the test vectors live at its root and are not part
of the published crate.

```bash
cargo test                              # unit tests (merkle, receipt) + tests/vectors.rs
cargo clippy --all-targets -- -D warnings
```

`tests/vectors.rs` runs both `../../test-vectors/v1/` (shared with Python/Go;
`valid-ccf-vds2` is intentionally asserted *rejected*, not `VALID`, here — see
above) and `../../test-vectors/receipt-v1/` (the `iat`/`grade` set).
`tests/cll_receipt_vectors.rs` runs `../../test-vectors/cll-receipt/`.

## Dependencies

- [`ciborium`](https://crates.io/crates/ciborium) — CBOR decoding of the COSE_Sign1 items, after the crate's own receipt encoding rule check (`src/encoding.rs`)
- [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek) — EdDSA signature verification
- [`ml-dsa`](https://crates.io/crates/ml-dsa) 0.1.2 or a later 0.1 — ML-DSA-65/-87 (FIPS 204) signature verification; upstream states it has had no independent audit
- [`p256`](https://crates.io/crates/p256) / [`ecdsa`](https://crates.io/crates/ecdsa) — ES256 (P-256 ECDSA) signature verification
- [`sha2`](https://crates.io/crates/sha2) — the Merkle fold's SHA-256

## Pinning

Depend on the crate by version from crates.io
(`scitt-cose-receipt = "0.2"`). Each published version has a matching git tag
`rust-scitt-cose-v<version>`. 0.1.0 is yanked: its code predates the
inclusion-proof checks in 0.1.1. Never follow `branch = "main"`.
