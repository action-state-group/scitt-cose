# scitt-cose-go-verify

An **independent, non-Python, profile-opaque** verifier for **generic** SCITT
`COSE_Sign1` Signed Statements *and* COSE Receipts (RFC 9162 SHA-256, vds=1, or
CCF `ccf.v1`, vds=2).

This is the durable *external second opinion* on the COSE/SCITT bytes the Python
`scitt_cose` library produces. It uses
[`veraison/go-cose`](https://github.com/veraison/go-cose) — the established Go
COSE implementation — to verify signatures, reads CWT_Claims directly from the
protected-header bytes with `fxamacker/cbor`, and reconstructs the Merkle
inclusion proof **clean-room** (RFC 6962 / RFC 9162 §2.1.1) so a receipt is
verified *without trusting the log operator*.

It is deliberately **payload-opaque**: it knows nothing about any application
profile (no agent-action-profile awareness). It verifies the envelope and the
receipt's cryptographic claims, and surfaces any profile claims **verbatim**
under `string_claims` without interpreting them. That neutrality is the point —
this is ecosystem plumbing, not a vendor's tool.

## Why a *cross-language* check exists

Round-tripping through the same library that produced the bytes can be
*self-consistently wrong* — emitter and reader can agree on a mistake (e.g.
reading CWT_Claims at the wrong integer label: python-cwt's `CWT_CLAIMS` enum is
`13`, while the conformant label is `15`). A clean-room implementation in a
*different language*, with its own CBOR/COSE/Merkle stack, is the strongest
guard: if our bytes verify here **and** the reconstructed Merkle root matches,
the artifact is genuinely conformant, not just internally consistent. This check
runs in CI (`SCITT_REQUIRE_GO=1`) so it can never silently disappear.

## Usage

```bash
go build -o scitt-cose-go-verify .

# Verify a Signed Statement signature:
./scitt-cose-go-verify \
  --statement statement.cose \   # COSE_Sign1 (CBOR tag 18) bytes
  --pubkey    issuer.pem \        # PEM SubjectPublicKeyInfo public key
  --alg       EdDSA              # EdDSA | ES256 | ES384 | ML-DSA-65 | ML-DSA-87 (see ML-DSA below)

# Verify a Receipt (inclusion proof + log signature over the reconstructed root):
./scitt-cose-go-verify \
  --receipt       receipt.cose \
  --log-pubkey    log.pem \
  --leaf-entry-hex 02
```

It prints a JSON object to stdout and exits `0` iff everything requested
verifies. Generic (profile-opaque) output:

```json
{
  "valid": true,
  "alg": "EdDSA",
  "content_type": "application/widget+json",
  "iss": "https://issuer.example",
  "sub": "urn:anything:goes",
  "string_claims": { "profile_thing": "abc" },
  "receipt": { "ok": true, "root": "fe14…", "tree_size": 5, "leaf_index": 2, "position_authenticated": false }
}
```

`tree_size` and `leaf_index` are not authenticated by a verified receipt, so
`position_authenticated` is `false`. Pass a signed tree head you verified
yourself with `--tree-head-root <hex> --tree-head-size <n>` and the receipt must
be for exactly that size and root (then it is `true`), or it fails at
`tree_head`.

On any failure it exits non-zero with `"valid": false` and an `"error"` (and, for
receipts, `receipt.error`).

## What it reads, and where

| Field            | Source                                                            |
|------------------|-------------------------------------------------------------------|
| signature        | COSE_Sign1 Sig_structure, `nil` external AAD                      |
| `content_type`   | protected header label **3**                                      |
| `kid`            | protected header label **4** (hex)                               |
| `iss`            | CWT_Claims (protected label **15**, RFC 9597) → claim **1**       |
| `sub`            | CWT_Claims → claim **2**                                          |
| `string_claims`  | every string-keyed/string-valued CWT claim, **verbatim**          |
| `receipt.root`   | clean-room RFC 6962 fold of leaf + inclusion proof                |
| receipt sig      | go-cose verifier over the receipt's Sig_structure with the reconstructed root|

The CWT_Claims map is read by re-decoding the **raw protected bstr** with
`fxamacker/cbor`, with defensive lookups across `int64`/`uint64`/`int` key
encodings — label **15** is the conformant value (NOT `13` / `kcwt`). The
receipt's `vds` (verifiable-data-structure) is read **only** from the
integrity-protected header (label 395); a `vds` placed in the unprotected header
is ignored, defeating that downgrade.

Before go-cose decodes a Signed Statement, its CBOR, and the CBOR inside its
protected header, is checked (`statement_encoding.go`): one item with no
trailing octets, no tag but the outer 18, no indefinite length, valid UTF-8,
integers, lengths and floats in their shortest form, and no map keys that the
Python package (with `cbor2` 6) treats as equal. It also enforces the three
statement limits the Python package enforces: no array or map nested more than
32 levels (a protected header value nests 31, an unprotected one 30), every
integer within -2^63 .. 2^63-1, and no array of more than 131072 elements or
map of more than 131072 pairs; see
[docs/verification-trust-model.md](../docs/verification-trust-model.md).
Map order is not checked.
Verdicts per case are in `../test-vectors/statement-encoding/`.

A receipt is read item by item, not through go-cose's `Sign1Message`, and its
raw octets, protected header and every inclusion-proof blob must first meet the
receipt encoding rule of agent-action-capsule's interop profile v1 §6.2.2
(`encoding.go`), which the Python package and the Rust crate apply too. A
header label the verifier does not read is ignored whatever its value, so long
as the receipt meets the rule.

## Standards status

The receipt structure follows **[RFC 9942](https://www.rfc-editor.org/rfc/rfc9942)**
(COSE Receipts, formerly `draft-ietf-cose-merkle-tree-proofs-18`) and
**[RFC 9943](https://www.rfc-editor.org/rfc/rfc9943)** (SCITT Architecture), both
published June 2026. The Merkle
primitives follow the published **RFC 9162 / RFC 6962**
(SHA-256); CWT Claims are at **label 15** (RFC 9597). ML-DSA COSE code points
referenced elsewhere are per the published **RFC 9964** (*ML-DSA for JOSE and
COSE*).

## Dependencies

- `github.com/veraison/go-cose` — statement COSE_Sign1 decode + signature verification
- `github.com/fxamacker/cbor/v2` — robust CBOR decode of the headers/proofs

## Receipt algorithms

A receipt's protected `alg` may be -8 (EdDSA) or -19 (Ed25519, RFC 9864); both are
verified with the same strict Ed25519 check. For an Ed25519 statement,
`--alg EdDSA` requires protected `alg` -8 and rejects -19.

## ML-DSA

`--alg ML-DSA-65` and `--alg ML-DSA-87` (COSE -49 and -50, RFC 9964) are verified
when the binary is built with Go 1.27 or later, which has the standard library's
`crypto/mldsa`. The key is a PEM SubjectPublicKeyInfo (`--pubkey`, `--log-pubkey`)
or an AKP public COSE_Key file (`--akp-key` for a statement, `--log-akp-key` for a
receipt's log). Built with an older Go release, the tool prints `valid: false`
with the error "ML-DSA not checked: ..." and exits with status 1 (the same code as an invalid signature; read the error
to tell them apart), without
reading the key file.
