# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- **Hosted viewer: a record page reports a match only for a capsule_id it
  computed.** A record holding a number the format does not allow is shown as
  invalid.
- **Hosted viewer: an input that can be read as more than one record is not
  loaded.**
- **Hosted viewer: the range certificate is checked against the capsule_id of
  the record inside an envelope.**
- **Notice for these record page fixes:** https://github.com/action-state-group/scitt-cose/security/advisories/GHSA-3jcq-h78w-x4j2

## [0.8.3] — 2026-12-29

The Python package is unchanged since 0.8.2; this release is the tag the hosted
viewer is deployed from.

### Changed

- **Hosted viewer: a record that declares a `digest_alg` has no valid signature
  here, and the page says so.** The page reads SHA-256 records, which declare
  none. It now carries agent-action-capsule 0.29.0 and checkpointed-local-log
  0.18.0 (capsule-evidence#1452).
- **Hosted viewer: what the page says with the new library.** A disclosed value
  committed in a form the page does not know is "not checked"; one that is not in
  the form its record names fails under that reason; an evaluation report
  disclosed as a salted pair keeps its label. A checkpoint in the earlier form of
  draft -01 is named so on the completeness row. The summary says that the effect
  of an errored record that states none is not known.

## [rust scitt-cose-receipt 0.3.0] — 2026-12-27

The crate's changes since 0.2.0; the entries under the Python releases below
have the detail. Depend on `scitt-cose-receipt = "0.3"`.

### Changed, breaking

- Ed25519 is verified strictly (#103): a non-canonical or small-order public
  key or `R`, and `S >= L`, are refused.
- The receipt is decoded under agent-action-capsule's receipt encoding rule
  (#106), so messages 0.2.0 read can now be refused, among them a payload that
  is CBOR `undefined` (#104). A receipt over 10,485,760 octets
  (`MAX_RECEIPT_OCTETS`) is refused.
- A receipt whose protected `crit` names a label other than `alg` (1), `crit` (2),
  CWT claims (15) or `vds` (395), `kid` included, fails at `structure`; 0.2.0 verified it.
- An `iat` that does not fit `i64` is reported as absent (`iat: None`,
  `witness_time_established: false`); 0.2.0 reported `i64::MIN` as established.
- The CLI takes exactly one of `--log-pubkey` and `--log-akp-key`, and exits
  with its usage when given both; 0.2.0 verified with the PEM key.
- `ReceiptResult` gains the public field `position_authenticated` (#110) and is
  not `#[non_exhaustive]`, so a struct literal or an exhaustive pattern must
  add it.
- The crate's `scitt-cose-rust-verify` binary adds `position_authenticated` to
  its JSON output.

### Added

- COSE alg -19 (Ed25519, RFC 9864) is accepted beside -8 (#190). The public
  witness at `witness.agentactioncapsule.org` has signed with -19 since
  2026-12-17, and 0.2.0 refuses those receipts.
- ML-DSA-65 and ML-DSA-87 receipts, with `verify_receipt_with_key` and
  `LogKey` (CLI `--log-akp-key`). They use a new dependency,
  `ml-dsa = "0.1.2"` or a later 0.1; upstream states it has had no independent audit.
- An optional trusted tree head: `verify_receipt_with_tree_head` and
  `TreeHead`, with the failed step `FailedAt::TreeHead` (#110).

### Changed

- CBOR is read with `ciborium` in place of `coset`, which refused header labels
  the crate does not read.

## [0.8.2] — 2026-12-26

### Fixed

- **`scitt_cose.cll` and the page's MMR checks can verify an `mmr-profile-01`
  log.** They computed the `cll-02` leaf only, so every proof from a log written
  with the positional leaf (the default for new checkpointed-local-log logs)
  failed with a plain `False`. The verify calls now take the leaf format
  (`leaf_format=` in Python, a last argument in `MMR.verifyInclusion` and
  `MMR.verifyRange`); with none named they check `cll-02` as before, and the
  result objects and the page's failure detail say which leaf was checked. The
  page's certificate check reads `completeness_certificate.leaf`, and its
  witness check reads the cadence chain's `cadence.leaf`.
- `verify_range_against_checkpoint` no longer sets `scope_note` ("present,
  unaltered, and bound to this checkpoint") when the proof fails.
- `verify_range_against_checkpoint` refuses a range proof whose size is not the
  checkpoint's: it verified against the root alone, so a checkpoint naming a
  smaller size passed.

## [0.8.1] — 2026-12-24

### Changed

- **Hosted viewer: a Bundle over an `mmr-profile-01` log verifies.** The page
  now pins agent-action-capsule 0.24.0 and checkpointed-local-log 0.12.0. It
  reads both leaf formats of an entry and fails an unknown one with
  `leaf_format_invalid`. Version 0.24.0 reports the signature of a history
  answer under `evidence-interop/0` to `/2` as `signature_unverified`
  (agent-action-capsule#1133); this page shows no history answers, so nothing
  it shows changes for them.

## [0.8.0] — 2026-12-23

### Fixed

- **Hosted viewer: Range membership reads a checkpoint in the CLL -04 form and
  the older signed form again.** The page pinned agent-action-capsule 0.21.0 and
  checkpointed-local-log 0.9.0, which failed such Bundles with
  `checkpoint_authentication_invalid`. It now pins 0.23.1 and 0.11.0.
- **Hosted viewer: a checkpoint in the CLL -04 form no longer fails as
  malformed.** `viewer/src/witness.js` read only the older CBOR-array
  commitment, so the "Signed checkpoint" row failed every checkpoint written by
  checkpointed-local-log Python 0.18.0, TypeScript 0.11.0, Go v0.10.0 or Rust
  0.12.0 and later. It now reads the concatenated peaks and the -04 consistency
  proof, still reads the older form, and accepts a checkpoint of an unchanged
  log, which carries no proof. A
  `leaf_count` claim no longer makes it "not a CLL checkpoint"; a `leaf_count`
  that does not match the log size fails.
- **Hosted viewer: an unknown leaf format fails beside an unsupported record.**
  A Bundle with a record format the page cannot read reported
  `leaf_format_invalid` as "not checked". It now fails. The pinned library does
  not report this finding yet; it takes effect with the release that does.

- **Hosted viewer: a current checkpoint no longer fails its subject check**
  (#213). `viewer/src/witness.js` required the CWT `sub` to be `<log id>#<size>`;
  CLL -02 and later make it the log id, so the page failed every checkpoint of
  `capsulectl` v0.1.22. It now accepts the log id, and still the older
  `<log id>#<size>` with the checkpoint's own size, as `capsulectl verify` does.
  It also refuses a log id outside the CLL identifier rule (1 to 191 characters
  of `A-Z a-z 0-9 . _ : / -`).

### Changed

- **The hosted page's in-browser statement check refuses an array or map past
  the element limit** (#202). A Signed Statement header with more than 131072
  array elements or map pairs, which the Python package and the Go verifier
  already refuse (#198), now fails in the browser too, before any element is
  read, so one statement gets one verdict in all three verifiers.
- **The hosted page's in-browser Ed25519 statement check refuses a header
  nested past 32 levels and an integer outside 64 signed bits** (#204). An
  Ed25519 Signed Statement with either, which the Python package and the Go
  verifier already refuse (#197), now fails in the browser too, so one statement
  gets one verdict in all three verifiers. An ML-DSA statement is still skipped
  by the browser check, as before.
- **Signed Statements: both verifiers enforce one nesting limit and one integer
  range** (#197). The Go verifier's COSE library refused a statement nested
  more than 32 levels and an integer outside 64 signed bits that the Python
  package verified, so one correctly signed statement got two verdicts. Both
  now refuse an array or map nested more than 32 levels (the header map and
  the outer array count: a protected header value nests 31 levels, an
  unprotected one 30) and an integer outside -2^63 .. 2^63-1. Python
  `verify_sign1`, `strict_decode` and `sign_sign1` therefore refuse statements
  they accepted before. The Go verifier also refuses some statements it
  accepted before: a header integer below -2^63 (for example -2^63-1), which
  go-cose decoded as a big integer. Receipts keep their own encoding rule. See
  `docs/verification-trust-model.md`; the vectors are in
  `test-vectors/statement-encoding/`, and the two entries for these limits leave
  `tests/fuzz/baseline.json`.
- **Signed Statements: both verifiers enforce one element-count limit**
  (#198). The Go verifier's COSE library refused an array of more than 131072
  elements or a map of more than 131072 pairs in a statement's header that the
  Python package verified, so one correctly signed statement got two verdicts.
  Both now refuse it, in the protected header, the unprotected header and
  anything nested in them. Python `verify_sign1`, `strict_decode` and
  `sign_sign1` therefore refuse statements they accepted before, and
  `attach_receipts` raises `CoseError` instead of emitting a Transparent
  Statement past the limit. The Go verifier is unchanged. Receipts keep their
  own encoding rule. See `docs/verification-trust-model.md`; the vectors are
  `array-*` and `map-*` in `test-vectors/statement-encoding/`.

## [0.7.0] — 2026-12-16

### Fixed

- **Hosted viewer: the witness check refuses a protected header that breaks the
  receipt encoding rule** (#192). `viewer/src/witness.js` read receipt and
  checkpoint protected headers through cborg's default Map decode, so a float
  `alg` of -8.0 read as the integer -8 and a repeated `alg` kept the last
  value. The headers now go through the receipt encoding rule first (no float,
  shortest forms, no repeated label), reusing `decodeReceiptItem` from the
  pinned `@action-state-group/agent-action-capsule` 0.21.0, as the Python,
  Rust and Go verifiers already refuse them. Only the key holder could sign
  such a header, so this closes a divergence, not a forgery.

### Changed

- **Receipts (Rust, Go, hosted viewer): accept COSE alg -19 (Ed25519, RFC 9864) beside -8**
  (#190). `scitt-cose-receipt` verifies a receipt whose protected `alg` is
  -19 exactly as it verifies one with -8: the same Ed25519 key type and raw
  signature, through the same strict check (small-order keys and
  signatures, non-canonical encodings and S >= L are refused). Receipts
  carrying -8 verify as before. The Go verifier (`scitt-cose-go-verify`) does
  the same for receipts, on both the RFC 9162 and CCF paths; `--alg` and
  statement verification stay at -8. The hosted viewer's witness check
  (`viewer/src/witness.js`, rebuilt into `viewer/dist/witness-check.js`) accepts
  -19 on a witness receipt too, through the same strict Ed25519 check; its
  checkpoint signature stays at -8. Producer Envelopes stay at -8.

- **Hosted pages: read the library's own computation-failure result** (#181).
  The pages pin `@action-state-group/agent-action-capsule` 0.21.0 and
  `@action-state-group/cll` 0.9.0 (the first declares the second as an exact
  peer), whose verification calls reject with `ComputationFailedError` when a
  digest could not be computed and nothing else proves the record invalid. A
  record the library proves invalid now reads invalid even when a digest also
  failed, instead of "not checked"; a digest that could not be computed still
  reads "not checked", never invalid. The digest-failure counter in
  `viewer/src/aac-crypto.js` now guards only the page's own proof and witness
  code. A runtime whose
  SubtleCrypto cannot be wrapped and whose digest rejects with
  `NotSupportedError` (no SHA-256) also reads "not checked", never invalid:
  0.21.0 reports it as a computation failure itself (agent-action-capsule
  https://github.com/action-state-group/agent-action-capsule/issues/975), so
  the page no longer renames that error (#188).

- **Hosted verify page: a part that was not checked no longer reads INVALID**
  (#183). The headline is INVALID only when a part failed, NOT CHECKED when
  nothing failed and a part was not checked (some pages that read INVALID now
  read NOT CHECKED), and ERROR when no part was verified or judged: an empty
  form, unreadable input, or a refused request such as a rate limit. In the API,
  `valid: false` alone does not mean a part failed: a part was not checked when
  `statement.signature_verified` is `null` or `receipt.not_checked` is set. A
  receipt submitted without a log key or leaf now carries
  `receipt.not_checked` naming the missing input; `valid` and `receipt.ok` stay
  `false`.

- **Breaking: Ed25519 is verified strictly** (#103), in the Python package, the
  Go verifier and the Rust crate (`scitt-cose-receipt` 0.3.0). A public key or `R` that is not a canonical encoding or is of
  small order, and `S >= L`, are refused. Before, a signature anyone can make
  without a private key verified under a small-order key. Honest signatures are
  unaffected.
- **Breaking: CBOR map keys** (#102). The Python package refuses a message with
  map keys that are distinct in CBOR and equal in Python (`1`, `true`, `1.0`),
  at any depth, and with a header label or CWT claim key that is not an integer
  or a text string; signing refuses such keys too. The Go verifier now refuses
  such CWT claim keys.
- **Hosted pages: Integrity passes only for what was compared** (#172). A
  disclosed value that differs from its committed digest fails the row on
  `/v/<id>` as it did on `/bundle`, marks its record, leaves it out of the
  summary and keeps the anchor banner from showing the anchored state. A
  disclosed value with no committed digest, and a Machine-Mandate file, which
  carries no `capsule_id`, now read "not checked" where the row passed.
- **Hosted pages: Ed25519 is verified strictly** (#169). The witness checks and
  the statement check now refuse what the Python, Rust and Go verifiers refuse,
  where the result depended on the browser. They no longer need Ed25519 in the
  browser.
- **Hosted pages: a signed statement must be about the record shown** (#174).
  The page compares `capsule_id`s, computed from the signed content and from
  the record shown. A statement that verifies but signed another record now
  fails Authenticity; where either id cannot be computed the row reads "not
  checked" and says why. Before, any verifying statement attached to a record
  was reported as that record's.
- **Hosted pages: a digest that fails reads "not checked"** (#175). When the
  browser's SHA-256 throws or rejects, the pages no longer show a true record as
  altered or invalid, a proof as not verifying, or a receipt as forged. Integrity,
  Producer signatures, Range membership, Cross-check and the witness checks read
  "not checked", and a record that could not be fully checked is not covered by a
  green Witness row. A record that is altered still fails when the digest works.
- **Docs: the trust model says what the pages check locally** (#176). The
  Authenticity section now says the capsule page verifies an Ed25519 signed
  statement in the browser and what a verifying signature does and does not
  establish, and no longer sends the reader to `POST /verify` for it.
- **Hosted `/verify` base64** (#141). `statement_b64` and `receipt_b64` take the
  standard or the URL-safe alphabet, with or without padding. Anything else,
  a mix of the two included, is now HTTP 400 naming the field, where it was
  decoded loosely and reported as a failed verification.

### Fixed

- **A failing platform SHA-256 is "could not compute", not an invalid receipt**
  (#182). `verify_receipt` caught every exception while it evaluated the
  inclusion proof and recorded "inclusion proof could not be evaluated", so a
  platform whose SHA-256 failed read as an invalid receipt, and on a CCF
  receipt the failure escaped as a raw exception. It now returns
  `failed_at == "hash"` with the new `ReceiptResult.hash_error` (a
  `HashComputationError`, the platform exception kept as its cause); `ok` is
  `False` and the receipt was not found invalid. `verify_receipt` still never
  raises, and a really invalid receipt keeps its own `failed_at` and error. A
  `leaf_entry_hex` that is not a string or not hex is reported as such on both
  receipt kinds. The hosted verifier reports a hash failure as `not_checked`,
  and `python -m scitt_cose.vectors` fails a vector whose receipt could not be
  computed, whatever verdict it expected.

- **Records of another format** (#168). `/v/<id>` and `/bundle` say a record
  whose `format_version` is not `"4"` was not checked, instead of reporting
  that its body does not match its `capsule_id`. A format `"4"` record that is
  invalid is reported as invalid, not as altered, and the Integrity row no
  longer passes when the browser cannot compute the digest.
- **Neutrality self-test** (#128). It no longer runs git against the repository
  named by an exported `GIT_DIR`.
- **Malformed record fields** (#171). A field of an unexpected type in one
  record no longer refuses the whole bundle or leaves `/v/<id>` without its
  check panel.
- **Enveloped records on `/bundle`** (#172). Integrity now checks a record
  carried in a Disclosure Envelope; it was skipped.

- **Anchor banner** (#161). On `/v/<id>` the banner is now judged on the loaded
  records that state the URL's `capsule_id`, whichever record is selected, and
  is judged again after a paste. With a body on the page it shows the anchored
  state only if such a record passes the integrity check.
- **`/bundle` load order** (#162). Only the newest accepted bundle writes the
  page: an earlier load that finishes late is discarded, the page changes in one
  step, and a download saves the bundle shown when it was clicked. A bundle with
  a `null` record is refused.
- **Spelling** (#165). The verification page says "unrecognised" throughout.
- **Null chain entry** (#166). A `/v/<id>` chain link that holds a `null` entry
  is refused with an error, instead of failing partway through drawing the page.
- **Unrecognised record** (#158). On `/v/<id>`, selecting a record the page
  does not recognise now says so and removes the digest graph, privilege log and
  regulatory context of the record selected before, instead of leaving them on
  screen. A late render no longer writes over another record, and the
  transparency-log rows of the regulatory context appear only for the URL's own
  record.
- **`/bundle` input** (#159). A bundle whose `records` is missing or is not a
  list is now refused with a load error, instead of showing text from the input
  as its record count.
- **Machine-Mandate files** (#156). `/v/<id>` and `/bundle` now recognise the
  three pinned AEP and EAR files only by the whole file, as the Python
  `is_machine_mandate` does, not by one or two of their fields. An edited copy is
  no longer recognised as one, and needs a `capsule_id` like any other record.
  Links the pages write now keep each number as the input spelled it, including
  integers JavaScript would round.
- **`/bundle` header** (#156). For an Evidence Bundle v2 it shows the record
  count, with any note of records without a verified producer signature, and no
  range or checkpoint number, instead of `range 0–-1 · checkpoint #?`.
- **`/bundle` Cross-check** (#155). It now compares the verification report the
  bundle carries only with what the page recomputes itself, each signed record's
  `capsule_id`, and counts only the records it compared. A record the report
  marks as failing is listed apart, and with nothing to compare the stage is
  skipped, not passed. It no longer calls that report the producer's.
- **Summary note** (#155). The line under "What these records say" is now in
  plain words.
- **Python ritual** (#155). `hosted_profiles.aac.evaluate_ritual` fails
  Integrity, naming the record, when a `capsule_id` is missing or not 64 hex,
  and `annotate_records` no longer marks that record "verifies" or raises on a
  non-string id.
- **Verification pages** (#152). On `/v/<id>`, every paste now redraws the check
  panel for the pasted record, and the Witness row uses the anchor's answer only
  for the URL's own record. On `/v/<id>` and `/bundle`, Integrity now fails,
  naming the record, when a record's `capsule_id` is missing or not 64 hex. The record list
  and the summary say it has no usable `capsule_id`, not that it fails to match.

### Changed

- **The verification pages count only records their producer signed**
  (action-state-group/agent-action-capsule#882). On `/bundle`, its offline copy
  and `/v/<id>`, a record with no producer signature, one that does not verify,
  or one the browser cannot check is named, marked "not verified evidence" and
  left out of the plain-language summary; a "Producer signatures" row says
  which. *Behaviour change:* the browser verifier moves to
  `@action-state-group/agent-action-capsule` 0.18.0 and `cll` 0.4.0, which
  verify a checkpoint signature, so "Range membership" can now read verified on
  `/bundle`, and only when graph closure, interval coverage and per-record
  membership all pass.

- **The Go statement verifier checks a statement's encoding** (#147).
  *Behaviour change:* even when the signature is valid, it now refuses a Signed
  Statement that carries a tag other than the outer 18, a non-shortest integer,
  length or float, or map keys the Python package (with `cbor2` 6) treats as
  equal. It already refused indefinite lengths, trailing octets, invalid UTF-8
  and some of those tags and keys. Signed vectors under
  `test-vectors/statement-encoding/` run against the Python and Go verifiers,
  and include cases where the two still differ.

## [0.6.0] — 2026-12-08

### Security

- **The strict decoder refuses CBOR tags before decoding
  ([GHSA-55vp-f5fx-gxpm](https://github.com/action-state-group/scitt-cose/security/advisories/GHSA-55vp-f5fx-gxpm)).**
  In the Python package up to 0.5.0, CBOR value-sharing tags (28, 29) in a small
  unsigned input made the decoder build values many times the input's size before
  any signature was checked. Upgrade. The strict decoder now refuses, before
  decoding, indefinite lengths, lengths the input cannot hold, and every CBOR tag
  except the outer COSE_Sign1 tag 18. The Go verifier and the Rust crate are not
  affected.
  *Behaviour change:* a message carrying any other tag, in the message or its
  protected header, is now rejected, and `sign_sign1` refuses to sign one. The
  payload stays opaque bytes and is not decoded.

### Added

- **ML-DSA (-49, -50) on the other verify paths: verified, or an explicit "not
  checked"** (#139). No path reports a pass for an ML-DSA signature it did not
  verify; where it is not verified it says "not checked". Fixtures signed by the
  Python package are under `tests/fixtures/mldsa/`, made by
  `scripts/generate_mldsa_receipt_fixtures.py`.
  - *Rust crate:* verifies ML-DSA-65 and ML-DSA-87 receipts with the RustCrypto
    `ml-dsa` crate 0.1.2 (upstream says it has never been independently audited),
    under a PEM SubjectPublicKeyInfo or an AKP public COSE_Key (`LogKey`,
    `verify_receipt_with_key`, CLI `--log-akp-key`). The key must be of the
    parameter set the receipt names; an AKP key is refused when its `alg` label
    differs, its `key_ops` do not allow verify, or it carries private material.
  - *Go verifier:* verifies `--statement` and `--receipt` (`--alg ML-DSA-65|ML-DSA-87`,
    `--akp-key`, `--log-akp-key`) with the standard library's `crypto/mldsa` when
    built with Go 1.27 or later. Built with an older Go release it prints
    "ML-DSA not checked: ..." and exits with status 1 (the same code as an invalid
    signature; read the error to tell them apart) before it reads the key
    file. The module's Go 1.21 floor is unchanged, and `go test ./...` now runs in
    CI, on a current Go and on 1.21.
  - *Hosted page, in the browser:* never verifies ML-DSA; a -49 or -50 statement
    reads "not checked" instead of a generic failure, and so does a bundle that
    holds one beside statements that verify. A real failure on another record
    still fails.
  - *Hosted API and bundle authenticity stage:* verify ML-DSA through
    `verify_sign1` when the server's `cryptography` backend supports it, and
    report "not checked" (the API keeps `valid` false) when it does not.
- **ML-DSA-65 (-49) and ML-DSA-87 (-50) sign and verify** (RFC 9964, #137).
  `sign_sign1(..., alg="ML-DSA-65")` and `alg="ML-DSA-87"` sign with an AKP key
  (`kty` 7) as PKCS#8 PEM or, through `signer=local_signer(...)`, as a COSE_Key
  map holding its seed; `verify_sign1` reads the algorithm from the protected
  header and takes the key as SPKI PEM (`public_key_pem=`) or a COSE_Key map
  (`cose_key=`). Only pure ML-DSA with the empty context verifies: a
  HashML-DSA signature or one made under a non-empty context fails
  verification, and a key of the other parameter set, an AKP key whose `alg`
  label differs from the message's, and a signature of the wrong length are
  refused. ML-DSA-44 (-48) is not supported. A Go test cross-checks the Python
  output.
- **Pluggable signer seam.** `sign_sign1(..., signer=...)` takes a callable
  `signer(sig_structure, alg)` that receives the RFC 9052 Section 4.4
  `Sig_structure` bytes and the algorithm name and returns the raw COSE
  signature, so a KMS or HSM can sign without this library holding the key.
  `local_signer(key)` is the in-process default (PEM or an AKP COSE_Key with
  its seed); `private_key_pem=` is unchanged and uses it. `verify_sign1` takes
  `cose_key=` (OKP Ed25519 or AKP) beside `public_key_pem=`.
- **Optional trusted tree head for receipt verification** (#110). Python
  `verify_receipt(..., trusted_tree_head=TreeHead(root_hex, tree_size))`, Rust
  `verify_receipt_with_tree_head`, Go `--tree-head-root` / `--tree-head-size`
  and hosted `/verify` `tree_head_root_hex` / `tree_head_size`. The proof must
  be for exactly that size and root, which sets `position_authenticated` to
  `true`; otherwise the receipt fails at `tree_head`. New vector
  `receipt-v1/position-size-edit`.
- **alg -19 (RFC 9864 fully-specified Ed25519) is accepted** for Signed
  Statements and Receipts, verified exactly as -8 on an Ed25519 key; `-8`
  is unchanged. `sign_sign1` and `build_receipt` take `alg="Ed25519"`, and
  the hosted verifier and its in-browser check accept both. Fixes the hosted
  `/verify` rejection of the IETF 127 hackathon objects (#108). The Go and
  Rust cross-verifiers still accept -8 only.

### Changed

- **`cryptography` 48.0 or later is required** (was 42.0): ML-DSA needs its
  `mldsa` module, and 48.0 is the first release tested here that signs and
  verifies ML-DSA with its standard wheel (47.0 raised `UnsupportedAlgorithm`
  in that test). A downstream pinning an older `cryptography` must upgrade.
- `sign_sign1` called with neither `private_key_pem` nor `signer` now raises
  `CoseError` instead of `TypeError`.
- **`verify_receipt` reports `tree_size` and `leaf_index` as unauthenticated**
  (#110). RFC 9942 carries them outside the signed bytes, so a verified receipt
  no longer implies them: the new `position_authenticated` field (Python
  `ReceiptResult`, Rust `ReceiptResult`, the Go and hosted verifiers' JSON) is
  `false` unless a trusted tree head is supplied, and the hosted page labels
  both rows "(unauthenticated)". See `docs/verification-trust-model.md`.
- **Receipt verification follows agent-action-capsule's receipt encoding
  rule** (#106). `verify_receipt` in Python, the Rust crate
  `scitt-cose-receipt` and the Go verifier check the COSE_Sign1, its
  protected header and every inclusion-proof blob on their raw octets under
  the rule of agent-action-capsule's interop profile v1 §6.2.2
  (agent-action-capsule#523): no trailing octet, definite lengths, shortest
  arguments, no repeated map key, integer or text map keys, valid UTF-8,
  integers from -2^63 to 2^64 - 1, no float, no simple value but `false`,
  `true` and `null`, no tag but the outer tag 18, and at most 16 levels of
  nesting. A receipt that breaks it is refused with `failed_at` of
  `structure`, whatever its signature, including one whose offending value
  sits under a header label the verifier does not read. Before, the three
  verifiers decided such receipts differently from each other and from
  agent-action-capsule: of checkpointed-local-log's 90 shared receipt
  vectors, Python decided 23 differently, Rust 36 and Go 35 (Rust and Go
  each also refused 2 or 3 receipts the rule accepts).
- A protected `crit` label must be an integer or a text string, so
  `crit: [true]` is no longer read as the `alg` label 1, and a protected
  header label of any other type is refused, so a `true` key no longer
  answers for `alg` (Python, for any COSE_Sign1). The Rust crate and the Go
  verifier now apply RFC 9052 §3.1 `crit` to receipts at all: an empty,
  absent, unknown or non-integer, non-text label is refused. All three check
  a receipt's `crit` before reading any proof, so a bad `crit` fails at
  `structure` with no diagnostic root. A `vds` of `true` is no longer read
  as 1 (Python).
- The Rust crate and the Go verifier refuse a receipt over 10,485,760
  octets, as Python already did. Go no longer reads an integer above 2^63 - 1
  as a wrapped negative one (an `alg` of 2^64 - 8 was read as EdDSA), and no
  longer refuses a receipt with an array or map of more than 131,072 items,
  fxamacker's default cap. The Rust crate reports no `iat` for a value
  beyond i64 instead of truncating it, and Python likewise reports no `iat`
  outside -2^63 to 2^63 - 1.
- **Rust crate `scitt-cose-receipt`** reads the receipt with `ciborium`
  instead of `coset`, which refused header labels the crate does not read (an
  integer `kid`, a content type of `"abc"`, `crit` naming CWT_Claims or
  `vds`); `coset` is no longer a dependency. The Go verifier likewise reads
  the receipt item by item instead of through go-cose's `Sign1Message`, and
  refuses a null `tree_size`, `leaf_index` or path in an inclusion proof,
  which it read as zero.
- New vector set `test-vectors/cll-receipt/`: a pinned copy of
  checkpointed-local-log's `receipt-vectors.json`, which all three
  verifiers now decide as pinned.

### Fixed

- **Rust crate `scitt-cose-receipt`**: a receipt whose payload is CBOR
  undefined (`0xf7`) is refused (#104). `coset` reads undefined as an absent
  payload, so the crate took such a receipt as detached and verified it;
  only null (`0xf6`) is detached, as the Python verifier already had it. The
  Go verifier already refused it with a decode error and now reports the
  same attached-payload error as Python and Rust. New `receipt-v1` vector
  `fail-undefined-payload`, the receipt of agent-action-capsule's shared
  strict vector `neg-witness-cll-undefined-payload`, pins this in all three
  runners.

## [rust scitt-cose-receipt 0.2.0] — 2026-10-21

### Changed

- **Rust crate: `scitt-cose-receipt` 0.2.0** (`rust/scitt-cose`). It carries
  the Rust side of 0.5.0: the shared failure shape (#91) and the
  `failed_at` field with its non-exhaustive `FailedAt` enum (#93). It is a
  breaking release for the crate, so it raises 0.1 to 0.2:
  - `ReceiptResult` gains the public field `failed_at` and is not
    `#[non_exhaustive]`, so code that builds it with a struct literal must
    set the new field (or use `..Default::default()`);
  - for an RFC 9162 receipt (vds=1), `root`, `tree_size` and `leaf_index`
    are now set, from the first proof, when every inclusion proof is
    well-formed but the signature step fails under each of them, reversing
    the 0.1.1 doc comment that promised them only when `ok` is true. The
    values are an unauthenticated diagnostic; treat a receipt as verified
    only when `ok` is true.

  The crate's `scitt-cose-rust-verify` binary prints `failed_at` in its JSON
  output, and an attached payload is now refused before any proof is read.
  Depend on `scitt-cose-receipt = "0.2"`.

## [0.5.0] — 2026-10-21

### Added

- **`verify_receipt` names the step a failure stopped at, in Python, Rust and
  Go (#93).** The new `failed_at` field is `"signature"` when a proof rebuilt
  a root for the leaf and the signature step failed, `"structure"` on any
  earlier failure, and `None`/omitted when `ok` is true. Read it, rather than
  whether `root` is set, to tell a malformed receipt from one signed by a key
  you do not hold; its values agree with that test on every receipt. The
  Rust crate adds a non-exhaustive `FailedAt` enum and a
  `ReceiptResult::failed_at` field (a new public field, covered by the
  crate's planned 0.2.0), and the Python, Rust and Go CLIs print
  `failed_at`. Existing fields and verdicts are unchanged. The new
  `test-vectors/receipt-v1/failed-at.json` pins the stage for every
  `receipt-v1` vector in all three runners. As with `returned`, Go reports
  no stage on `fail-es256-secp256k1-key`, whose key it cannot load.

### Changed

- **Rust crate (`scitt-cose-receipt`) and Go verifier: a failed receipt
  reports the same `root`, `tree_size` and `leaf_index` as the Python package
  (#91).** For an RFC 9162 receipt (vds=1), when every inclusion proof is
  well-formed but the signature step fails under each of them (a wrong key, an
  alg/key mismatch, an unsupported alg, a bad signature), all three verifiers
  now report the first proof that rebuilds a root, with `ok` still false. On
  any earlier failure they report nothing. Python has done this since 0.4.2;
  Rust 0.1.1 and Go left the fields empty, a side effect of #76. The values
  are an unauthenticated diagnostic, never a log root, size or position: read
  them only to tell a malformed receipt from one signed by a key you do not
  hold, and treat a receipt as verified only when `ok` is true. For the crate
  this reverses the 0.1.1 doc comment, which promised the fields only when
  `ok` is true, so its next release should be 0.2.0. The Rust verifier now
  refuses an attached payload before reading any proof, so that case still
  reports nothing. New `receipt-v1` vectors `fail-wrong-log-key`,
  `fail-unsupported-alg`, `fail-malformed-proof` and
  `fail-malformed-tail-proof` (a valid proof followed by a malformed one,
  which reports nothing) pin the shape in every implementation, through a new
  `returned` field in `expected.json`. For a CCF receipt (vds=2) with an
  unsupported alg, Go now also reports the rebuilt root with `ok` false, as
  Python does. Known gaps: a key Go cannot load at all
  (secp256k1) ends its run before any result exists, and Rust and Go reject a
  non-integer alg or (not processing `crit`) never fail on an unknown critical
  label, both of which Python counts as the signature step.

### Fixed

- **`scitt_cose.__version__` reports the installed release.** It is now read
  from the distribution metadata instead of a hard-coded string, which had
  left 0.4.1, 0.4.2 and 0.4.3 reporting `0.4.0`. Without installed metadata
  (a bare source tree) it is `0+unknown`.

## [0.4.3] — 2026-10-16

### Fixed

- **`verify_receipt` rejects a receipt with an attached payload** (#87). A
  Receipt's payload is the Merkle root, detached; the verifier rebuilds it from
  the leaf and the proof. An attached payload was verified as given, so a
  receipt whose log key signed any bytes, with any proof that rebuilt a root,
  verified for the leaf. It now fails with `receipt payload is attached`, even
  when the attached bytes equal the root. `build_receipt(detached=False)` now
  raises `CoseError`. The Go verifier, which replaced an attached payload with
  the rebuilt root, and the bundle page's witness check, which ignored it,
  reject it too; the Rust crate already did.
- **ES256 and ES384 signatures must be under a key on their curve** (#87).
  `verify_sign1`, and so `verify_receipt` and `parse_signed_statement`,
  accepted an ES256 signature under any EC key (secp256k1, for one) and an
  ES384 signature under a P-256 key. RFC 9053 §2.1 fixes the curve: ES256 needs
  P-256 and ES384 needs P-384. `sign_sign1` refuses the same mismatches, and
  `alg="ES384"` now signs with SHA-384 and a 96-byte signature (it produced a
  signature no verifier accepts). The Go verifier checks the curve too; the
  Rust crate already did.
- New `receipt-v1` negative vectors pin both rules in every implementation:
  `fail-attached-payload`, `fail-attached-payload-root`,
  `fail-es256-secp256k1-key`, `fail-es384-p256-key` and `fail-eddsa-p256-key`.
  The Go runner now reads `receipt-v1` as well.

## [rust scitt-cose-receipt 0.1.1] — 2026-10-15

### Added

- **Rust crate: the receipt verifier is published to crates.io as
  `scitt-cose-receipt` 0.1.1** (`rust/scitt-cose`). Depend on it by version
  instead of a git pin. The crate is versioned and released apart from the
  Python package. Against the `rust-scitt-cose-v0.1.0` tag
  (published, then yanked), 0.1.1:
  - withholds `iat` and the grade when the receipt's signature fails (#53);
  - checks the shape of every inclusion proof a receipt carries, rejecting
    the receipt when any proof has trailing CBOR or an impossible tree size,
    leaf index or path length, and accepts it when one proof rebuilds a root
    the signature verifies under (#76);
  - sets `root`, `tree_size` and `leaf_index` only when the receipt verifies,
    where 0.1.0 also set them on a signature failure, and words that failure
    `receipt signature did not verify for any inclusion proof: …` (#76).

  The `verify_receipt` signature and the `ReceiptResult` fields are unchanged.

## [0.4.2] — 2026-10-14

### Fixed

- `verify_receipt` again reports the inclusion proof's `root`, `tree_size` and
  `leaf_index` when the receipt's signature does not verify (`ok` stays
  `False`), as 0.4.0 and the CCF path do. 0.4.1 dropped them, so callers that
  tell a malformed receipt from one signed by a key they do not hold, such as
  checkpointed-local-log's and capsule-emit's unpinned-witness check, reported
  a well-formed stamp as invalid.

## [0.4.1] — 2026-10-14

### Fixed

- RFC 9162 receipt verification checks all structurally valid inclusion proofs
  against the signed root, so an unrelated first proof cannot hide a later
  proof for the requested leaf. Impossible tree/index/path shapes and trailing
  proof CBOR are rejected as malformed before candidate selection. Shared
  append-only vectors exercise both proof orders and a zero-size tree.

### Added

- **The bundle page checks witness evidence in the browser.** It verifies the
  bundle's signed checkpoint, each witness receipt under a key from a witness
  list the reader chooses (none, the published list shipped with the page, or
  their own file), an `x-cadence-witness/v0` chain to a witnessed checkpoint, and
  an earlier witnessed checkpoint the bundle's checkpoint extends ("witnessed
  in part"). It names the level it checked and says when it only found
  evidence present. The checker is `viewer/src/witness.js`, built on its own
  into `viewer/dist/witness-check.js` (it needs only `cborg`).
- `/bundle` now loads `mmr.js`, which its range-membership check already
  called.

## [0.4.0] — 2026-09-27

### Upgrade notes

- **Breaking (wire shape): `scitt_cose.cll.RangeProof`,
  `verify_range` and `verify_range_against_checkpoint` changed shape
  (#46).** `RangeProof` now carries `from_index`/`to_index`/`witness`
  instead of `inclusion_from`/`inclusion_to`, and the verify functions take
  `body_digests` (every record's digest in the range) instead of
  `from_digest`/`to_digest`. Range proofs produced in the old two-boundary
  shape do not verify under 0.4.0; regenerate them with a producer that emits
  the new shape.
- **Behaviour change: protected-header claims are surfaced only when the
  signature verifies (#53, #56).** `verify_receipt` now populates
  `ReceiptResult.iat`, `issuer`, `subject` and `protected_header_ext` (which
  carries the `-65537` grade, when present) only when `ok` is true. On a
  signature failure they stay `None`/`{}` and `errors` gains the finding
  "protected header claims withheld (iat/iss/sub/protected_header_ext):
  receipt signature did not verify". Callers that read `iat` or
  `protected_header_ext` from a failed result in 0.3.0 now get nothing
  there; check `ok` first. (`issuer`/`subject` are new in 0.4.0 and follow
  the same rule.) The Rust and Go
  verifiers apply the same rule.
- `DRAFT_COSE_MERKLE_TREE_PROOFS` now equals `"RFC 9942"` (an alias of the
  new `RFC_COSE_RECEIPTS`) instead of
  `"draft-ietf-cose-merkle-tree-proofs-18"`, and `DRAFT_TRACKING_NOTICE` no
  longer describes COSE Receipts as an Internet-Draft (#58). Code that
  compared against the old draft string needs updating.

### Added

- **`build_receipt(iss=, sub=, kid=)`** optional kwargs, and
  **`ReceiptResult.issuer` / `ReceiptResult.subject`** surfaced from the CWT
  claims map (claims 1 and 2), per RFC 9943 §6 (#49). Omitting all three
  reproduces the pre-existing wire shape byte-for-byte. `kid` continues to
  surface through `protected_header_ext`. The docstring states that `sub` is
  the registered statement's own subject, not the submitter.
- **`HDR_GRADE = -65537`** exported from `scitt_cose.receipt` as the single
  documented constant for the private-use witness-grade label (#49). The
  library still does not interpret the label's value.
- **`build_receipt(iat=, grade=)`** optional kwargs (#57): `iat` goes into the
  protected CWT claims map (label 15, claim 6), `grade` under `HDR_GRADE`.
  With both `None` the output is byte-identical to before; a test pins the
  header bytes to the frozen `synthetic-eddsa-iat-grade` vector.
- **`RFC_COSE_RECEIPTS = "RFC 9942"`** status constant, exported from
  `scitt_cose`; `SUBSTRATE_RFCS` now includes RFC 9942 (#58).
- **Rust receipt verifier (`rust/scitt-cose`, crate version 0.1.0)** (#50): an
  offline, receipt-only verifier (coset + ed25519-dalek/p256) for RFC 9162
  SHA-256 COSE receipts against a pinned key, EdDSA and ES256, surfacing
  `iat`/grade. Not published to crates.io by this release. New
  `test-vectors/receipt-v1/` set (a captured witness receipt, synthetic
  EdDSA/ES256 iat+grade and iat-only receipts, two tamper vectors);
  `tests/test_crosslang_rust.py` cross-checks the Rust binary against the
  Python library, required in CI via `SCITT_REQUIRE_RUST=1`.

### Changed

- **`RangeProof`/`verify_range`/`verify_range_against_checkpoint`
  (`scitt_cose.cll`) now bind every leaf in the claimed range, not just the
  two boundary leaves (#46).** `RangeProof` is a byte-identical port of
  `cll.checkpoint.index.RangeProof` (checkpointed-local-log, the reference):
  it carries `from_index`/`to_index`/`witness` instead of the old
  `inclusion_from`/`inclusion_to` pair of `InclusionProof`s, and
  `verify_range`/`verify_range_against_checkpoint` take `body_digests`
  (every record's own digest in the range) instead of `from_digest`/
  `to_digest`. **Breaking, wire-incompatible with the old shape**: the old
  two-boundary proof never touched any leaf strictly between the endpoints,
  so a deleted or replaced interior record verified anyway — this closes
  that gap. `scope_note`/`verify_range_against_checkpoint`'s docstring now
  read "records *from*–*to* are present, unaltered, and bound to checkpoint
  *C* — this does not show that no other records exist" in place of the old
  "N of N claimed records" phrasing.

- Standards status: SCITT Architecture (RFC 9943) and COSE Receipts
  (RFC 9942) are both described as published RFCs in `_status.py`, the CLI
  banner, module docstrings, README and CONTRIBUTING (#58). The wire shape
  (vds 395, vdp 396, RFC9162_SHA256 = 1) is unchanged from draft -18.

### Fixed

- **`verify_receipt` no longer exposes header claims from a receipt whose
  signature fails (#53).** Previously `iat`/`issuer`/`subject`/
  `protected_header_ext` were filled from the protected header before the
  signature check and left set on failure, so a receipt signed under a
  non-pinned key still exposed its grade alongside `ok=False`. The Rust
  verifier had the same defect and is fixed the same way, with the same
  "protected header claims withheld" finding. The frozen `receipt-v1`
  vectors now also run in the Python suite.
- **Go verifier (`scitt-cose-go-verify`): the statement path withholds
  header claims unless the signature verifies (#56).** `content_type`/`kid`/
  `iss`/`sub`/`string_claims` are left empty on failure, with the finding
  "protected header claims withheld (content_type/kid/iss/sub/string_claims):
  statement signature did not verify", matching Python
  `parse_signed_statement`.

### Hosted verifier (`hosted_profiles/`, `viewer/` — not part of the PyPI package)

- Bundle viewer: the "Completeness" ritual stage is renamed "Range
  membership" (#46). `MMR_JS` gains `verifyRange`, a byte-identical port of
  the reference `verify_range`; `BUNDLE_JS`'s `checkCompleteness` calls it
  with every record's own digest rather than checking only the first/last
  record's inclusion. Rendered copy, `docs/verification-trust-model.md` and
  `README.md` updated to match.
- The viewer verifies through the canonical agent-action-capsule TypeScript
  library, bundled as `viewer/dist/aac-crypto.js`, instead of inlined copies
  (#47). This fixes nested disclosed payloads false-mismatching (DE-3) and
  rendering empty, and format-4 chained capsule_id recompute. Bundle records
  render as a provenance tree. Capsule-id parity fixtures regenerated as
  format 4.
- The Witness ritual stage renders receipt grades in words when
  `receipt_grades` is supplied; an ungraded receipt renders "ungraded"
  (#48). Without grade data the output is unchanged.
- Hostname canonicalisation (#51): verify-site references moved to
  `verify.agentactioncapsule.org` across README, SECURITY, the demo and
  docs; `_referrer_domain()` now counts same-site navigation on
  `verify.agentactioncapsule.org` as same-origin (both hostnames kept in the
  allowlist).
- Standards status text on the verify site, boundary table fits a 375px
  viewport, and `witness.*` is linked (#58).
- `.gcloudignore` committed so a `--source .` deploy keeps `viewer/dist`
  (#55).

### Tests and CI

- `tests/test_mmr_js_parity.py`/`tests/test_cll.py` gain the full range
  vector set generated by `scripts/generate_mmr_range_vectors.py` (ported
  1:1 from checkpointed-local-log's own vectors): positive cases
  (single-leaf, three-leaf, first-leaf i.e. `from_seq=1`, cross-peak) and
  negative cases (replaced-interior-record, deleted-interior-record,
  sparse-selection-wrong-window, mismatched-checkpoint-root) — the exact
  bug class a two-boundary-inclusion proof could never catch (#46).
- Hostname lint (`.github/hostname_lint.py`, `hostname-lint` workflow) fails
  CI on a stale verify/witness hostname (#51).
- Internal-leak lint (`.github/leak_lint.py`, `leak-lint` workflow),
  fail-closed with an exact-text allowlist and a mutant-tested suite; the
  existing tree was cleaned to pass it (#52). Attribute-selector exemption
  and line-end handling synced (#54).
- CI builds, tests and clippy-lints the Rust crate and requires the Rust
  cross-language check (#50).

## [0.3.0] — 2026-09-08

### Added

- **`ReceiptResult.iat`** (`int | None`) — surfaces the `iat` (issued-at)
  integer from the protected header's CWT claims map (COSE label 15, CWT
  claim 6 per RFC 8392 §3.1.6) when present; `None` when absent. Read-only;
  no interpretation is applied by this library.

- **`ReceiptResult.protected_header_ext`** (`dict`) — exposes every protected-
  header label that is not actively processed by this verifier (alg/1, crit/2,
  vds/395, CWT_Claims/15) as a plain `{label: decoded_value}` map. This gives
  any caller transparent access to profile-specific or private-use labels
  (e.g. negative label numbers) that were integrity-protected by the receipt
  signature, without the neutral library ascribing meaning to any specific label.
  An empty dict when no unrecognized labels are present.

- Exported constants `HDR_CWT_CLAIMS` (15) and `CWT_CLAIM_IAT` (6) from
  `scitt_cose.receipt`.

- `HDR_CWT_CLAIMS` (15) added to `_RECEIPT_UNDERSTOOD` so receipts that mark
  it critical are accepted by the verifier (RFC 9052 §3.1 compliance).

### Changed

- Version bumped `0.2.2 → 0.3.0` (minor bump: additive API surface).

### Compatibility

- Fully backward-compatible. Existing call sites receive two additional fields
  (`iat=None`, `protected_header_ext={}`) when verifying receipts that carry no
  CWT claims or unrecognized protected labels. The byte-for-byte verification
  logic and `ok/root/tree_size/leaf_index/errors` semantics are unchanged.

- This library carries **no** vocabulary for private-use labels or application
  profiles. Surfacing `-65537` or any other private label in
  `protected_header_ext` is generic pass-through; the neutral library never
  names or interprets such labels.

## [0.2.2] — prior releases

See git history for earlier changes.
