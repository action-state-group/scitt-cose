<!-- SPDX-License-Identifier: Apache-2.0 -->
# Verification trust model

What the hosted viewer (`/v/<capsule_id>`, `/bundle`) checks, what it needs a
network for, what it doesn't, and exactly what a server ever learns about a
record you open. This is the differentiator against a self-attested operator
log: read it, don't take it on faith.

For the wrapper this page describes (stateless `POST /verify`, the
verifier-vs-Transparency-Service boundary), see
[`hosted-verifier-design.md`](hosted-verifier-design.md) — a design doc that
predates this viewer and is kept as a historical record, not updated here.
This page describes the shipped viewer as it runs today.

## The one-sentence version

**The record never leaves your browser, in either mode.** It rides in the
URL fragment — the part after `#` — which browsers never send over HTTP.
The server that serves the viewer's HTML/JS never sees the bytes you're
verifying.

## Why the fragment matters

A URL's fragment is stripped before the browser makes any HTTP request; it
exists only in the tab. `capsule bundle` and the capsule permalink both
encode the record as base64url **after** the `#`, so:

- Loading `https://verify.agentactioncapsule.org/bundle#<payload>` sends the
  server a request for `/bundle` — nothing after `#` is transmitted.
- Pasting JSON into the "paste bundle JSON" / "paste capsule JSON" box on
  either page does the same: it's parsed and re-encoded into the fragment
  client-side, never POSTed.
- Every check the viewer *does* run in the browser — digest recompute, chain
  linkage, Merkle inclusion/consistency, disclosure recompute — runs in
  JavaScript in your tab, against the bytes already in your tab.

You can confirm this yourself: open dev tools → Network, load a permalink,
and watch — the fragment never appears in a request.

## What a receipt's `ok: true` proves

A receipt that verifies (`ok: true`) proves one thing: the statement is included in the log's Merkle tree under a root the log signed. RFC 9942 carries `tree_size` and `leaf_index` outside the signed bytes. More than one size and position can rebuild the same root from the same path, so on their own these values are not authenticated. The result reports them with `position_authenticated: false`.

To authenticate them, verify the log's signed tree head yourself and pass its `(root, tree_size)` as the trusted tree head. Verification then requires the receipt's proof to be for exactly that size and to rebuild exactly that root. If it does, `position_authenticated` is `true`. If not, the receipt fails at `tree_head`. A head for a later, larger tree does not authenticate an earlier receipt. That needs a consistency proof, which this library does not check.

This library has no checkpoint format of its own, so it cannot verify a signed tree head for you. A CCF (vds=2) receipt carries no size or index in the result and does not support a tree head: supplying one fails closed.

## Signed Statement decoding limits

A Signed Statement is decoded under three limits, the ones the Go verifier's COSE library (go-cose 1.3.0 over fxamacker/cbor 2.9.2) enforces. The Python package and the Go verifier both enforce them identically. A statement past either limit is refused before its signature is checked.

- **Nesting: 32 levels.** No array or map is nested more than 32 levels deep. The count starts again for the whole message and for the protected header item, and it includes the containers themselves: the outer tag 18 does not count, the outer array and a header map do. So a protected header value can nest 31 levels (the header map is level 1) and an unprotected header value 30 (the outer array is level 1, the unprotected map level 2). The payload is an opaque byte string and is not walked.
- **Integers: 64 signed bits.** Every integer in the message and in the protected header, whether a label, a value or a nested item, lies in -2^63 .. 2^63-1.
- **Element count: 131072.** No array holds more than 131072 elements and no map more than 131072 pairs. Each array and each map is counted by itself, wherever it sits: in the protected header, in the unprotected header, or nested inside either. The declared count is what is checked, so a statement is refused for it without reading the elements. The payload is opaque and is not walked. `attach_receipts` refuses an append that would take the receipt array, or the unprotected map, past the limit, so the library never emits a statement its own verifier refuses for this limit.

Test vectors on both sides of each limit are in `test-vectors/statement-encoding/` (`nested-31`, `nested-32`, `outer-unprotected-nested-30`, `outer-unprotected-nested-31`, `int-max`, `int-min`, `int-past-max`, `int-past-min`, `label-past-min`, `outer-unprotected-int-past-max`, and `array-131072-*`, `array-131073-*`, `map-131072-*`, `map-131073-*`, each in a protected and an unprotected variant). Receipts keep their own encoding rule (16 levels, integers up to 2^64-1).

## What's checkable with zero network

Both viewer pages run a "ritual" of independent stages, named and rendered
as pass/fail/skip, never blended into one verdict:

- **Capsule page** (`/v/<capsule_id>`): **Integrity · Sequence · Authenticity
  · Witness**
- **Bundle page** (`/bundle`): **Integrity · Sequence · Range membership ·
  Cross-check**

**Integrity, Sequence, Range membership and Cross-check are pure computation**
over the bytes already in the fragment — digest recompute against
`capsule_id`, chain-parent linkage, disclosure recompute, Merkle
range-proof math. None of it calls out anywhere, so it runs identically:

- **Offline, from disk.** `GET /bundle/offline-shell` (linked from the
  "Download self-contained copy" button on `/bundle`) returns the same DOM
  and the same JS, inlined instead of `<script src>`, with the bundle
  fragment embedded in place of a request. Save it, open it with `file://`,
  disconnect from the network entirely — Integrity, Sequence, Range membership
  and Cross-check all still run and render.
- **From the CLI.** capsule-ledger's `permalink --check` runs the same
  computation locally without a browser at all, with no network.

**Authenticity (the COSE signature) is checked in your tab, and it never
shows a green pass.** When the capsule page is given a signed statement (a
`signed_statement` with the statement bytes and a public key), it verifies an
Ed25519 COSE_Sign1 signature locally, in JavaScript, with no network call and
no server involved. The signature covers the protected header and the payload,
not the unprotected header. The page then asks whether the signed payload is
the record shown: where the content type says the payload is a capsule id, or
the record's JSON, it compares that id with the record's own. A statement
signed over another content type reads "not checked". The stage reads
**skip**, never pass, and it names what it did not establish:

- *What a verifying signature establishes:* the protected header and payload
  match a signature made with the supplied key, and (where the payload names
  the record shown) that the statement is about that record. Because the key
  travels with the statement, this does not show that the statement was not
  replaced as a whole.
- *What it does not establish:* who signed. The key is supplied alongside the
  statement (`pubkey_pem` in the `signed_statement`), not bound to it, so a
  verifying signature says the holder of that key signed, not who the holder
  is. A key bound to an identity (a registry, a DID, a
  certificate chain) is not checked here.
- *What it does not check:* ML-DSA (`-49`, `-50`) signatures. The browser has
  no ML-DSA, so such a statement reads "not checked". With no statement
  provided, the stage also reads "not checked". So does a verifying statement
  the page cannot tie to the record: a content type it does not read, a
  repeated JSON key, or an id it cannot compute.
- *What fails the stage:* a signature that does not verify, a payload that
  names another record, and any algorithm other than Ed25519 or ML-DSA (ES256,
  for example): a valid statement signed with another algorithm reads "failed",
  not "not checked".

To verify outside a browser, use `scitt_cose.statement.parse_signed_statement`
(`pip install scitt-cose`). The landing page's `POST /verify` is a separate
tool that sends bytes to this server; the capsule page does not need it for an
Ed25519 statement.

**Witness needs a network by definition** — it is a claim about a log
someone else keeps, not a property of the bytes in your hand. The capsule
page's Witness stage calls `GET /anchor-status/<capsule_id>` and, if that
succeeds, shows the server's answer: whether the id was found in the log, and
whether the server verified its RFC 9162 inclusion proof against the witness's
published key. An entry that is found with a proof that did not verify reads as
not verified. The browser does not re-run that proof on this page: the receipt
check is the server's, which is why this stage needs a network. (The bundle page checks a bundle's own signed checkpoint and receipts
in the browser, under a witness list you choose.) If the witness is unreachable, the stage renders **skipped,
not failed** — everything else keeps its independently-computed verdict, and
the finding says "reconnect any time to complete it," not "fails."
capsule-body integrity is checked first and gates this stage: a `capsule_id`
that doesn't recompute from its own fragment body is never shown a green
witnessed banner no matter what the log says about that id, because the id
being logged proves nothing about a body that's since been altered.

**The bundle page checks its witness evidence itself, with zero network**
(the "Signed checkpoint · Witness" section). A bundle carries the receipts it
has, so nothing needs fetching:

- **Signed checkpoint.** The bundle's checkpoint is a COSE_Sign1 (EdDSA);
  the page verifies its signature under the key the checkpoint names, and
  that the bundle's JSON copy of the log id, size and root matches the
  signed values. That shows which key signed it, not that the key is
  trusted.
- **Receipts, under a key the reader chose.** An RFC 9162 receipt is
  verified only under a key from a witness list the reader picks: none (the
  default), the published list shipped with the page (a dated copy of a
  public directory, named on the page), or a file of their own. A key the
  bundle supplies is never used. With no list, or no entry for that witness,
  the receipt is reported as present, not checked — never as a pass.
- **A chain to a witnessed checkpoint** (`extensions["x-cadence-witness/v0"]`;
  bundles written earlier carry it as `cadence-witness/v0` or `x-deal-cadence-v0`).
  The checkpoint is a salted leaf of a 16-level tree whose root is an entry
  of a cadence log; the page checks the leaf, the path, the entry's MMR
  inclusion in the cadence checkpoint, that the cadence checkpoint is signed
  by the same key, and that checkpoint's receipts.
- **In part.** When the witnessed checkpoint is an earlier one of the same
  log, the page verifies it (same key, smaller size) and the MMR consistency
  proof that the bundle's checkpoint extends it, and says how many entries
  the witness covers.

The page then names the level it checked — witnessed, witnessed in part,
signed only — or says it found receipts present but did not check them.
Rekor and SCRAPI receipts are reported as present, not checked.

## What a server *does* learn — stated, not buried

Two residuals, both narrower than "the record":

1. **Which `capsule_id` was viewed, and when.** The capsule page's URL path
   is `/v/<capsule_id>`, and its Witness stage calls
   `GET /anchor-status/<capsule_id>` — both send the 64-hex id (a digest, not
   the record) to the server, which can log that *this id* was checked *at
   this time*. The bundle page's Integrity/Sequence/Range membership/Cross-check
   stages send nothing; they never learn which capsules were in a bundle you
   opened there. The hosted instance additionally counts anonymous view/
   referrer totals (`/instrumentation-policy` states exactly what — a count
   and a referrer domain, never content).
2. **Trusting served JS, in hosted mode.** Loading `/v/<id>` or `/bundle`
   means your browser executes JavaScript this server sent you moments ago —
   the same trust you extend to any web page. The offline shell removes this
   once downloaded: save it, diff it against a copy you trust or against this
   repo's source, and every later open is verified against bytes you already
   inspected, not bytes fetched fresh.

Neither residual is the record itself. The payload, its digests, its chain,
and its disclosures are computed and rendered entirely client-side in both
modes; only a content-addressed id — never the content — crosses the wire,
and only for the one stage (Witness) that is inherently about a second
party's log.

## Compare: this vs. a self-attested operator log

A log an operator keeps and shows you on request asks you to trust that
operator for every property at once — that they logged it, logged it
correctly, and didn't edit it after the fact. This viewer instead makes each
property independently checkable, by anyone, without asking you to trust the
page serving the check:

| Property | How you check it here | Network required |
|---|---|---|
| Integrity (body matches its id) | recompute the digest in your own tab | no |
| Sequence (chain has no gaps) | walk `chain.parent_capsule_id` locally | no |
| Range membership (bundle page) | Merkle range-proof + digest recompute locally -- proves the claimed records are present and unaltered, not that no others exist | no |
| Cross-check (bundle page) | compare the verification report the bundle carries (no signature covers it) with your own `capsule_id` recompute, for signed records it marks ok; skipped when none can be compared | no |
| Authenticity (COSE signature) | Ed25519 signed statement checked in your tab: the signature matches the key supplied with it; never green, because it does not show who signed; ML-DSA not checked in the browser | no |
| Witness (a third party saw it) | RFC 9162 inclusion proof against the witness's published key | yes — and skips honestly when absent |

If you don't trust this server to serve you correct JS even once, download
the offline shell, verify it, and never load `/v/` or `/bundle` live again for
Integrity, Sequence, Range membership or Cross-check — the CLI's `permalink
--check` runs the same computation without a browser in the loop at all.
