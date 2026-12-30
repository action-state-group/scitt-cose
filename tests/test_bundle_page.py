# SPDX-License-Identifier: Apache-2.0
"""The bundle-open page — the recipient-side viewer for capsule-ledger's
``capsule bundle`` export.

Acceptance cases (see the task brief):
1. Privilege log: withheld fields render as a provable commitment (digest),
   never as if the field silently doesn't exist.
2. Completeness certificate: absent -> honest "skip", never a fabricated
   pass; present+genuine -> "pass"; present+corrupted -> "fail" (mutant test).
3. Every record's own structural integrity is checked independently of the
   ``verification`` report the bundle carries (cross-check).
4. Both delivery modes (hosted route, offline self-contained file) render
   from the exact same ``BUNDLE_JS``/``MMR_JS`` — checked by asserting the
   offline shell inlines the identical script bodies the hosted routes serve.
5. Ported AAC helpers (``isH64``/``sh``/``safe``/``KNOWN_TYPES``/``parseAac``/
   ``findChainGaps``/``annotateRecords``) are byte-for-byte
   identical to their originals in ``CAPSULE_JS`` — a pinned drift guard, not
   an inspection-time claim.
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import tempfile
import threading
from http.server import HTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from test_cll import LEAF_ENTRIES, LEAF_VECTORS
from test_unsigned_records import _capsule_id

from hosted_profiles import hosted
from hosted_profiles.hosted import (
    AAC_CRYPTO_JS,
    BUNDLE_JS,
    CAPSULE_JS,
    MMR_JS,
    REPO_URL,
    WITNESS_CHECK_JS,
    WITNESS_LIST_JS,
    make_asgi_app,
    make_handler,
    render_bundle_page,
)

HERE = Path(__file__).parent
HARNESS = HERE / "js_harness_bundle.mjs"

pytestmark_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


# ---------------------------------------------------------------------------
# Drift guard: ported AAC helpers stay byte-identical to CAPSULE_JS
# ---------------------------------------------------------------------------


def _slice_between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i) + len(end)
    return src[i:j]


def _line_from(src: str, start: str) -> str:
    i = src.index(start)
    j = src.index("\n", i)
    return src[i:j]


def test_bundle_js_shared_helpers_match_capsule_js():
    for name, start in (("isH64", "function isH64("), ("sh", "function sh("), ("safe", "function safe(")):
        assert _line_from(CAPSULE_JS, start) == _line_from(BUNDLE_JS, start), name

    assert _slice_between(CAPSULE_JS, "var KNOWN_TYPES={", "};") == _slice_between(
        BUNDLE_JS, "var KNOWN_TYPES={", "};"
    )

    parse_aac_end = "return{nodes:nodes,edges:edges,privlog:privlog,unk:unk,isB:isB};\n}"
    assert _slice_between(CAPSULE_JS, "function parseAac(data){", parse_aac_end) == _slice_between(
        BUNDLE_JS, "function parseAac(data){", parse_aac_end
    )

    chain_end = 'return{note:cites?"cites an altered record":"verifies",isAltered:false,citesAltered:cites};\n  });\n}'
    assert _slice_between(CAPSULE_JS, "function findChainGaps(capsules){", chain_end) == _slice_between(
        BUNDLE_JS, "function findChainGaps(capsules){", chain_end
    )

    # capsule_id/JCS parity is no longer an inline-source comparison: both
    # controllers call the one built canonical-library asset.  The Node
    # harness exercises that asset directly in test_capsule_id_recompute.py.

    # disclosed-payload rendering (canonicalPayloadText/payloadPreview/payloadCellHtml) —
    # same drift-guard: the bytes hashed and the bytes shown must come from one helper,
    # identical in both files, never two independently-maintained copies.
    # describeBundle — the plain-language summary makes user-facing claims about
    # what records say; two independently-maintained copies would let the capsule
    # and bundle surfaces describe the same bundle differently.
    describe_end = 'meta:"plain-language summary of the fields carried; it adds no check of its own"};\n}'
    assert _slice_between(CAPSULE_JS, "function describeBundle(capsules,partial){", describe_end) == _slice_between(
        BUNDLE_JS, "function describeBundle(capsules,partial){", describe_end
    )

    payload_end = '</div></div></details>";\n}'
    assert _slice_between(CAPSULE_JS, "/* ---------- disclosed-payload rendering", payload_end) == _slice_between(
        BUNDLE_JS, "/* ---------- disclosed-payload rendering", payload_end
    )


# ---------------------------------------------------------------------------
# render_bundle_page: routes, CSP, offline self-containment
# ---------------------------------------------------------------------------


def test_hosted_bundle_page_is_csp_safe():
    import re

    html = render_bundle_page()
    assert '<script src="/static/aac-crypto.js">' in html
    assert '<script src="/static/bundle.js">' in html
    # the witness check runs on its own scripts, before bundle.js uses them
    for name in ("mmr.js", "witness-check.js", "witness-list.js"):
        assert html.index(f'<script src="/static/{name}">') < html.index('<script src="/static/bundle.js">'), name
    assert not re.search(r"<script[^>]*>[^<]", html)  # no inline script bodies
    assert "<link" not in html
    assert "@import" not in html
    hrefs = re.findall(r'href="([^"]*)"', html)
    external = {h for h in hrefs if h.startswith("http")}
    allowed = {
        REPO_URL,
        "https://agentactioncapsule.org",
        "https://agentactioncapsule.org/docs/",
        "https://witness.agentactioncapsule.org",
        f"{REPO_URL}/blob/main/docs/verification-trust-model.md",
        f"{REPO_URL}/security/advisories/GHSA-3jcq-h78w-x4j2",
    }
    assert not (external - allowed), external - allowed


def test_bundle_page_links_trust_model_doc_in_both_modes():
    """A stranger with a bundle permalink has no reason to find our GitHub —
    the trust model must be reachable from the page itself, hosted or offline."""
    assert "docs/verification-trust-model.md" in render_bundle_page()
    assert "docs/verification-trust-model.md" in render_bundle_page(offline=True)


def test_offline_bundle_shell_is_self_contained_and_reusable_template():
    html = render_bundle_page(offline=True)
    assert "<script src=" not in html  # nothing external — fully inlined
    assert AAC_CRYPTO_JS in html
    assert BUNDLE_JS in html
    assert MMR_JS in html
    assert WITNESS_CHECK_JS in html
    assert WITNESS_LIST_JS in html
    # 3 occurrences: 1 embed point (first in document order) + 2 internal
    # BUNDLE_JS references (the sentinel check + the download button's own
    # replace() call) -- BUNDLE_JS itself only ever replaces the first
    # (single-argument String.replace semantics), so a future embedder
    # (this viewer's own download button, or capsule-ledger's planned
    # --with-viewer flag) can safely do the same single substitution.
    assert html.count("@@BUNDLE_FRAGMENT@@") == 3
    fragment = "eyJoZWxsbyI6MX0"
    spliced = html.replace("@@BUNDLE_FRAGMENT@@", fragment, 1)
    assert spliced.count(fragment) == 1
    assert spliced.count("@@BUNDLE_FRAGMENT@@") == 2  # BUNDLE_JS's own internal literals untouched


def test_hosted_and_offline_pages_share_identical_dom_ids():
    """Both delivery modes must render the same page — checked by requiring
    every data/id hook the offline page's JS looks for is present in the
    hosted page's DOM (and vice versa isn't needed since both bodies come
    from the same ``_bundle_page_body`` helper)."""
    hosted = render_bundle_page()
    offline = render_bundle_page(offline=True)
    for hook in ("bundleSummary", "permalinkText", "downloadBtn", "copyLinkBtn",
                 "completenessMount", "ritualMount", "recordsTableContent",
                 "privlogSection", "privlogContent", "bundleJson", "loadBtn", "emptyState",
                 "witnessMount", "witnessListNone", "witnessListPublished", "witnessListOwn",
                 "witnessListFile", "publishedListSource"):
        assert f'id="{hook}"' in hosted, hook
        assert f'id="{hook}"' in offline, hook


def _get(url: str):
    with urlopen(Request(url), timeout=10) as resp:
        return resp.headers.get("Content-Type", ""), resp.read()


def test_stdlib_routes_wired():
    httpd = HTTPServer(("127.0.0.1", 0), make_handler())
    host, port = httpd.server_address
    try:
        for path, needle in (
            ("/bundle", "Ledger bundle verifier"),
            ("/bundle/offline-shell", "Ledger bundle verifier"),
            ("/static/mmr.js", "verifyInclusion"),
            ("/static/bundle.js", "checkCompleteness"),
            ("/static/witness-check.js", "checkWitnessEvidence"),
            ("/static/witness-list.js", "PUBLISHED_WITNESS_LIST"),
        ):
            t = threading.Thread(target=httpd.handle_request)
            t.start()
            ctype, body = _get(f"http://{host}:{port}{path}")
            t.join(timeout=10)
            assert needle in body.decode()
    finally:
        httpd.server_close()


def _drive_asgi(app, path):
    import asyncio

    async def run():
        scope = {"type": "http", "method": "GET", "path": path, "root_path": "", "headers": []}
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        await app(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return start["status"], body

    return asyncio.run(run())


def test_asgi_routes_wired():
    app = make_asgi_app()
    status, body = _drive_asgi(app, "/bundle")
    assert status == 200 and "Ledger bundle verifier" in body.decode()
    status, body = _drive_asgi(app, "/bundle/offline-shell")
    assert status == 200 and "@@BUNDLE_FRAGMENT@@" in body.decode()
    status, body = _drive_asgi(app, "/static/mmr.js")
    assert status == 200 and "verifyInclusion" in body.decode()
    status, body = _drive_asgi(app, "/static/bundle.js")
    assert status == 200 and "checkCompleteness" in body.decode()
    status, body = _drive_asgi(app, "/static/witness-check.js")
    assert status == 200 and "checkWitnessEvidence" in body.decode()
    status, body = _drive_asgi(app, "/static/witness-list.js")
    assert status == 200 and "PUBLISHED_WITNESS_LIST" in body.decode()


def test_bundle_route_matches_capsule_ledger_default_permalink_base():
    """capsule-ledger's capsule_ledger/cli/bundle_cmd.py hardcodes
    DEFAULT_VERIFY_BASE_URL = "https://verify.agentactioncapsule.org/bundle" --
    confirm the path this module serves at is exactly "/bundle", no trailing
    segment, so that permalink resolves here unmodified."""
    app = make_asgi_app()
    status, _ = _drive_asgi(app, "/bundle")
    assert status == 200


# ---------------------------------------------------------------------------
# Node-level behavioral tests: privilege log, completeness cert, cross-check
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def js_paths():
    mmr_f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
    mmr_f.write(MMR_JS)
    mmr_f.close()
    bundle_f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
    bundle_f.write(BUNDLE_JS)
    bundle_f.close()
    yield Path(mmr_f.name), Path(bundle_f.name)
    Path(mmr_f.name).unlink(missing_ok=True)
    Path(bundle_f.name).unlink(missing_ok=True)


def _run_js(js_paths, op: dict):
    mmr_path, bundle_path = js_paths
    result = subprocess.run(
        ["node", str(HARNESS), str(mmr_path), str(bundle_path)],
        input=json.dumps(op),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_an_unsupported_record_does_not_hide_an_unknown_leaf_format(js_paths):
    """The pinned library's finding stands beside a record this page cannot read."""
    bundle = json.loads(json.dumps(next(c for c in LEAF_FORMATS if c["name"] == "neg-leaf-unknown")["bundle"]))
    bundle["records"][0]["format_version"] = "99"
    result = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": bundle})
    assert result["status"] == "fail", result
    assert "leaf_format_invalid" in result["detail"], result


def test_an_unsupported_record_alone_is_not_checked(js_paths):
    failed = {"status": "fail", "findings": ["record_unsupported"]}
    result = _run_js(js_paths, {
        "fn": "checkCompleteness",
        "bundle": {"bundle_kind": "evidence-bundle/v2",
                   "records": [{"format_version": "99", "capsule_id": "a" * 64}]},
        "verified": {"graphClosure": failed, "intervalCoverage": failed, "perRecordMembership": failed},
    })
    assert result["status"] == "skip", result


CAPSULE_A = {
    "capsule_id": "a" * 64,
    "chain": {},
    "model_attestation": {"compute_attestation": {
        "subject_digest": "b" * 64,
        "agent_input_digest": "c" * 64,  # withheld: no agent_input payload alongside
    }},
}


def _jcs_digest(value: object) -> str:
    """Digest the whole JSON value exactly as the canonical browser library."""
    import hashlib

    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


@pytestmark_node
def test_withheld_field_renders_as_provable_commitment_never_absent(js_paths):
    """A withheld field must show up in the privilege log as a WITHHELD
    commitment (digest present) -- never simply missing from the log."""
    g = _run_js(js_paths, {"fn": "parseAac", "data": CAPSULE_A})
    ai_rows = [e for e in g["privlog"] if e["type"] == "agent_input"]
    assert len(ai_rows) == 1
    assert ai_rows[0]["withheld"] is True
    assert ai_rows[0]["digest"] == "c" * 64  # the commitment survives even though withheld


@pytestmark_node
def test_revealed_field_recomputes_and_matches(js_paths):

    payload = "hello agent input"
    digest = _jcs_digest(payload)
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    envelope = {"capsule": cap, "disclosures": {"agent_input": payload}}
    g = _run_js(js_paths, {"fn": "parseAac", "data": envelope})
    ai_rows = [e for e in g["privlog"] if e["type"] == "agent_input"]
    assert ai_rows[0]["withheld"] is False
    assert ai_rows[0]["_revPayload"] == payload


@pytestmark_node
def test_verify_capsule_digests_confirms_a_genuine_match(js_paths):

    payload = "hello agent input"
    digest = _jcs_digest(payload)
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": payload}})
    ai_rows = [e for e in g["privlog"] if e["type"] == "agent_input"]
    assert ai_rows[0]["matchOk"] is True


@pytestmark_node
def test_verify_capsule_digests_catches_a_genuine_mismatch(js_paths):
    """The bug this locks in: an earlier version only ever computed the
    revealed-payload digest inside the DOM-rendering path, *after* the
    ritual/cross-check verdicts had already been decided from privlog
    entries whose matchOk was still unconditionally null -- so a real
    mismatch could never flip either verdict. verifyCapsuleDigests is the
    single, awaited source of truth both now read."""
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = "c" * 64
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": "not the preimage"}})
    ai_rows = [e for e in g["privlog"] if e["type"] == "agent_input"]
    assert ai_rows[0]["matchOk"] is False


@pytestmark_node
def test_completeness_skip_when_certificate_absent(js_paths):
    bundle = {"records": [CAPSULE_A], "checkpoint": {"tree_size": 1}}
    got = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": bundle})
    assert got["status"] == "skip"
    assert "no range membership certificate" in got["detail"]


def _range_case_bundle(case: dict) -> dict:
    """Build a bundle whose records/completeness_certificate match one
    ``range_cases`` entry from ``range-vectors.json`` exactly -- records in
    seq order, each ``capsule_id`` the body digest ``verify_range`` binds."""
    records = [{"capsule_id": d, "chain": {}} for d in case["body_digests"]]
    return {
        "records": records,
        "checkpoint": {"tree_size": case["size"]},
        "completeness_certificate": {
            "v": 1,
            "range_proof": {
                "from_seq": case["from_seq"], "to_seq": case["to_seq"], "size": case["size"],
                "from_index": case["proof"]["from_index"], "to_index": case["proof"]["to_index"],
                "witness": case["proof"]["witness"],
            },
            "range_root": case["root"],
            "checkpoint_size": case["size"],
            "checkpoint_root": case["root"],
            "consistency_proof": None,
        },
    }


@pytestmark_node
def test_completeness_pass_with_genuine_certificate(js_paths):
    vectors = json.loads((HERE.parent / "test-vectors" / "mmr" / "range-vectors.json").read_text())
    case = next(c for c in vectors["range_cases"] if c["name"] == "three-leaf")
    bundle = _range_case_bundle(case)
    got = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": bundle})
    assert got["status"] == "pass", got
    assert "records 3–5" in got["detail"]
    assert "are in the log by capsule_id, bound to checkpoint" in got["detail"]
    assert "unaltered" not in got["detail"]
    assert "this row alone does not show that no other records exist" in got["detail"]


@pytestmark_node
@pytest.mark.parametrize("written", sorted(LEAF_VECTORS))
@pytest.mark.parametrize("named", [None, "cll-02", "mmr-profile-01", "other"])
def test_the_page_port_verifies_only_the_named_leaf_format(tmp_path, written, named):
    module = tmp_path / "mmr.js"
    module.write_text(MMR_JS)
    v = LEAF_VECTORS[written]
    leaf = {} if named is None else {"leaf_format": named}
    hexes = [e.hex() for e in LEAF_ENTRIES]
    ops = [
        {"fn": "verifyInclusion", "size": 4, "leaf_index": 1, "body_digest": hexes[1], "proof": v["inclusion"]},
        {"fn": "verifyRange", "from_seq": 1, "to_seq": 3, "body_digests": hexes, "proof": v["range"]},
    ]
    for op in ops:
        done = subprocess.run(
            ["node", str(HERE / "js_harness_mmr.mjs"), str(module)],
            input=json.dumps({**op, **leaf, "root": v["root"]}),
            capture_output=True, text=True, timeout=30,
        )
        assert done.returncode == 0, done.stderr
        assert json.loads(done.stdout) is ((named or "cll-02") == written), op["fn"]


def _leaf_bundle(written: str, **certificate) -> dict:
    """A certificate-mode Bundle over the three-entry log written with ``written``."""
    v = LEAF_VECTORS[written]
    bundle = _range_case_bundle({
        "body_digests": [e.hex() for e in LEAF_ENTRIES], "size": 4, "from_seq": 1, "to_seq": 3,
        "proof": v["range"], "root": v["root"],
    })
    bundle["completeness_certificate"].update(certificate)
    return bundle


@pytestmark_node
@pytest.mark.parametrize("written, certificate, status, says", [
    ("cll-02", {}, "pass", "are in the log"),
    ("cll-02", {"leaf": "cll-02"}, "pass", "are in the log"),
    ("mmr-profile-01", {"leaf": "mmr-profile-01"}, "pass", "are in the log"),
    ("mmr-profile-01", {}, "fail", "checked the cll-02 leaf, as the certificate names none"),
    ("mmr-profile-01", {"leaf": "cll-02"}, "fail", "checked the cll-02 leaf)"),
    ("cll-02", {"leaf": "mmr-profile-01"}, "fail", "checked the mmr-profile-01 leaf)"),
    ("cll-02", {"leaf": "other"}, "fail", "leaf_format_invalid"),
    ("cll-02", {"leaf": None}, "fail", "leaf_format_invalid"),
])
def test_completeness_checks_the_leaf_the_certificate_names(js_paths, written, certificate, status, says):
    got = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": _leaf_bundle(written, **certificate)})
    assert got["status"] == status, got
    assert says in got["detail"], got


@pytestmark_node
def test_completeness_fails_on_corrupted_certificate_byte(js_paths):
    vectors = json.loads((HERE.parent / "test-vectors" / "mmr" / "range-vectors.json").read_text())
    case = json.loads(json.dumps(next(c for c in vectors["range_cases"] if c["name"] == "three-leaf")))
    b = bytearray(bytes.fromhex(case["proof"]["witness"][0]))
    b[0] ^= 0xFF
    case["proof"]["witness"][0] = b.hex()
    bundle = _range_case_bundle(case)
    got = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": bundle})
    assert got["status"] == "fail", got


@pytestmark_node
def test_completeness_fails_on_replaced_interior_record(js_paths):
    """The bug this proof shape closes: a record strictly between the two
    endpoints is swapped for a different digest. The old two-boundary proof
    never looked at this leaf and would have verified anyway."""
    vectors = json.loads((HERE.parent / "test-vectors" / "mmr" / "range-vectors.json").read_text())
    negative = next(
        c for c in vectors["negative_range_cases"] if c["label"] == "replaced-interior-record"
    )
    case = {
        "from_seq": negative["from_seq"], "to_seq": negative["to_seq"], "size": negative["size"],
        "root": negative["root"], "body_digests": negative["body_digests"], "proof": negative["proof"],
    }
    bundle = _range_case_bundle(case)
    got = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": bundle})
    assert got["status"] == "fail", got


SIGNED = json.loads((HERE / "fixtures" / "witness" / "v2-bundle.json").read_text())["records"][0]
# The producer signature covers the body, not the stated id, so swapping the id
# leaves a signed record whose recomputed capsule_id differs.
SWAPPED = {**SIGNED, "capsule_id": "d" * 64}


def _cross_check(js_paths, records, report, **extra):
    bundle = {"verification": report, **extra}
    return _run_js(js_paths, {"fn": "crossCheckSelfReport", "bundle": bundle, "records": records})


def _report(record, ok):
    return {record["capsule_id"]: {"ok": ok, "findings": []}}


@pytestmark_node
def test_cross_check_fails_when_a_record_reported_ok_does_not_match_its_id(js_paths):
    got = _cross_check(js_paths, [SWAPPED], _report(SWAPPED, True))
    assert got["status"] == "fail"
    assert got["detail"].startswith("the report carried in this bundle marks 1 record ok")
    assert "producer" not in got["detail"]


@pytestmark_node
def test_cross_check_passes_and_counts_only_what_it_compared(js_paths):
    report = {**_report(SIGNED, True), "e" * 64: {"ok": True}, "f" * 64: {"note": "metadata only"}}
    got = _cross_check(js_paths, [SIGNED], report)
    assert got == {
        "status": "pass",
        "detail": "the report carried in this bundle marks 1 record ok, and this page's "
        "recomputed capsule_id matches",
    }


@pytestmark_node
def test_cross_check_words_a_plural_match_per_record(js_paths):
    got = _cross_check(js_paths, [SIGNED, SIGNED], _report(SIGNED, True))
    assert got["detail"].endswith("marks 2 records ok, and this page's recomputed capsule_id matches for each of them")


@pytestmark_node
def test_cross_check_does_not_compare_a_record_reported_failing(js_paths):
    # e.g. the report found a missing parent, which this page does not recompute
    got = _cross_check(js_paths, [SIGNED], _report(SIGNED, False))
    assert got["status"] == "skip"
    assert "1 record as failing" in got["detail"] and "not compared" in got["detail"]


@pytestmark_node
def test_cross_check_a_failing_report_entry_does_not_hide_a_match(js_paths):
    report = {**_report(SIGNED, True), **_report(SWAPPED, False)}
    got = _cross_check(js_paths, [SIGNED, SWAPPED], report)
    assert got["status"] == "pass"
    assert "marks 1 record ok" in got["detail"] and "1 record as failing" in got["detail"]


@pytestmark_node
def test_cross_check_a_failure_still_names_the_records_reported_failing(js_paths):
    report = {**_report(SWAPPED, True), **_report(SIGNED, False)}
    got = _cross_check(js_paths, [SWAPPED, SIGNED], report)
    assert got["status"] == "fail"
    assert "marks 1 record ok that" in got["detail"] and "1 record as failing" in got["detail"]


@pytestmark_node
def test_cross_check_compares_the_digest_not_the_class_1_verdict(js_paths):
    cid = SIGNED["capsule_id"]
    got = _run_js(js_paths, {
        "fn": "crossCheckSelfReport", "bundle": {"verification": _report(SIGNED, True)}, "records": [SIGNED],
        "integrity": [{"ok": False, "stated": cid, "recomputed": cid}], "grades": ["signed"],
    })
    assert got["status"] == "pass"


@pytestmark_node
def test_cross_check_leaves_a_bad_disclosure_to_integrity(js_paths):
    got = _cross_check(
        js_paths, [SIGNED], _report(SIGNED, True),
        disclosures={SIGNED["capsule_id"]: {"agent_input": "not the preimage"}},
    )
    assert got["status"] == "pass"


@pytestmark_node
@pytest.mark.parametrize("record, report", [
    (CAPSULE_A, _report(CAPSULE_A, True)),  # unsigned
    (SIGNED, {"e" * 64: {"ok": True}}),  # orphan key
    (SIGNED, {SIGNED["capsule_id"]: {"ok": "yes"}}),  # no boolean verdict
])
def test_cross_check_skips_when_nothing_could_be_compared(js_paths, record, report):
    got = _cross_check(js_paths, [record], report)
    assert got["status"] == "skip"
    assert got["detail"].startswith("no signed record here could be compared")


@pytestmark_node
def test_cross_check_skips_when_no_report_present(js_paths):
    got = _run_js(js_paths, {"fn": "crossCheckSelfReport", "bundle": {}, "records": [SIGNED]})
    assert got == {"status": "skip", "detail": "this bundle carries no verification report to compare"}


@pytest.mark.parametrize("page_js", [BUNDLE_JS, CAPSULE_JS])
def test_summary_note_is_in_plain_words(page_js):
    assert "ritual did not check" not in page_js
    assert "meta:\"plain-language summary of the fields carried; it adds no check of its own\"" in page_js


def _genuine(**compute_attestation):
    """A record whose body matches its capsule_id, committing the given digests."""
    record = {k: v for k, v in SIGNED.items() if k not in ("signature", "key_id")}
    record["model_attestation"] = {"compute_attestation": compute_attestation}
    record["capsule_id"] = _capsule_id(record)
    return record


@pytestmark_node
def test_ritual_integrity_stage_fails_on_a_genuine_digest_mismatch(js_paths):
    """End-to-end mutant test at the ritual layer (not just the digest-verify
    unit): a real mismatch must flip the Integrity stage to fail and produce
    a finding naming the field — the ritual banner a recipient actually reads."""
    tampered = _genuine(agent_input_digest="c" * 64)
    completeness = {"status": "skip", "detail": "n/a"}
    cross_check = {"status": "pass", "detail": "n/a"}
    disclosures = {tampered["capsule_id"]: {"agent_input": "not the preimage"}}
    got = _run_js(js_paths, {
        "fn": "evaluateBundleRitual", "records": [tampered],
        "completeness": completeness, "crossCheck": cross_check, "disclosures": disclosures,
    })
    integrity = next(s for s in got["stages"] if s["name"] == "Integrity")
    assert integrity["status"] == "fail"
    assert got["finding"] is not None
    assert "agent input" in got["finding"]["text"]


@pytestmark_node
def test_ritual_integrity_stage_passes_on_genuine_records(js_paths):
    completeness = {"status": "skip", "detail": "n/a"}
    cross_check = {"status": "pass", "detail": "n/a"}
    got = _run_js(js_paths, {
        "fn": "evaluateBundleRitual", "records": [SIGNED],
        "completeness": completeness, "crossCheck": cross_check,
    })
    integrity = next(s for s in got["stages"] if s["name"] == "Integrity")
    assert integrity["status"] == "pass"
    assert got["finding"] is None


@pytestmark_node
def test_disclosure_envelope_wrapper_never_changes_capsule_id(js_paths):
    """Disclosure Envelope acceptance: capsule_id is identical across
    withheld/match/mismatch — a disclosure never touches the anchored bytes."""

    payload = "hello agent input"
    digest = _jcs_digest(payload)
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest

    withheld = _run_js(js_paths, {"fn": "parseAac", "data": cap})
    matching = _run_js(js_paths, {"fn": "parseAac", "data": {"capsule": cap, "disclosures": {"agent_input": payload}}})
    mismatching = _run_js(js_paths, {"fn": "parseAac", "data": {"capsule": cap, "disclosures": {"agent_input": "not the preimage"}}})

    for g in (withheld, matching, mismatching):
        cap_node = next(n for n in g["nodes"] if n["type"] == "capsule")
        assert cap_node["digest"] == cap["capsule_id"]

    w = next(e for e in withheld["privlog"] if e["type"] == "agent_input")
    m = next(e for e in matching["privlog"] if e["type"] == "agent_input")
    assert w["withheld"] is True
    assert m["withheld"] is False and m["_revPayload"] == payload

    mismatch_verified = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": "not the preimage"}})
    mm_entry = next(e for e in mismatch_verified["privlog"] if e["type"] == "agent_input")
    assert mm_entry["matchOk"] is False


# ---------------------------------------------------------------------------
# Disclosed-payload rendering in the
# privilege log — render the payload only on a genuine match, never on a
# mismatch or a withheld row, with the committed/recomputed digests shown
# alongside it and the same canonicalization used for the hash.
# ---------------------------------------------------------------------------


@pytestmark_node
def test_payload_cell_renders_on_genuine_match(js_paths):

    payload = {"b": 2, "a": 1}
    digest = _jcs_digest(payload)
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": payload}})
    entry = next(e for e in g["privlog"] if e["type"] == "agent_input")
    assert entry["matchOk"] is True

    html = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": entry, "recomputedDigest": entry["_recomputedDigest"]})
    assert "<details" in html
    # The payload cell renders the canonical JCS bytes (compact, sorted keys) —
    # the exact preimage the committed digest is computed over — via
    # canonicalPayloadText, not a re-pretty-printed copy. This is the
    # nested-safe form the DE-3 fix routed through (a spaced pretty-print used a
    # replacer array that dropped nested keys).
    assert '{"a":1,"b":2}' in html  # canonical JCS, sorted keys, no spaces
    assert f"committed <code>{digest}</code>" in html
    assert f"recomputed <code>{entry['_recomputedDigest']}</code>" in html
    assert "truncated" not in html


@pytestmark_node
def test_payload_cell_renders_text_not_json_for_string_payload(js_paths):

    payload = "hello agent input"
    digest = _jcs_digest(payload)
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": payload}})
    entry = next(e for e in g["privlog"] if e["type"] == "agent_input")
    html = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": entry, "recomputedDigest": entry["_recomputedDigest"]})
    assert "<pre>hello agent input</pre>" in html


@pytestmark_node
def test_payload_cell_renders_nothing_on_mismatch(js_paths):
    """A REVEALED · MISMATCH row must never render the unverified payload —
    an unverified payload next to a green digest is exactly the confusion
    the privilege log exists to prevent."""
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = "c" * 64
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": "not the preimage"}})
    entry = next(e for e in g["privlog"] if e["type"] == "agent_input")
    assert entry["matchOk"] is False

    html = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": entry, "recomputedDigest": entry.get("_recomputedDigest")})
    assert html == ""


@pytestmark_node
def test_payload_cell_renders_nothing_when_withheld(js_paths):
    g = _run_js(js_paths, {"fn": "parseAac", "data": CAPSULE_A})
    entry = next(e for e in g["privlog"] if e["type"] == "agent_input")
    assert entry["withheld"] is True
    html = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": entry, "recomputedDigest": None})
    assert html == ""


@pytestmark_node
def test_bundle_privlog_renders_payload_per_record(js_paths):
    """Bundle path: one record with a genuine match, one withheld — each
    record's row must reflect its own reveal state independently."""

    payload = "record zero payload"
    digest = _jcs_digest(payload)
    rec0 = json.loads(json.dumps(CAPSULE_A))
    rec0["capsule_id"] = "1" * 64
    rec0["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    rec1 = json.loads(json.dumps(CAPSULE_A))
    rec1["capsule_id"] = "2" * 64

    rows = _run_js(js_paths, {
        "fn": "buildBundlePrivlog", "records": [rec0, rec1],
        "disclosures": {rec0["capsule_id"]: {"agent_input": payload}},
    })
    r0 = next(r for r in rows if r["record_index"] == 0 and r["entry"]["type"] == "agent_input")
    r1 = next(r for r in rows if r["record_index"] == 1 and r["entry"]["type"] == "agent_input")
    assert r0["entry"]["matchOk"] is True
    assert r1["entry"]["withheld"] is True

    html0 = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": r0["entry"], "recomputedDigest": r0["entry"]["_recomputedDigest"]})
    html1 = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": r1["entry"], "recomputedDigest": None})
    assert "record zero payload" in html0
    assert html1 == ""


@pytestmark_node
def test_oversized_payload_truncates_with_note(js_paths):
    import hashlib

    payload = {"blob": "x" * 20000}  # pretty-printed JSON exceeds PAYLOAD_TRUNCATE_BYTES (8192)
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canon.encode()).hexdigest()
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": payload}})
    entry = next(e for e in g["privlog"] if e["type"] == "agent_input")
    assert entry["matchOk"] is True

    html = _run_js(js_paths, {"fn": "payloadCellHtml", "entry": entry, "recomputedDigest": entry["_recomputedDigest"]})
    assert "truncated for display, full payload is in the URL fragment" in html
    assert "pl-payload-truncated" in html
    # the full 20000-char blob must not appear verbatim -- it was actually cut
    assert "x" * 20000 not in html


@pytestmark_node
def test_canonicalization_shared_with_digest_path(js_paths):
    """The exact bytes canonicalPayloadText produces for display must be the
    exact bytes verifyCapsuleDigests hashed -- one helper, not two rules that
    could silently diverge. The nested object below is the regression guard: a
    `JSON.stringify(p, Object.keys(p).sort())` key-allow-list replacer (the bug
    the JCS helper replaced) renders every nested object as `{}`, so it would not
    equal the full JCS bytes and this assertion would fail."""
    import hashlib

    payload = {"z": [3, 2, 1], "a": "first", "per_axis": {"policy": {"pass": True, "note": "kept"}}}
    canon_from_js = _run_js(js_paths, {"fn": "canonicalPayloadText", "payload": payload})
    assert canon_from_js == json.dumps(payload, sort_keys=True, separators=(",", ":"))
    # the nested keys must survive canonicalization, not collapse to {}
    assert '"policy":{"note":"kept","pass":true}' in canon_from_js

    digest = hashlib.sha256(canon_from_js.encode()).hexdigest()
    cap = json.loads(json.dumps(CAPSULE_A))
    cap["model_attestation"]["compute_attestation"]["agent_input_digest"] = digest
    g = _run_js(js_paths, {"fn": "verifyCapsuleDigests", "data": cap, "disclosures": {"agent_input": payload}})
    entry = next(e for e in g["privlog"] if e["type"] == "agent_input")
    assert entry["matchOk"] is True
    assert entry["_recomputedDigest"] == digest


# ---------------------------------------------------------------------------
# A dropped file: a bundle (.json) or a report page (.html) embedding one as
# `window.__BUNDLE__ = <JSON>;</script>`, read and checked in the browser.
# ---------------------------------------------------------------------------

OFFLINE_PASS = HERE.parent / "test-vectors" / "tamper-states" / "offline_pass" / "bundle.json"


def _report_page(bundle: dict) -> str:
    """A self-contained report page as a producer's emitter writes it: the
    bundle's JSON with <, > and & escaped for a script element, then the
    verifier runtime after it."""
    text = json.dumps(bundle, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    for ch, esc in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026")):
        text = text.replace(ch, esc)
    return (
        "<!DOCTYPE html>\n<html><head><title>Deal report</title></head><body>\n"
        '<div id="app"></div>\n'
        "<script>window.__BUNDLE__ = " + text + ";</script>\n"
        "<script>/* verifier runtime */ function renderEvidenceGraph(){}</script>\n"
        '<script>renderEvidenceGraph(window.__BUNDLE__, document.getElementById("app"));</script>\n'
        "</body></html>\n"
    )


def _js_error(js_paths, op: dict) -> str:
    mmr_path, bundle_path = js_paths
    result = subprocess.run(
        ["node", str(HARNESS), str(mmr_path), str(bundle_path)],
        input=json.dumps(op), capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0, "expected the dropped file to be refused"
    return result.stderr


@pytestmark_node
def test_dropped_bundle_json_is_read(js_paths):
    bundle = json.loads(OFFLINE_PASS.read_text(encoding="utf-8"))
    assert _run_js(js_paths, {"fn": "extractDroppedBundle", "text": json.dumps(bundle)}) == bundle
    # A byte-order mark and surrounding whitespace are tolerated.
    assert _run_js(js_paths, {"fn": "extractDroppedBundle", "text": "﻿\n " + json.dumps(bundle) + "\n"}) == bundle


@pytestmark_node
def test_dropped_report_page_yields_its_embedded_bundle(js_paths):
    """The bundle is read out of a report page, including text that the
    emitter escaped (<, >, &), and checks exactly as the bundle itself does."""
    bundle = json.loads(OFFLINE_PASS.read_text(encoding="utf-8"))
    bundle["note"] = "a <b> & c > d"
    page = _report_page(bundle)
    assert "<b>" not in page.split("window.__BUNDLE__ = ")[1].split(";</script>")[0]
    assert _run_js(js_paths, {"fn": "extractDroppedBundle", "text": page}) == bundle
    del bundle["note"]
    direct = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": bundle})
    dropped = _run_js(js_paths, {"fn": "extractThenCheckCompleteness", "text": _report_page(bundle)})
    assert dropped == direct


@pytestmark_node
@pytest.mark.parametrize(
    "text, message",
    [
        ("<html><body>no bundle here</body></html>", "has no Evidence Bundle in it"),
        ("<script>window.__BUNDLE__ = {\"a\":1}", "embedded bundle is cut off"),
        ("[1, 2, 3]", "has no Evidence Bundle in it"),
        ("{\"truncated\": ", "JSON"),
        ("<script>window.__BUNDLE__ = [1];</script>", "is not a JSON object"),
    ],
)
def test_dropped_file_without_a_bundle_is_refused(js_paths, text, message):
    assert message in _js_error(js_paths, {"fn": "extractDroppedBundle", "text": text})


@pytestmark_node
def test_dropped_file_over_16_mib_is_refused(js_paths):
    big = "{" + " " * (16 * 1024 * 1024) + "}"
    assert "larger than 16 MiB" in _js_error(js_paths, {"fn": "extractDroppedBundle", "text": big})


def test_bundle_page_takes_a_dropped_file_and_a_handover():
    """The bundle page reads a dropped or chosen file with FileReader, and
    first looks for a file the landing page handed over in sessionStorage."""
    assert "new FileReader()" in BUNDLE_JS
    assert 'sessionStorage.getItem(DROPPED_KEY)' in BUNDLE_JS
    assert 'sessionStorage.removeItem(DROPPED_KEY)' in BUNDLE_JS
    for mode in (False, True):
        page = hosted.render_bundle_page(offline=mode)
        assert 'id="bundleDrop"' in page and 'id="bundleFile"' in page
        assert "never uploaded" in page


def test_landing_page_drop_hands_over_and_never_uploads():
    """The landing page's drop zone hands the file to the bundle verifier in
    sessionStorage and navigates to /bundle: the file is never POSTed."""
    landing = hosted.render_landing_page()
    assert 'id="rootBundleDrop"' in landing and 'id="rootBundleFile"' in landing
    assert "it is never uploaded" in landing
    js = hosted.VERIFY_JS
    block = js[js.index("function handOver(file)"):js.index("})();", js.index("function handOver(file)"))]
    assert 'sessionStorage.setItem(DROPPED_KEY' in block
    assert 'location.assign("/bundle")' in block
    assert "fetch(" not in block and "XMLHttpRequest" not in block
    assert '"aac.droppedFile"' in js and '"aac.droppedFile"' in BUNDLE_JS, "both pages use the same key"


# ---------------------------------------------------------------------------
# The page's own script set: range membership runs through the mmr.js the
# page loads (checkpoint verdicts: tests/test_unsigned_records.py)
# ---------------------------------------------------------------------------

PAGE_HARNESS = HERE / "js_harness_page.mjs"


def _page_scripts(tmp_path, drop=None):
    """The offline page's inline scripts, in page order, as files (``drop``:
    leave out the one containing that text)."""
    import re

    html = render_bundle_page(offline=True)
    bodies = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
    paths = []
    for i, body in enumerate(bodies):
        if drop and drop in body:
            continue
        p = tmp_path / f"script{i}.js"
        p.write_text(body)
        paths.append(str(p))
    listing = tmp_path / "scripts.json"
    listing.write_text(json.dumps(paths))
    return listing


def _run_page(listing, op):
    result = subprocess.run(
        ["node", str(PAGE_HARNESS), str(listing)],
        input=json.dumps(op), capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytestmark_node
def test_range_membership_runs_through_the_pages_own_mmr_js(tmp_path):
    vectors = json.loads((HERE.parent / "test-vectors" / "mmr" / "range-vectors.json").read_text())
    bundle = _range_case_bundle(next(c for c in vectors["range_cases"] if c["name"] == "three-leaf"))
    got = _run_page(_page_scripts(tmp_path), {"fn": "checkCompleteness", "bundle": bundle})
    assert got["status"] == "pass", got
    # without mmr.js the same check cannot run: it was the page's own copy
    without = _run_page(_page_scripts(tmp_path, drop="var MMR = (function(){"), {"fn": "checkCompleteness", "bundle": bundle})
    assert without["status"] == "fail" and "MMR is not defined" in without["detail"], without


def test_no_inlined_script_closes_early():
    """The offline copy inlines every script; a literal close tag inside one
    ends that script there, and the page breaks."""
    import re

    for body in (AAC_CRYPTO_JS, MMR_JS, WITNESS_CHECK_JS, WITNESS_LIST_JS, BUNDLE_JS):
        assert not re.search(r"</script", body, re.I)



# ---------- the pages verify Ed25519 as strictly as the other verifiers (issue #169) ----------
# without the browser's own Ed25519

ED25519_SHARED = json.loads((HERE / "fixtures" / "ed25519" / "ed25519-vectors.json").read_text())
ED25519_ENTRY = json.loads((HERE / "fixtures" / "ed25519" / "entry-cases.json").read_text())


def _pem(raw: bytes) -> str:
    # the DER is written by hand: a library may refuse to load a key under test
    der = bytes.fromhex("302a300506032b6570032100") + raw
    return f"-----BEGIN PUBLIC KEY-----\n{base64.b64encode(der).decode()}\n-----END PUBLIC KEY-----\n"


def _kid(cose_hex: str) -> bytes:
    return cbor2.loads(cbor2.loads(bytes.fromhex(cose_hex)).value[0])[4]


def _statement_check():
    """CAPSULE_JS's statement check and the helpers it needs."""
    start = CAPSULE_JS.index("/* ---------- minimal COSE_Sign1")
    return CAPSULE_JS[start:CAPSULE_JS.index("async function checkAuthenticity(")]


@pytest.fixture(scope="module")
def ed25519_run(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ed25519")
    paths = []
    for i, body in enumerate((AAC_CRYPTO_JS, MMR_JS, WITNESS_CHECK_JS, _statement_check())):
        path = tmp / f"script{i}.js"
        path.write_text(body)
        paths.append(str(path))
    listing = tmp / "scripts.json"
    listing.write_text(json.dumps(paths))

    def go(**op):
        result = subprocess.run(
            ["node", str(HERE / "js_harness_ed25519.mjs"), str(listing)],
            input=json.dumps(op), capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, result.stderr
        got = json.loads(result.stdout)
        assert got["ed25519Calls"] == 0  # WebCrypto's Ed25519 is never asked
        return got

    return go


@pytestmark_node
def test_every_shared_signature_case(ed25519_run):
    cases = ED25519_SHARED["ed25519_cases"]
    got = ed25519_run(raw=cases)["raw"]
    assert {c["name"]: g for c, g in zip(cases, got)} == {c["name"]: c["valid"] for c in cases}


@pytestmark_node
def test_the_witness_check_takes_every_shared_checkpoint_case(ed25519_run):
    cases = ED25519_SHARED["cose_cases"]
    got = ed25519_run(checkpoints=cases)["checkpoints"]
    for case, checkpoint in zip(cases, got):
        if case["valid"]:
            assert checkpoint["status"] == "pass", (case["name"], checkpoint)
        else:
            assert checkpoint["status"] == "fail" and "signature does not verify" in checkpoint["reason"], (
                case["name"], checkpoint)


@pytestmark_node
def test_the_statement_check_takes_every_shared_checkpoint_case(ed25519_run):
    cases = ED25519_SHARED["cose_cases"]
    got = ed25519_run(statements=[{"cose_hex": c["cose_hex"], "pubkey_pem": _pem(_kid(c["cose_hex"]))} for c in cases])
    assert {c["name"]: g for c, g in zip(cases, got["statements"])} == {c["name"]: c["valid"] for c in cases}


@pytestmark_node
def test_the_statement_check_refuses_a_forged_statement(ed25519_run):
    identity = _pem(bytes.fromhex(ED25519_ENTRY["identity_key_hex"]))
    case = next(c for c in ED25519_ENTRY["statements"] if c["alg"] in ("EdDSA", "Ed25519", -8, -19))
    got = ed25519_run(statements=[
        {"cose_hex": case["honest_hex"], "pubkey_pem": ED25519_ENTRY["honest_key_pem"]},
        {"cose_hex": case["forged_hex"], "pubkey_pem": identity},
    ])
    assert got["statements"] == [True, False]


@pytestmark_node
def test_a_key_that_is_not_ed25519_is_refused(ed25519_run):
    key = Ed25519PublicKey.from_public_bytes(_kid(ED25519_SHARED["cose_cases"][0]["cose_hex"]))
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    broken = pem.replace("MCowBQYDK2Vw", "MCowBQYDK2Vu")  # X25519's identifier
    got = ed25519_run(statements=[{"cose_hex": ED25519_SHARED["cose_cases"][0]["cose_hex"], "pubkey_pem": broken}])
    assert got["statements"] == ["not an Ed25519 public key"]


_ENCODING_VECTORS = Path(__file__).resolve().parents[1] / "test-vectors" / "statement-encoding"
_COUNT_LIMIT_ERROR = "cbor: an array or map of more than 131072 elements"


@pytestmark_node
def test_the_statement_check_gives_the_element_count_vectors_their_verdict(ed25519_run):
    """One statement, one verdict: the browser path matches Python and Go on the
    array and map vectors either side of the 131072 element limit."""
    pem = (_ENCODING_VECTORS / "issuer-key.pub").read_text()
    cases = [c for c in json.loads((_ENCODING_VECTORS / "cases.json").read_text())
             if c["name"].startswith(("array-131", "map-131"))]
    assert len(cases) == 8
    got = ed25519_run(statements=[
        {"cose_hex": (_ENCODING_VECTORS / f"{c['name']}.cose").read_bytes().hex(), "pubkey_pem": pem}
        for c in cases
    ])["statements"]
    for case, verdict in zip(cases, got):
        assert case["python"] == case["go"]
        if case["python"] == "accept":
            assert verdict is True, case["name"]
        else:
            assert verdict == _COUNT_LIMIT_ERROR, case["name"]


@pytestmark_node
def test_the_statement_check_refuses_a_declared_count_before_reading_it(ed25519_run):
    pem = (_ENCODING_VECTORS / "issuer-key.pub").read_text()
    # the heads alone: an array and a map declaring 2**32 items, with nothing after
    heads = ["9b0000000100000000", "bb0000000100000000"]
    got = ed25519_run(statements=[{"cose_hex": h, "pubkey_pem": pem} for h in heads])["statements"]
    assert got == [_COUNT_LIMIT_ERROR] * 2


_DEPTH_LIMIT_ERROR = "cbor: an array or map nested more than 32 levels deep"
_INT_LIMIT_ERROR = "cbor: an integer outside 64 signed bits"
_DEPTH_AND_INT_VECTORS = {
    "nested-16": True, "nested-31": True, "nested-32": _DEPTH_LIMIT_ERROR,
    "go-only-nested-40": _DEPTH_LIMIT_ERROR,
    "outer-unprotected-nested-30": True, "outer-unprotected-nested-31": _DEPTH_LIMIT_ERROR,
    "int-max": True, "int-min": True,
    "int-past-max": _INT_LIMIT_ERROR, "int-past-min": _INT_LIMIT_ERROR,
    "label-past-min": _INT_LIMIT_ERROR, "go-only-uint-over-int64": _INT_LIMIT_ERROR,
    "outer-unprotected-int-past-max": _INT_LIMIT_ERROR,
}


@pytestmark_node
def test_the_statement_check_gives_the_nesting_and_integer_vectors_their_verdict(ed25519_run):
    """One statement, one verdict: the browser path matches Python and Go on the
    vectors either side of the 32 level nesting limit and the 64 bit integer range,
    in the protected header and in the unprotected header."""
    pem = (_ENCODING_VECTORS / "issuer-key.pub").read_text()
    cases = {c["name"]: c for c in json.loads((_ENCODING_VECTORS / "cases.json").read_text())}
    names = list(_DEPTH_AND_INT_VECTORS)
    got = ed25519_run(statements=[
        {"cose_hex": (_ENCODING_VECTORS / f"{n}.cose").read_bytes().hex(), "pubkey_pem": pem}
        for n in names
    ])["statements"]
    for name, verdict in zip(names, got):
        # the table agrees with the shared verdicts of both other verifiers
        want = _DEPTH_AND_INT_VECTORS[name]
        assert cases[name]["python"] == cases[name]["go"] == ("accept" if want is True else "reject"), name
        assert verdict == want, name


@pytestmark_node
def test_the_statement_check_refuses_nesting_past_the_limit_in_either_header(ed25519_run):
    pem = (_ENCODING_VECTORS / "issuer-key.pub").read_text()
    deep = "81" * 40 + "00"
    # the message array is level 1 and the unprotected map level 2; as a bare item,
    # 33 nested arrays are one level too many, 32 are the limit
    got = ed25519_run(statements=[{"cose_hex": h, "pubkey_pem": pem} for h in ("81" * 32 + "00", "81" * 33 + "00", deep)])["statements"]
    assert got[1] == _DEPTH_LIMIT_ERROR and got[2] == _DEPTH_LIMIT_ERROR
    assert got[0] != _DEPTH_LIMIT_ERROR


LEAF_FORMATS = json.loads((HERE / "fixtures" / "leaf-format-vectors.json").read_text())["cases"]


@pytest.mark.parametrize("case", LEAF_FORMATS, ids=[c["name"] for c in LEAF_FORMATS])
def test_a_bundle_over_either_leaf_format(js_paths, case):
    """Evidence Bundle -05 "The leaf of an entry": the format named, never a retry."""
    result = _run_js(js_paths, {"fn": "checkCompleteness", "bundle": case["bundle"]})
    assert result["status"] == case["expect"], result
    if case["expect"] == "fail":
        assert case.get("finding", "range_proof_invalid") in result["detail"], result
