# SPDX-License-Identifier: Apache-2.0
"""A SHA-256 that fails in the browser (SubtleCrypto throwing or rejecting) must
read as "not checked" wherever the page computes one: never as a record that is
altered or invalid, never as a proof that does not verify, and never as good.

The page scripts run for real in Node (``tests/js_harness_bundle.mjs``) with
``crypto.subtle.digest`` made to fail before they load, so the page's own digest
guard (viewer/src/aac-crypto.js) wraps the failing function as it would a real
one. A negative result with a working digest must still read negative.
"""
from __future__ import annotations

import base64
import copy
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from hosted_profiles.hosted import BUNDLE_JS, MMR_JS

HERE = Path(__file__).parent
HARNESS = HERE / "js_harness_bundle.mjs"
VECTORS = HERE.parent / "test-vectors"
WITNESS = HERE / "fixtures" / "witness"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")

# Every way the digest can fail: a rejection or a synchronous throw, on every
# call or only on the first or the second.
FAILURES = [
    {"call": "all", "mode": "reject"},
    {"call": "all", "mode": "throw"},
    {"call": 1, "mode": "reject"},
    {"call": 2, "mode": "reject"},
]
IDS = ["all-reject", "all-throw", "first-reject", "second-reject"]


@pytest.fixture(scope="module")
def js_paths():
    paths = []
    for src in (MMR_JS, BUNDLE_JS):
        f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
        f.write(src)
        f.close()
        paths.append(Path(f.name))
    yield paths
    for p in paths:
        p.unlink(missing_ok=True)


def run(js_paths, op, fail=None, **extra):
    if fail is not None:
        op = {**op, "failDigest": fail}
    op = {**op, **extra}
    r = subprocess.run(
        ["node", str(HARNESS), str(js_paths[0]), str(js_paths[1])],
        input=json.dumps(op), capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def capsule(name):
    return json.loads((VECTORS / "capsule-id" / f"{name}.json").read_text())


def witness(name):
    return json.loads((WITNESS / name).read_text())


# --- capsule_id (Integrity) -------------------------------------------------


@pytest.mark.parametrize("fail", FAILURES[:3], ids=IDS[:3])
def test_a_true_record_is_not_called_invalid_when_the_digest_fails(js_paths, fail):
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")}, fail)
    assert got["ok"] is None and got["unchecked"] is True
    assert "invalid" not in got


def test_a_true_record_passes_when_the_only_digest_that_fails_is_one_it_never_needs(js_paths):
    # The library computes the capsule_id once per record: a failure of the second
    # call is not one of its computations, so every computation it rests on ran.
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")}, FAILURES[3])
    assert got["ok"] is True


@pytest.mark.parametrize("fail", FAILURES[:3], ids=IDS[:3])
def test_a_really_invalid_record_reads_invalid_beside_a_failing_digest(js_paths, fail):
    # The library proves this record invalid without the digest, so the failing
    # digest does not turn it into "not checked" (#181).
    bad = capsule("capsule-1")
    del bad["canonicalization_id"]
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": bad}, fail)
    assert got["ok"] is False and got.get("invalid") and not got.get("unchecked"), got


@pytest.mark.parametrize("fail", FAILURES[:2], ids=IDS[:2])
def test_the_two_are_told_apart_in_one_page_run(js_paths, fail):
    bad = capsule("capsule-1")
    del bad["canonicalization_id"]
    got = run(js_paths, {"fn": "verifyCapsuleIds", "capsules": [capsule("capsule-1"), bad, capsule("capsule-2-tampered")]}, fail)
    assert [bool(g.get("unchecked")) for g in got] == [True, False, True], got
    assert got[1]["ok"] is False and got[1].get("invalid")


UNSUPPORTED = {"call": "all", "mode": "unsupported"}


def test_a_runtime_with_no_sha256_reads_a_true_record_as_not_checked(js_paths):
    # The library reports NotSupportedError from a digest as a computation
    # failure: nothing about the record, so never "invalid".
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")}, UNSUPPORTED)
    assert got["ok"] is None and got["unchecked"] is True and "invalid" not in got, got


def test_a_really_invalid_record_still_reads_invalid_in_a_runtime_with_no_sha256(js_paths):
    bad = capsule("capsule-1")
    del bad["canonicalization_id"]
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": bad}, UNSUPPORTED)
    assert got["ok"] is False and got.get("invalid"), got


def test_a_frozen_subtlecrypto_with_no_sha256_reads_a_true_record_as_not_checked(js_paths):
    # The page's guard cannot wrap a frozen SubtleCrypto, and its digest rejects
    # with NotSupportedError. The library (agent-action-capsule 0.21.0) reports
    # that as a computation failure itself: "not checked", never invalid.
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")}, UNSUPPORTED, freezeSubtle=True)
    assert got["ok"] is None and got["unchecked"] is True and "invalid" not in got, got
    tampered = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-2-tampered")}, UNSUPPORTED, freezeSubtle=True)
    assert tampered["ok"] is None and tampered["unchecked"] is True and "invalid" not in tampered, tampered


def disclosure_state(js_paths, member_value, fail=None):
    import hashlib
    digest = hashlib.sha256(json.dumps("published payload").encode()).hexdigest()
    record = committing(agent_input_digest=digest)
    g = run(js_paths, {"fn": "verifyCapsuleDigests", "data": record,
                       "disclosures": {"agent_input": member_value}}, fail)
    (entry,) = [e for e in g["privlog"] if e["id"] == "agent input"]
    return entry.get("matchOk"), bool(entry.get("uncomputed"))


def test_a_disclosure_mismatch_the_library_proved_is_not_undone_by_a_later_failing_call(js_paths):
    assert disclosure_state(js_paths, "wrong") == (False, False)
    # the library's digests are calls 1 and 2; the page's display digest is call 3
    assert disclosure_state(js_paths, "wrong", {"call": 3, "mode": "reject"}) == (False, False)
    assert disclosure_state(js_paths, "wrong", {"call": 3, "mode": "unsupported"}) == (False, False)


def test_a_matching_disclosure_is_never_a_mismatch_in_a_runtime_with_no_sha256(js_paths):
    assert disclosure_state(js_paths, "published payload") == (True, False)
    for fail in ({"call": 2, "mode": "unsupported"}, {"call": 3, "mode": "unsupported"}, UNSUPPORTED):
        matched, uncomputed = disclosure_state(js_paths, "published payload", fail)
        assert matched is not False, fail


def test_the_true_record_verifies_with_a_working_digest(js_paths):
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")})
    assert got["ok"] is True


def test_a_tampered_record_still_differs_with_a_working_digest(js_paths):
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-2-tampered")})
    assert got["ok"] is False and not got.get("unchecked")


def test_a_tampered_record_is_never_good_when_the_digest_fails(js_paths):
    # The page cannot tell whether the hash or the record failed it: not checked.
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-2-tampered")}, FAILURES[0])
    assert got["ok"] is None and got["unchecked"] is True


def test_a_malformed_record_stays_invalid_with_a_working_digest(js_paths):
    cap = capsule("capsule-1")
    del cap["canonicalization_id"]
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": cap})
    assert got["ok"] is False and got.get("invalid")


# --- aggregates never improve -------------------------------------------------


def test_a_downgraded_record_never_lets_the_ritual_pass(js_paths):
    good, tampered = capsule("capsule-1"), capsule("capsule-2-tampered")
    for fail in (None, FAILURES[0]):
        integrity = [
            run(js_paths, {"fn": "verifyCapsuleId", "capsule": c}, fail) for c in (good, tampered)
        ]
        stages = run(
            js_paths,
            {"fn": "evaluateBundleRitual", "records": [good, tampered], "completeness": {"status": "pass", "detail": ""},
             "crossCheck": {"status": "pass", "detail": ""}, "integrity": integrity},
        )
        status = {s["name"]: s["status"] for s in stages["stages"]}
        assert status["Integrity"] == ("fail" if fail is None else "skip"), status


def test_cross_check_is_not_a_pass_with_a_downgraded_record(js_paths):
    good = capsule("capsule-1")
    other = capsule("capsule-2")
    bundle = {"verification": {good["capsule_id"]: {"ok": True}, other["capsule_id"]: {"ok": True}}}
    integrity = [
        run(js_paths, {"fn": "verifyCapsuleId", "capsule": good}),
        run(js_paths, {"fn": "verifyCapsuleId", "capsule": other}, FAILURES[0]),
    ]
    got = run(js_paths, {"fn": "crossCheckSelfReport", "bundle": bundle, "records": [good, other],
                         "integrity": integrity, "grades": ["signed", "signed"]})
    assert got["status"] != "pass", got


def test_cross_check_is_not_a_pass_when_a_signature_check_could_not_compute(js_paths):
    # The record's signature check failed to compute (flagged per record), beside a
    # record that matches the report: the report was not compared for the first.
    good, other = capsule("capsule-1"), capsule("capsule-2")
    bundle = {"verification": {good["capsule_id"]: {"ok": True}, other["capsule_id"]: {"ok": True}}}
    integrity = [run(js_paths, {"fn": "verifyCapsuleId", "capsule": c}) for c in (good, other)]
    got = run(js_paths, {"fn": "crossCheckSelfReport", "bundle": bundle, "records": [good, other],
                         "integrity": integrity, "grades": ["unchecked", "signed"], "gradesDigestFailed": {"0": True}})
    assert got["status"] == "skip" and "not checked" in got["detail"], got


# --- range membership ---------------------------------------------------------


def v2_bundle():
    return witness("v2-bundle.json")


def test_range_membership_passes_with_a_working_digest(js_paths):
    assert run(js_paths, {"fn": "checkCompleteness", "bundle": v2_bundle()})["status"] == "pass"


@pytest.mark.parametrize("fail", [FAILURES[0], FAILURES[1], FAILURES[3]], ids=["all-reject", "all-throw", "second-reject"])
def test_range_membership_is_not_checked_when_the_digest_fails(js_paths, fail):
    got = run(js_paths, {"fn": "checkCompleteness", "bundle": v2_bundle()}, fail)
    assert got["status"] == "skip" and "digest could not be computed" in got["detail"]


def test_a_forged_range_certificate_still_fails_with_a_working_digest(js_paths):
    b = v2_bundle()
    b["records"][0]["capsule_id"] = "0" * 64
    assert run(js_paths, {"fn": "checkCompleteness", "bundle": b})["status"] == "fail"


def legacy_bundle(corrupt=False):
    vectors = json.loads((VECTORS / "mmr" / "range-vectors.json").read_text())
    case = copy.deepcopy(next(c for c in vectors["range_cases"] if c["name"] == "three-leaf"))
    if corrupt:
        w = bytearray(bytes.fromhex(case["proof"]["witness"][0]))
        w[0] ^= 0xFF
        case["proof"]["witness"][0] = w.hex()
    return {
        "records": [{"capsule_id": d, "chain": {}} for d in case["body_digests"]],
        "checkpoint": {"tree_size": case["size"]},
        "completeness_certificate": {
            "v": 1,
            "range_proof": {"from_seq": case["from_seq"], "to_seq": case["to_seq"], "size": case["size"],
                            "from_index": case["proof"]["from_index"], "to_index": case["proof"]["to_index"],
                            "witness": case["proof"]["witness"]},
            "range_root": case["root"], "checkpoint_size": case["size"],
            "checkpoint_root": case["root"], "consistency_proof": None,
        },
    }


@pytest.mark.parametrize("fail", FAILURES, ids=IDS)
def test_a_genuine_legacy_range_proof_is_not_a_failure_when_the_digest_fails(js_paths, fail):
    got = run(js_paths, {"fn": "checkCompleteness", "bundle": legacy_bundle()}, fail)
    assert got["status"] == "skip", got


def test_a_corrupt_legacy_range_proof_still_fails_with_a_working_digest(js_paths):
    assert run(js_paths, {"fn": "checkCompleteness", "bundle": legacy_bundle(True)})["status"] == "fail"


def test_a_genuine_legacy_range_proof_verifies_without_subtle_crypto(js_paths):
    # No SubtleCrypto at all (an insecure context) is a missing API, not a bad proof.
    got = run(js_paths, {"fn": "checkCompleteness", "bundle": legacy_bundle()}, noSubtle=True)
    assert got["status"] == "pass", got


# --- witness evidence -----------------------------------------------------------


def check_witness(js_paths, bundle, listing, fail=None):
    return run(js_paths, {"fn": "checkWitness", "bundle": bundle, "list": json.dumps(listing), "listName": "your list"}, fail)


@pytest.mark.parametrize("fixture,listing", [("direct.json", "direct-witnesses.json"),
                                             ("cadence-all.json", "cadence-witnesses.json"),
                                             ("cadence-part.json", "cadence-witnesses.json")])
@pytest.mark.parametrize("fail", FAILURES, ids=IDS)
def test_witness_evidence_is_not_checked_when_a_digest_fails(js_paths, fixture, listing, fail):
    out = check_witness(js_paths, witness(fixture), witness(listing), fail)
    assert out["checked"]["status"] == "withheld", out["checked"]
    assert out["checked"]["digestFailed"] is True
    assert out["checked"]["rung"] is None
    verdict = out["described"]["verdict"]
    assert verdict["status"] == "skip" and verdict["label"] == "Witness evidence not checked"


def test_witness_evidence_passes_with_a_working_digest(js_paths):
    out = check_witness(js_paths, witness("direct.json"), witness("direct-witnesses.json"))
    assert out["checked"]["status"] == "pass"


def test_a_forged_receipt_with_a_digest_failure_never_reads_witnessed(js_paths):
    b = witness("direct.json")
    receipt = b["checkpoint"]["witnesses"][0]
    raw = bytearray(base64.b64decode(receipt["receipt_b64"]))
    raw[-1] ^= 0xFF
    receipt["receipt_b64"] = base64.b64encode(bytes(raw)).decode()
    control = check_witness(js_paths, b, witness("direct-witnesses.json"))
    assert control["checked"]["status"] == "fail"
    for fail in FAILURES:
        out = check_witness(js_paths, b, witness("direct-witnesses.json"), fail)
        assert out["checked"]["status"] != "pass" and out["checked"]["rung"] is None


# --- the whole pages (real scripts, DOM stub) -----------------------------------

PAGE_HARNESS = HERE / "js_harness_signed_page.mjs"
FIXTURE = witness("v2-bundle.json")
SIGNED = FIXTURE["records"][0]
ANCHORED = {"anchored": True, "receipt_verified": True, "log_index": 1, "rung": None}
PAGE_IDS = ["bundleSummary", "ritualMount", "recordsTableContent", "completenessMount", "anchorBanner"]


def open_page(tmp_path, bodies, **op):
    paths = []
    for i, body in enumerate(bodies):
        path = tmp_path / f"script{i}.js"
        path.write_text(body)
        paths.append(str(path))
    listing = tmp_path / "scripts.json"
    listing.write_text(json.dumps(paths))
    r = subprocess.run(["node", str(PAGE_HARNESS), str(listing)], input=json.dumps({"ids": PAGE_IDS, **op}),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def rows(page):
    import re
    return {name: (status, detail) for status, _, name, detail in re.findall(
        r"ritual-(\w+)'><span class='ritual-mark'>(.)</span><span class='ritual-name'>([^<]*)</span>"
        r"<span class='ritual-detail'>(.*?)</span>", page["ritualMount"])}


def scripts():
    from hosted_profiles.hosted import AAC_CRYPTO_JS, CAPSULE_JS, WITNESS_CHECK_JS, WITNESS_LIST_JS
    return (AAC_CRYPTO_JS, CAPSULE_JS), (AAC_CRYPTO_JS, MMR_JS, WITNESS_CHECK_JS, WITNESS_LIST_JS, BUNDLE_JS)


@pytest.mark.parametrize("fail", FAILURES, ids=IDS)
def test_the_bundle_page_never_calls_a_true_record_altered(tmp_path, fail):
    page = open_page(tmp_path, scripts()[1], bundle={**FIXTURE, "records": [SIGNED]}, failDigest=fail)
    assert rows(page)["Integrity"][0] in ("pass", "skip")  # the row is drawn, and never red
    shown = page["ritualMount"] + page["recordsTableContent"]
    assert "✕" not in shown and "ritual-fail" not in shown and "INVALID" not in shown.upper()
    assert "digest_mismatch" not in shown


@pytest.mark.parametrize("fail", FAILURES, ids=IDS)
def test_the_record_page_never_calls_a_true_record_altered_or_witnessed(tmp_path, fail):
    page = open_page(tmp_path, scripts()[0], fragment=SIGNED, capsuleId=SIGNED["capsule_id"],
                     steps=[{"anchor": ANCHORED}], failDigest=fail)
    assert rows(page)["Integrity"][0] in ("pass", "skip")
    shown = page["ritualMount"] + page["anchorBanner"]
    assert "ritual-fail" not in shown and "anchor-fail" not in shown and "MISMATCH" not in shown
    assert "INVALID RECORD" not in shown


def test_a_tampered_record_still_fails_on_the_pages_with_a_working_digest(tmp_path):
    altered = {**SIGNED, "action_type": "act-altered"}
    page = open_page(tmp_path, scripts()[1], bundle={**FIXTURE, "records": [altered]})
    assert rows(page)["Integrity"][0] == "fail"
    page = open_page(tmp_path, scripts()[0], fragment=altered, capsuleId=SIGNED["capsule_id"],
                     steps=[{"anchor": ANCHORED}])
    assert rows(page)["Integrity"][0] == "fail" and "MISMATCH" in page["anchorBanner"]


def test_a_failed_digest_is_not_a_green_witness_row(tmp_path):
    page = open_page(tmp_path, scripts()[0], fragment=SIGNED, capsuleId=SIGNED["capsule_id"],
                     steps=[{"anchor": ANCHORED}], failDigest=FAILURES[0])
    assert rows(page)["Integrity"][0] == "skip" and rows(page)["Witness"][0] != "pass"


# --- every single failing call, on both pages ---------------------------------------
# One digest call fails (the Nth, for each N a page makes): wherever it falls, a true
# record is never shown red and a forged one is never shown good.

SWEEP = [{"call": n, "mode": "reject"} for n in range(1, 16)]


def altered_copy():
    return {**SIGNED, "action_type": "act-altered"}  # the same capsule_id, another body


def test_no_single_failing_call_turns_a_true_record_red(tmp_path):
    for fail in SWEEP:
        page = open_page(tmp_path, scripts()[1], bundle={**FIXTURE, "records": [SIGNED]}, failDigest=fail)
        shown = page["ritualMount"] + page["recordsTableContent"]
        assert "ritual-fail" not in shown and "✕" not in shown, fail
        page = open_page(tmp_path, scripts()[0], fragment=SIGNED, capsuleId=SIGNED["capsule_id"],
                         steps=[{"anchor": ANCHORED}], failDigest=fail)
        shown = page["ritualMount"] + page["anchorBanner"]
        assert "ritual-fail" not in shown and "anchor-fail" not in shown, fail


def test_no_single_failing_call_shows_an_altered_copy_good(tmp_path):
    # a signed copy whose stated capsule_id is not the digest of its body, marked ok by
    # the report the bundle carries
    forged = {**SIGNED, "capsule_id": "1" * 64}
    report = {SIGNED["capsule_id"]: {"ok": True}, forged["capsule_id"]: {"ok": True}}
    bundle = {**FIXTURE, "records": [SIGNED, forged], "verification": report}
    assert rows(open_page(tmp_path, scripts()[1], bundle=bundle))["Cross-check"][0] == "fail"
    for fail in [None, *SWEEP]:
        page = open_page(tmp_path, scripts()[1], bundle=bundle, **({"failDigest": fail} if fail else {}))
        got = rows(page)
        assert got["Integrity"][0] != "pass", fail
        assert got["Cross-check"][0] != "pass", fail
        page = open_page(tmp_path, scripts()[0], fragment=[SIGNED, altered_copy()], capsuleId=SIGNED["capsule_id"],
                         steps=[{"anchor": ANCHORED}], **({"failDigest": fail} if fail else {}))
        assert "✓" not in page["anchorBanner"], (fail, page["anchorBanner"])
        assert rows(page)["Integrity"][0] != "pass", fail


def committing(**attested):
    from test_unsigned_records import _capsule_id, _unsigned
    record = {**_unsigned("act-commits"), "model_attestation": {"compute_attestation": attested}}
    record["capsule_id"] = _capsule_id(record)
    return record


def disclosed_bundle(record, disclosures):
    envelope = {"capsule": record, "disclosures": disclosures}
    return {**FIXTURE, "records": [envelope]}


def test_a_disclosure_with_no_committed_digest_is_never_integrity_pass(tmp_path):
    bundle = disclosed_bundle(committing(), {"agent_input": "x"})
    for fail in [None, *SWEEP]:
        page = open_page(tmp_path, scripts()[1], bundle=bundle, **({"failDigest": fail} if fail else {}))
        assert rows(page)["Integrity"][0] == "skip", fail


def test_a_matching_disclosure_is_never_integrity_fail(tmp_path):
    import hashlib
    digest = hashlib.sha256(json.dumps("published payload").encode()).hexdigest()
    bundle = disclosed_bundle(committing(agent_input_digest=digest), {"agent_input": "published payload"})
    assert rows(open_page(tmp_path, scripts()[1], bundle=bundle))["Integrity"][0] == "pass"
    for fail in SWEEP:
        status = rows(open_page(tmp_path, scripts()[1], bundle=bundle, failDigest=fail))["Integrity"][0]
        assert status in ("pass", "skip"), fail
    # and one that differs still fails when the digest works
    bad = disclosed_bundle(committing(agent_input_digest=digest), {"agent_input": "another payload"})
    assert rows(open_page(tmp_path, scripts()[1], bundle=bad))["Integrity"][0] == "fail"


def test_a_digest_the_page_cannot_watch_only_lowers_its_own_proof_code(js_paths):
    # SubtleCrypto frozen before the page loads: a failure of it cannot be seen by
    # the page's own digest guard. A library result needs no guard: the library
    # says itself when it could not compute, so a negative it returns is believed.
    good = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")}, freezeSubtle=True)
    assert good["ok"] is True
    bad = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-2-tampered")}, freezeSubtle=True)
    assert bad["ok"] is False and not bad.get("unchecked")
    # the page's own proof code is still guarded: a negative there is "not checked"
    legacy = run(js_paths, {"fn": "checkCompleteness", "bundle": legacy_bundle(True)}, freezeSubtle=True)
    assert legacy["status"] == "skip", legacy


def test_a_page_that_cannot_watch_the_digest_keeps_its_successes(tmp_path):
    # SubtleCrypto frozen, every digest working: a true record still passes, and
    # a bundle's matched disclosure and verified checkpoint are not erased.
    page = open_page(tmp_path, scripts()[0], fragment=SIGNED, capsuleId=SIGNED["capsule_id"],
                     steps=[{"anchor": ANCHORED}], freezeSubtle=True)
    assert rows(page)["Integrity"][0] == "pass" and "✓" in page["anchorBanner"]
    import hashlib
    digest = hashlib.sha256(json.dumps("published payload").encode()).hexdigest()
    bundle = disclosed_bundle(committing(agent_input_digest=digest), {"agent_input": "published payload"})
    assert rows(open_page(tmp_path, scripts()[1], bundle=bundle, freezeSubtle=True))["Integrity"][0] == "pass"
    out = check_witness_frozen(witness("direct.json"), witness("direct-witnesses.json"))
    assert out["checked"]["status"] == "pass"
    # a negative result from the library is believed as it is
    altered = {**SIGNED, "action_type": "act-altered"}
    page = open_page(tmp_path, scripts()[0], fragment=altered, capsuleId=SIGNED["capsule_id"],
                     steps=[{"anchor": ANCHORED}], freezeSubtle=True)
    assert rows(page)["Integrity"][0] == "fail" and "✓" not in page["anchorBanner"]


def check_witness_frozen(bundle, listing):
    op = {"fn": "checkWitness", "bundle": bundle, "list": json.dumps(listing), "listName": "your list", "freezeSubtle": True}
    paths = []
    for src in (MMR_JS, BUNDLE_JS):
        f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
        f.write(src)
        f.close()
        paths.append(Path(f.name))
    try:
        r = subprocess.run(["node", str(HARNESS), str(paths[0]), str(paths[1])], input=json.dumps(op),
                           capture_output=True, text=True, timeout=60)
    finally:
        for p in paths:
            p.unlink(missing_ok=True)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_a_genuine_disclosure_mismatch_stays_a_failure_beside_a_failing_digest(tmp_path):
    # Two members are committed; one disclosure matches and one does not. Wherever a
    # single digest call fails, the bundle is never shown good, and with every digest
    # working the mismatch is a failure.
    import hashlib
    d_in = hashlib.sha256(json.dumps("published payload").encode()).hexdigest()
    d_out = hashlib.sha256(json.dumps("the real output").encode()).hexdigest()
    record = committing(agent_input_digest=d_in, agent_output_digest=d_out)
    bundle = disclosed_bundle(record, {"agent_input": "published payload", "agent_output": "another output"})
    assert rows(open_page(tmp_path, scripts()[1], bundle=bundle))["Integrity"][0] == "fail"
    for fail in SWEEP + [FAILURES[0], FAILURES[1]]:
        status = rows(open_page(tmp_path, scripts()[1], bundle=bundle, failDigest=fail))["Integrity"][0]
        assert status in ("fail", "skip"), (fail, status)


def test_a_disclosure_envelope_copy_that_could_not_be_checked_keeps_the_banner_off_green(tmp_path):
    # the same record twice under the anchored id: one bare, one as an envelope
    # disclosing a value that does not match its commitment
    import hashlib
    digest = hashlib.sha256(json.dumps("published payload").encode()).hexdigest()
    record = committing(agent_input_digest=digest)
    envelope = {"capsule": record, "disclosures": {"agent_input": "another payload"}}
    args = dict(fragment=[record, envelope], capsuleId=record["capsule_id"], steps=[{"anchor": ANCHORED}])
    assert "✓" not in open_page(tmp_path, scripts()[0], **args)["anchorBanner"]
    for fail in SWEEP + [{"call": n, "mode": "reject"} for n in range(16, 40)]:
        page = open_page(tmp_path, scripts()[0], failDigest=fail, **args)
        assert "✓" not in page["anchorBanner"], (fail, page["anchorBanner"])
