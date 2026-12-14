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


@pytest.mark.parametrize("fail", FAILURES, ids=IDS)
def test_a_true_record_is_not_called_invalid_when_the_digest_fails(js_paths, fail):
    got = run(js_paths, {"fn": "verifyCapsuleId", "capsule": capsule("capsule-1")}, fail)
    assert got["ok"] is None and got["unchecked"] is True
    assert "invalid" not in got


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
    shown = page["ritualMount"] + page["recordsTableContent"]
    assert "✕" not in shown and "ritual-fail" not in shown and "INVALID" not in shown.upper()
    assert "digest_mismatch" not in shown


@pytest.mark.parametrize("fail", FAILURES, ids=IDS)
def test_the_record_page_never_calls_a_true_record_altered_or_witnessed(tmp_path, fail):
    page = open_page(tmp_path, scripts()[0], fragment=SIGNED, capsuleId=SIGNED["capsule_id"],
                     steps=[{"anchor": ANCHORED}], failDigest=fail)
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
