"""A record its producer did not sign is named, never counted as evidence
(agent-action-capsule#882), on /bundle, its offline copy and /v/<id>."""

import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from hosted_profiles.hosted import (
    AAC_CRYPTO_JS,
    BUNDLE_JS,
    CAPSULE_JS,
    MMR_JS,
    SIGNATURE_JS,
    WITNESS_CHECK_JS,
    WITNESS_LIST_JS,
    render_bundle_page,
)

HERE = Path(__file__).parent
PAGE_HARNESS = HERE / "js_harness_signed_page.mjs"
FIXTURE = json.loads((HERE / "fixtures" / "witness" / "v2-bundle.json").read_text())
SIGNED = FIXTURE["records"][0]
IDS = ["bundleSummary", "ritualMount", "recordsTableContent", "completenessMount"]

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


def _capsule_id(record):
    body = {k: v for k, v in record.items() if k not in ("capsule_id", "signature", "key_id")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _unsigned(action_id="act-unsigned"):
    record = {k: v for k, v in SIGNED.items() if k not in ("signature", "key_id")}
    record["action_id"] = action_id
    record["capsule_id"] = _capsule_id(record)
    return record


def _bad_signature():
    record = copy.deepcopy(SIGNED)
    record["signature"] = record["signature"][:-1] + ("0" if record["signature"][-1] != "0" else "1")
    return record


def _bundle(*records):
    bundle = copy.deepcopy(FIXTURE)
    bundle["records"] = list(records)
    return bundle


def _scripts(tmp_path, bodies):
    paths = []
    for i, body in enumerate(bodies):
        path = tmp_path / f"script{i}.js"
        path.write_text(body)
        paths.append(str(path))
    listing = tmp_path / "scripts.json"
    listing.write_text(json.dumps(paths))
    return listing


def _open(tmp_path, bodies, **op):
    result = subprocess.run(
        ["node", str(PAGE_HARNESS), str(_scripts(tmp_path, bodies))],
        input=json.dumps({"ids": IDS, **op}), capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


HOSTED = (AAC_CRYPTO_JS, MMR_JS, WITNESS_CHECK_JS, WITNESS_LIST_JS, BUNDLE_JS)


def _offline():
    return tuple(re.findall(r"<script>(.*?)</script>", render_bundle_page(offline=True), flags=re.S))


def _summary(page):
    return re.search(r"What these records say</div><p class='finding-text'>(.*?)</p>", page["ritualMount"]).group(1)


def _row(page, name):
    return re.search(
        rf"ritual-(\w+)'><span class='ritual-mark'>.</span><span class='ritual-name'>{name}</span>"
        r"<span class='ritual-detail'>(.*?)</span>",
        page["ritualMount"],
    ).groups()


def _notes(page):
    return re.findall(r"<span class='rt-note'>(.*?)</span>", page["recordsTableContent"])


def test_the_fixture_ids_are_the_pages_own(tmp_path):
    assert _capsule_id(SIGNED) == SIGNED["capsule_id"]


def test_all_signed_bundle_counts_every_record(tmp_path):
    page = _open(tmp_path, HOSTED, bundle=FIXTURE)
    assert "without a verified producer signature" not in page["bundleSummary"]
    assert page["bundleSummary"] == "1 record"
    assert _summary(page).startswith("1 record, ") and "not counted" not in _summary(page)
    assert "counted here" not in _summary(page)
    assert _notes(page) == ["✓ verifies"]
    status, detail = _row(page, "Producer signatures")
    assert status == "skip" and detail.startswith("signature verifies against a key supplied with the record")


def test_mixed_bundle_names_the_unsigned_record_and_leaves_it_out(tmp_path):
    unsigned = _unsigned()
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, unsigned))
    assert page["bundleSummary"] == "2 records (1 without a verified producer signature)"
    text = _summary(page)
    assert text.startswith("1 record, ")
    assert "Every record counted here is self-attested" in text
    assert f"1 record carries no producer signature and is not counted: {unsigned['capsule_id'][:16]}." in text
    # the unsigned record is outside the root's tree, and still listed
    assert "Not reached from the root" in page["recordsTableContent"]
    assert _notes(page) == ["✓ verifies", "– unsigned, not verified evidence"]
    assert _row(page, "Producer signatures") == ("skip", "1 of 2 records has no producer signature")


@pytest.mark.parametrize("members,tail", [
    ({"range": [1, 4]}, " · range 1–4"),
    ({"checkpoint": {**FIXTURE["checkpoint"], "tree_size": 9}}, " · checkpoint #9"),
    ({"range": [1, 4], "checkpoint": {**FIXTURE["checkpoint"], "tree_size": 9}}, " · range 1–4 · checkpoint #9"),
], ids=["range", "tree-size", "both"])
def test_a_v2_header_shows_the_members_the_bundle_carries(tmp_path, members, tail):
    page = _open(tmp_path, HOSTED, bundle={**FIXTURE, **members})
    assert page["bundleSummary"] == "1 record" + tail


@pytest.mark.parametrize("range_", [[], [1], [1, None], {"0": 1, "1": 4}, "1-4"])
def test_a_v2_header_shows_no_range_without_two_endpoints(tmp_path, range_):
    page = _open(tmp_path, HOSTED, bundle={**FIXTURE, "range": range_})
    assert page["bundleSummary"] == "1 record"


@pytest.mark.parametrize("end,size,tail", [
    # beyond 2^53: shown as written, not as JavaScript rounds it
    ("9007199254740993", "9007199254740993", " · range 1–9007199254740993 · checkpoint #9007199254740993"),
    # JavaScript reads these as the integers 2 and 3
    ("2.0000000000000001", "3.0000000000000001", ""),
    ("-2", '"3"', ""),
], ids=["big", "decimal", "negative-or-text"])
def test_a_v2_header_prints_only_whole_numbers_as_the_bundle_writes_them(tmp_path, end, size, tail):
    bundle = {**FIXTURE, "range": [1, "@end"], "checkpoint": {**FIXTURE["checkpoint"], "tree_size": "@size"}}
    text = json.dumps(bundle).replace('"@end"', end).replace('"@size"', size)
    page = _open(tmp_path, HOSTED, steps=[{"paste": text}])
    assert page["bundleSummary"] == "1 record" + tail


@pytest.mark.parametrize("members,tail", [
    ({"range": {"0": 1, "1": 4}}, " · range 1–4 · checkpoint #?"),
    ({"range": [1, 4], "checkpoint": {"tree_size": 9}}, " · range 1–4 · checkpoint #9"),
    ({}, " · range 0–-1 · checkpoint #?"),
], ids=["indexed-range", "complete", "bare"])
def test_a_v1_header_reads_as_before(tmp_path, members, tail):
    page = _open(tmp_path, HOSTED, bundle={"records": [SIGNED], **members})
    assert page["bundleSummary"] == "1 record" + tail


def test_all_unsigned_bundle_counts_nothing(tmp_path):
    page = _open(tmp_path, HOSTED, bundle=_bundle(_unsigned("a"), _unsigned("b")))
    text = _summary(page)
    assert text.startswith("No record here has a verified producer signature, so none is counted.")
    assert "2 records carry no producer signature and are not counted: " in text
    assert "accepted" not in text and "self-attested" not in text
    assert not any("verifies" in note for note in _notes(page))


def test_a_bad_signature_fails_the_check_and_is_not_counted(tmp_path):
    page = _open(tmp_path, HOSTED, bundle=_bundle(_bad_signature()))
    assert _summary(page).startswith("This record has no verified producer signature, so it is not counted.")
    assert "has a producer signature that does not verify and is not counted" in _summary(page)
    assert _notes(page) == ["✕ producer signature does not verify, not verified evidence"]
    assert _row(page, "Producer signatures")[0] == "fail"


def test_without_ed25519_a_signature_is_not_checked_never_failed(tmp_path):
    unsigned = _unsigned()
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, unsigned), noEd25519=True)
    assert _notes(page) == [
        "– producer signature not checked, not verified evidence",
        "– unsigned, not verified evidence",
    ]
    status, detail = _row(page, "Producer signatures")
    assert status == "skip" and detail.startswith("not checked — ")
    assert "does not verify" not in page["ritualMount"] + page["completenessMount"]
    assert "could not check and is not counted" in _summary(page)


def test_two_records_with_one_id_keep_their_own_notes(tmp_path):
    copy_without_signature = {k: v for k, v in SIGNED.items() if k not in ("signature", "key_id")}
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, copy_without_signature))
    assert page["bundleSummary"].startswith("2 records (1 without ")
    assert _summary(page).startswith("1 record, ")
    assert _notes(page) == ["record 1 fyi: ✓ verifies; record 2 fyi: – unsigned, not verified evidence"]


def test_a_signed_record_under_another_id_is_not_counted(tmp_path):
    renamed = {**SIGNED, "capsule_id": "a" * 64}
    page = _open(tmp_path, HOSTED, bundle=_bundle(renamed))
    assert _notes(page) == ["✕ digest_mismatch, not verified evidence"]
    assert "does not match its capsule_id and is not counted: " + "a" * 16 in _summary(page)
    assert "accepted" not in _summary(page)


def test_checkpoint_verdicts_match_on_the_hosted_and_offline_pages(tmp_path):
    tampered = copy.deepcopy(FIXTURE)
    tampered["checkpoint"]["cose"] = tampered["checkpoint"]["cose"][:-4] + "AAAA"
    wrong_root = copy.deepcopy(FIXTURE)
    wrong_root["root"] = "b" * 64
    for no_ed25519 in (False, True):
        for name, bundle in (("valid", FIXTURE), ("tampered", tampered), ("root", wrong_root)):
            (tmp_path / "h").mkdir(exist_ok=True)
            (tmp_path / "o").mkdir(exist_ok=True)
            hosted = _open(tmp_path / "h", HOSTED, bundle=bundle, noEd25519=no_ed25519)
            offline = _open(tmp_path / "o", _offline(), bundle=bundle, noEd25519=no_ed25519)
            assert hosted["completenessMount"] == offline["completenessMount"], name
            assert _row(hosted, "Range membership") == _row(offline, "Range membership"), name
            status, detail = _row(hosted, "Range membership")
            # the checkpoint library verifies Ed25519 itself, so its verdict does not
            # depend on the browser's WebCrypto
            if name == "valid":
                assert status == "pass" and "under the key the checkpoint names" in detail, detail
            else:
                assert status == "fail", (name, detail)


def test_capsule_page_applies_the_same_rule(tmp_path):
    unsigned = _unsigned()
    page = _open(tmp_path, (AAC_CRYPTO_JS, CAPSULE_JS), records=[SIGNED, unsigned])
    text = _summary(page)
    assert text.startswith("1 record, ")
    assert f"1 record carries no producer signature and is not counted: {unsigned['capsule_id'][:16]}." in text
    assert "<td>✓ verifies</td>" in page["ritualMount"]
    assert "<td>– unsigned, not verified evidence</td>" in page["ritualMount"]
    assert _row(page, "Producer signatures") == ("skip", "1 of 2 records has no producer signature")


def test_one_unsigned_capsule_is_not_called_accepted(tmp_path):
    page = _open(tmp_path, (AAC_CRYPTO_JS, CAPSULE_JS), records=[_unsigned()])
    text = _summary(page)
    assert text.startswith("This record has no verified producer signature, so it is not counted.")
    assert "accepted" not in text and "self-attested" not in text


def test_a_partial_summary_says_its_claims_cover_the_counted_records(tmp_path):
    accepted = {**_unsigned(), "disposition": {"decision": "accept"}, "assurance": {"attestation_mode": "self_attested"}}
    script = (
        "const vm=require('vm');const src=require('fs').readFileSync(0,'utf8');"
        "const from=src.indexOf('function describeBundle'),end='check of its own\\\"};\\n}',to=src.indexOf(end,from)+end.length;"
        "const f=vm.runInNewContext('function unwrapEnvelope(c){return c}'+src.slice(from,to)+';describeBundle');"
        "console.log(f(JSON.parse(process.argv[1]),true).text)"
    )
    for page_js in (BUNDLE_JS, CAPSULE_JS):
        text = subprocess.run(
            ["node", "-e", script, json.dumps([accepted])], input=page_js, capture_output=True, text=True, check=True
        ).stdout
        assert "All records counted here were accepted." in text
        assert "Every record counted here is self-attested" in text


def test_a_record_whose_key_this_page_lacks_is_not_checked(tmp_path):
    """An ML-DSA record names its key by thumbprint, and the page holds no
    keys: the library answers ``invalid`` (envelope_key_unresolved), which says
    nothing about the signature."""
    script = (
        "const vm=require('vm');const src=require('fs').readFileSync(0,'utf8');"
        "const answers=JSON.parse(process.argv[1]);"
        "const AacCrypto={probeEd25519:async()=>true,verifyRecordSignature:async(r)=>{"
        "if(!answers[r.i])throw new Error('unreadable');return answers[r.i];}};"
        "const grade=vm.runInNewContext('function unwrapEnvelope(c){return c}'+src+';gradeProducerSignatures',{AacCrypto});"
        "grade([{i:0},{i:1},{i:2}]).then(g=>console.log(JSON.stringify(g)))"
    )
    answers = [
        {"verdict": "invalid", "messages": ["x: producer envelope key not resolved (envelope_key_unresolved): y"]},
        {"verdict": "invalid", "messages": ["x: self-attested Ed25519 signature does not verify against key_id"]},
        None,
    ]
    out = subprocess.run(
        ["node", "-e", script, json.dumps(answers)], input=SIGNATURE_JS, capture_output=True, text=True, check=True
    ).stdout
    assert json.loads(out) == ["unchecked", "invalid", "unchecked"]


def test_the_downloaded_copy_applies_the_rule_to_its_embedded_bundle(tmp_path):
    unsigned = _unsigned()
    fragment = base64.urlsafe_b64encode(
        json.dumps(_bundle(SIGNED, unsigned), sort_keys=True, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    html = render_bundle_page(offline=True).replace("@@BUNDLE_FRAGMENT@@", fragment, 1)
    page = _open(tmp_path, tuple(re.findall(r"<script>(.*?)</script>", html, flags=re.S)), embedded=True)
    assert f"is not counted: {unsigned['capsule_id'][:16]}." in _summary(page)
    assert _notes(page) == ["✓ verifies", "– unsigned, not verified evidence"]


def test_a_record_with_an_unusable_capsule_id_is_not_counted(tmp_path):
    renamed = {**_unsigned(), "capsule_id": "constructor"}
    page = _open(tmp_path, HOSTED, bundle=_bundle({**SIGNED, "capsule_id": "not-an-id"}, renamed))
    assert "accepted" not in _summary(page) and "self-attested" not in _summary(page)
    assert "✓ verifies" not in page["recordsTableContent"]
    # with the root intact, a record outside its tree is still listed
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, renamed))
    outside = page["recordsTableContent"].split("Not reached from the root")[1]
    assert "constructor" in outside and "✕ no usable capsule_id" in outside


def test_only_the_altered_copy_of_an_id_is_marked_altered(tmp_path):
    altered = {**SIGNED, "action_id": "changed-after-signing", "action_type": "act"}
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, altered))
    first, second = _notes(page)[0].split("; ")
    assert second.startswith("record 2 act: ")
    assert first == "record 1 fyi: ✓ verifies" and "✓" not in second
    assert _summary(page).startswith("1 record, ")


@pytest.mark.parametrize("runtime", ["noEd25519", "noSubtle"])
def test_a_browser_that_cannot_verify_says_not_checked_on_the_witness_card(tmp_path, runtime):
    page = _open(tmp_path, HOSTED, bundle=FIXTURE, ids=[*IDS, "witnessMount"], **{runtime: True})
    assert "Checkpoint signature not checked" in page["witnessMount"]
    assert "FAILED" not in page["witnessMount"] and "does not verify" not in page["witnessMount"]


@pytest.mark.parametrize("record, ok, status", [
    (SIGNED, True, "pass"),
    ({**SIGNED, "capsule_id": "d" * 64}, True, "fail"),  # signed; the id alone was swapped
    (SIGNED, False, "skip"),
    (_unsigned(), True, "skip"),
])
def test_the_page_draws_the_cross_check_verdict(tmp_path, record, ok, status):
    bundle = {**_bundle(record), "verification": {record["capsule_id"]: {"ok": ok}}}
    assert _row(_open(tmp_path, HOSTED, bundle=bundle), "Cross-check")[0] == status
