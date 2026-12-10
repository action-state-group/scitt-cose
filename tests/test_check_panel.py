# SPDX-License-Identifier: Apache-2.0
"""The check panel shows the record on the page, and Integrity never passes a
record that has no usable capsule_id (issue #152)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_unsigned_records import (  # noqa: F401
    HOSTED,
    SIGNED,
    _bundle,
    _open,
    _row,
    _unsigned,
    pytestmark,
)

from hosted_profiles.hosted import AAC_CRYPTO_JS, CAPSULE_JS

CAPSULE = (AAC_CRYPTO_JS, CAPSULE_JS)
URL_ID = SIGNED["capsule_id"]
OTHER = _unsigned("act-other")  # a sound record under another id
ANCHORED = {"anchored": True, "receipt_verified": True, "log_index": 1, "rung": None}
BAD_IDS = [{}, {"capsule_id": 7}, {"capsule_id": "abc"}, {"capsule_id": {"toString": None}}]
MANDATES = [json.loads(p.read_text()) for p in sorted((Path(__file__).parent / "fixtures" / "mm").glob("*.json"))
            if p.name == "demo.aep.json" or p.name.startswith("ear-")]
UNUSABLE = "capsule_id is missing or not 64 hex characters"


def _paste(value):
    return {"paste": json.dumps(value)}


@pytest.mark.parametrize("fragment", [None, {"x": 1}, [{"x": 1}]], ids=["no-fragment", "unknown", "unknown-bundle"])
def test_a_paste_draws_the_panel_for_the_pasted_record(tmp_path, fragment):
    op = {} if fragment is None else {"fragment": fragment}
    page = _open(tmp_path, CAPSULE, steps=[_paste(SIGNED)], **op)
    assert page["ritualDisplay"] == "block"
    assert _row(page, "Integrity") == ("pass", "every record matches its fingerprint")
    assert SIGNED["action_type"] in page["ritualMount"]


@pytest.mark.parametrize("value", [[], True, None, "text"])
def test_a_paste_that_is_no_record_leaves_no_panel(tmp_path, value):
    # the anchor call answers after the paste: it must not redraw the fragment
    page = _open(tmp_path, CAPSULE, fragment={"x": 1}, capsuleId=URL_ID,
                 steps=[_paste(value), {"anchor": ANCHORED}])
    assert page["ritualDisplay"] == "none"


@pytest.mark.parametrize("anchor_first", [True, False], ids=["answer-then-paste", "paste-then-answer"])
def test_the_witness_row_speaks_only_for_the_urls_own_record(tmp_path, anchor_first):
    def witness(record):
        steps = [{"anchor": ANCHORED}, _paste(record)]
        if not anchor_first:
            steps.reverse()
        page = _open(tmp_path, CAPSULE, fragment={"x": 1}, capsuleId=URL_ID, steps=steps)
        assert record["capsule_id"][:12] in page["ritualMount"]  # the pasted record's table
        return _row(page, "Witness")

    assert witness(SIGNED)[0] == "pass"
    altered = {**SIGNED, "action_type": "act-altered"}
    for record in (altered, OTHER):
        status, detail = witness(record)
        assert status == "skip" and detail.startswith("witnessed 0 of 1"), detail


@pytest.mark.parametrize("pasted", [OTHER, []], ids=["another-record", "no-record"])
def test_a_render_overtaken_by_a_paste_writes_nothing(tmp_path, pasted):
    # the fragment's redraw is under way when the paste happens, and ends after it
    page = _open(tmp_path, CAPSULE, fragment={"action_type": "act-old"}, capsuleId=URL_ID,
                 steps=[{"holdRender": True}, {"anchor": ANCHORED}, _paste(pasted), {"release": True}])
    assert "act-old" not in page["ritualMount"] or page["ritualDisplay"] == "none"
    if pasted:
        assert OTHER["capsule_id"][:12] in page["ritualMount"]


def test_the_anchor_answer_is_kept_when_the_first_body_shown_is_altered(tmp_path):
    altered = {**SIGNED, "action_type": "act-altered"}
    page = _open(tmp_path, CAPSULE, fragment=[altered, SIGNED], capsuleId=URL_ID,
                 steps=[{"anchor": ANCHORED}])
    assert _row(page, "Witness")[1].startswith("witnessed 1 of 2")


@pytest.mark.parametrize("bad", BAD_IDS)
def test_capsule_page_fails_integrity_and_names_the_record(tmp_path, bad):
    record = {"action_type": "act-bad", **bad}
    for records in ([SIGNED, record], [{"capsule": record}]):
        page = _open(tmp_path, CAPSULE, records=records)
        status, detail = _row(page, "Integrity")
        assert status == "fail"
        assert detail.startswith(f"record {len(records)}: {UNUSABLE}"), detail


@pytest.mark.parametrize("bad", BAD_IDS)
def test_bundle_page_fails_integrity_and_names_the_record(tmp_path, bad):
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, {"action_type": "act-bad", **bad}))
    status, detail = _row(page, "Integrity")
    assert status == "fail"
    assert detail.startswith(f"record 2: {UNUSABLE}"), detail
    assert "act-bad" in page["recordsTableContent"]


@pytest.mark.parametrize("extra", [
    {"buyer_capsule": {}},
    {"buyer_capsule": True, "seller_capsule": True},
    {"buyer_capsule": {}, "seller_capsule": {}},
    {"buyer_capsule": {"capsule_id": None}, "seller_capsule": {"capsule_id": None}},
    {"buyer_capsule": {}, "seller_capsule": {}, "capsule_id": "abc"},
    {"vct": "https://vocab.tyche.institute/vct/machine-mandate", "capsule_id": "abc"},
])
def test_an_exempt_looking_field_does_not_excuse_a_bad_id(tmp_path, extra):
    record = {"action_type": "act-bad", **extra}
    page = _open(tmp_path, CAPSULE, records=[record])
    assert _row(page, "Integrity")[0] == "fail"
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, record))
    assert _row(page, "Integrity")[0] == "fail"


@pytest.mark.parametrize("fragment", ["opaque", 7, True])
def test_a_fragment_that_is_no_object_still_gets_a_panel(tmp_path, fragment):
    page = _open(tmp_path, CAPSULE, records=fragment)
    assert _row(page, "Integrity")[0] == "fail"


def test_a_bad_id_beside_a_chain_gap_still_shows_the_panel(tmp_path):
    record = {"capsule_id": 7, "action_type": "act-bad", "chain": {"parent_capsule_id": "d" * 64}}
    page = _open(tmp_path, CAPSULE, records=[SIGNED, record])
    assert _row(page, "Integrity")[0] == "fail"
    assert _row(page, "Sequence")[0] == "fail"


@pytest.mark.parametrize("scripts", [CAPSULE, HOSTED], ids=["capsule", "bundle"])
def test_a_signed_record_with_no_usable_id_is_not_called_a_mismatch(tmp_path, scripts):
    # the fixture's record, signed as it is, over a body that states no usable id
    record = {k: v for k, v in SIGNED.items() if k != "capsule_id"}
    op = {"records": [SIGNED, record]} if scripts is CAPSULE else {"bundle": _bundle(SIGNED, record)}
    page = _open(tmp_path, scripts, **op)
    assert "1 record has no usable capsule_id and is not counted: record 2." in page["ritualMount"]
    assert "does not match its capsule_id" not in page["ritualMount"]
    table = page["ritualMount"] if scripts is CAPSULE else page["recordsTableContent"]
    assert "no usable capsule_id, not verified evidence" in table
    assert "digest_mismatch" not in table


def test_an_altered_record_and_an_unusable_one_are_both_named(tmp_path):
    altered = {**SIGNED, "action_type": "act-altered"}
    page = _open(tmp_path, CAPSULE, records=[altered, {"action_type": "act-bad"}])
    status, detail = _row(page, "Integrity")
    assert status == "fail"
    assert detail.startswith("capsule_id does not match") and f"record 2: {UNUSABLE}" in detail


@pytest.mark.parametrize("record", [
    {"buyer_capsule": {"capsule_id": "b" * 64}, "seller_capsule": {"capsule_id": "c" * 64}},
    {"vct": "https://vocab.tyche.institute/vct/machine-mandate"},
    *MANDATES,
])
def test_inputs_that_carry_no_capsule_id_by_design_still_pass(tmp_path, record):
    page = _open(tmp_path, CAPSULE, records=[record])
    assert _row(page, "Integrity")[0] == "pass"
    if "submods" in record:
        return  # a veraison EAR holds integers /bundle's canonical form refuses to carry
    page = _open(tmp_path, HOSTED, bundle=_bundle(SIGNED, record))
    assert _row(page, "Integrity")[0] == "pass"
