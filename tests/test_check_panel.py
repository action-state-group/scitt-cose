# SPDX-License-Identifier: Apache-2.0
"""The check panel shows the record on the page, and Integrity never passes a
record that has no usable capsule_id (issue #152)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_unsigned_records import (  # noqa: F401
    HOSTED,
    SIGNED,
    _bundle,
    _capsule_id,
    _open,
    _row,
    _unsigned,
    pytestmark,
)

from hosted_profiles.hosted import AAC_CRYPTO_JS, CAPSULE_JS
from hosted_profiles.machine_mandate import is_machine_mandate

CAPSULE = (AAC_CRYPTO_JS, CAPSULE_JS)
URL_ID = SIGNED["capsule_id"]
OTHER = _unsigned("act-other")  # a sound record under another id
ANCHORED = {"anchored": True, "receipt_verified": True, "log_index": 1, "rung": None}
BAD_IDS = [{}, {"capsule_id": 7}, {"capsule_id": "abc"}, {"capsule_id": {"toString": None}}]
MANDATES = [json.loads(p.read_text()) for p in sorted((Path(__file__).parent / "fixtures" / "mm").glob("*.json"))
            if p.name == "demo.aep.json" or p.name.startswith("ear-")]
UNUSABLE = "capsule_id is missing or not 64 hex characters"
NOTHING_TO_COMPARE = "not checked — 1 record carries no capsule_id, so there is no fingerprint to compare"


def _paste(value):
    return {"paste": json.dumps(value)}


@pytest.mark.parametrize("fragment", [None, {"x": 1}, [{"x": 1}]], ids=["no-fragment", "unknown", "unknown-bundle"])
def test_a_paste_draws_the_panel_for_the_pasted_record(tmp_path, fragment):
    op = {} if fragment is None else {"fragment": fragment}
    page = _open(tmp_path, CAPSULE, steps=[_paste(SIGNED)], **op)
    assert page["ritualDisplay"] == "block"
    assert _row(page, "Integrity") == ("pass", "every record matches its fingerprint")
    assert SIGNED["action_type"] in page["ritualMount"]


@pytest.mark.parametrize("value", [[], True, "text"])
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


def test_a_binding_of_bare_ids_is_not_checked(tmp_path):
    record = {"buyer_capsule": {"capsule_id": "b" * 64}, "seller_capsule": {"capsule_id": "c" * 64}}
    for page in (_open(tmp_path, CAPSULE, steps=[_paste(record)]),
                 _open(tmp_path, HOSTED, steps=[_paste(_bundle(SIGNED, record))])):
        assert _row(page, "Integrity") == (
            "skip", "not checked — a side of this two-party record carries only its capsule_id, so there is no body to compare")


@pytest.mark.parametrize("record", [
    {"vct": "https://vocab.tyche.institute/vct/machine-mandate"},
    *MANDATES,
])
def test_a_mandate_has_nothing_to_compare_and_never_passes(tmp_path, record):
    page = _open(tmp_path, CAPSULE, steps=[_paste(record)])
    assert _row(page, "Integrity") == ("skip", NOTHING_TO_COMPARE)
    page = _open(tmp_path, HOSTED, steps=[_paste(_bundle(SIGNED, record))])
    assert _row(page, "Integrity") == ("skip", NOTHING_TO_COMPARE)


def test_two_mandates_are_counted(tmp_path):
    page = _open(tmp_path, HOSTED, steps=[_paste(_bundle(SIGNED, *MANDATES[:2]))])
    assert _row(page, "Integrity") == (
        "skip", "not checked — 2 records carry no capsule_id, so there is no fingerprint to compare")


def test_a_failure_wins_over_a_mandate_with_nothing_to_compare(tmp_path):
    altered = {**SIGNED, "action_type": "act-altered"}
    page = _open(tmp_path, HOSTED, steps=[_paste(_bundle(altered, MANDATES[0]))])
    assert _row(page, "Integrity")[0] == "fail"


MM_FILES = {p.stem: p.read_text() for p in sorted((Path(__file__).parent / "fixtures" / "mm").glob("*.json"))}
BIG = "2312897626142815700"  # an EAR's firmware-version: JavaScript rounds it and its neighbours alike


def _edit(name, old, new):
    assert MM_FILES[name].count(old) == 1
    return MM_FILES[name].replace(old, new)


# each is one pinned file with one value changed
ALTERED = {
    "aep-iss": _edit("demo.aep", "aep-demo/veraison-presentation", "someone-else"),
    "aep-integer-as-float": _edit("demo.aep", "1782878400", "1782878400.0"),
    "ear-a-big-integer": _edit("ear-A_good_fresh", BIG, BIG[:-1] + "1"),
    "ear-b-big-integer": _edit("ear-B_outcome_swapped", BIG, BIG[:-1] + "1"),
}
INPUTS = {**MM_FILES, **ALTERED}


def _bundle_text(record_text):
    """A bundle holding SIGNED and the record, its source text untouched."""
    return json.dumps(_bundle(SIGNED, "@@")).replace('"@@"', record_text)


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def _b64u(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


# every way input reaches a page: (scripts, how to hand it the record's text)
ENTRIES = {
    "capsule-paste": (CAPSULE, lambda t: {"steps": [{"paste": t}]}),
    "capsule-link": (CAPSULE, lambda t: {"hash": _b64(t)}),
    "capsule-chain-link": (CAPSULE, lambda t: {"hash": _b64(f"[{json.dumps(SIGNED)},{t}]")}),
    "bundle-paste": (HOSTED, lambda t: {"steps": [{"paste": _bundle_text(t)}]}),
    "bundle-link": (HOSTED, lambda t: {"hash": _b64u(_bundle_text(t))}),
    "bundle-dropped-json": (HOSTED, lambda t: {"dropped": _bundle_text(t)}),
    "bundle-dropped-page": (HOSTED, lambda t: {"dropped": f"<script>window.__BUNDLE__ = {_bundle_text(t)};</script>"}),
}


def _assert_recognised(page, expected):
    status, detail = _row(page, "Integrity")
    if expected:
        assert (status, detail) == ("skip", NOTHING_TO_COMPARE)
    else:
        assert status == "fail" and UNUSABLE in detail, detail


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("name", INPUTS)
def test_a_page_recognises_a_mandate_exactly_when_python_does(tmp_path, name, entry):
    expected = is_machine_mandate(json.loads(INPUTS[name]))
    assert expected == (name in MM_FILES)
    scripts, op = ENTRIES[entry]
    _assert_recognised(_open(tmp_path, scripts, **op(INPUTS[name])), expected)


@pytest.mark.parametrize("record", [
    # thousands of escapes in one string: a backtracking tokenizer overflows
    '{"action_type":"act-large","note":"' + "\\\\" * 4_000_000 + '"}',
    '{"eat_profile":"x","deep":' + "[" * 20_000 + "]" * 20_000 + "}",
], ids=["large-string", "deep-nesting"])
def test_a_large_or_deep_input_still_gets_its_integrity_result(tmp_path, record):
    page = _open(tmp_path, HOSTED, dropped=_bundle_text(record))
    _assert_recognised(page, False)


@pytest.mark.parametrize("name", ["ear-A_good_fresh", "ear-a-big-integer"])
def test_a_link_keeps_the_same_file_beside_a_deeply_nested_record(tmp_path, name):
    deep = '{"deep":' + "[" * 20_000 + "]" * 20_000 + "}"
    first = _open(tmp_path, HOSTED, dropped=_bundle_text(f"{INPUTS[name]},{deep}"))
    reopened = _open(tmp_path, HOSTED, hash=first["url"].split("#", 1)[1])
    detail = _row(reopened, "Integrity")[1]
    # record 3 is the deep one; record 2 is named only if it was altered
    assert detail.startswith("record 3:" if name in MM_FILES else "records 2, 3:"), detail


@pytest.mark.parametrize("name", ["ear-A_good_fresh", "ear-a-big-integer"])
@pytest.mark.parametrize("entry", ["capsule-paste", "capsule-chain-link", "bundle-paste", "bundle-dropped-json"])
def test_a_link_the_page_writes_carries_the_same_file(tmp_path, entry, name):
    scripts, op = ENTRIES[entry]
    op = op(INPUTS[name])
    button = "copyLinkBtn" if scripts is HOSTED else "linkBtn"
    page = _open(tmp_path, scripts, **{**op, "steps": [*op.get("steps", []), {"click": button}]})
    if entry == "capsule-paste" and name in ALTERED:
        assert page["url"] == ""  # an unrecognised input gets no link at all
        return
    links = [page["copied"]]
    if entry != "capsule-chain-link":  # that page leaves the address it was opened with
        links.append(page["url"])
    for link in links:
        reopened = _open(tmp_path, scripts, hash=link.split("#", 1)[1])
        _assert_recognised(reopened, name in MM_FILES)


# ---------- the record detail follows the selection (issue #158) ----------

UNKNOWN = {"x": 1}  # no renderer
NOTICE = "This page does not recognise this record's profile, so it cannot show its details."
RECEIPT_ROW = "tamper-evident-log"
DETAIL = ["graphContent", "privlogContent", "regPanelMount", "chainPos"]
SECTIONS = ["graphSection", "privlogSection", "regPanelSection"]


def _child(parent):
    record = _unsigned("act-child")
    record["chain"] = {"parent_capsule_id": parent["capsule_id"]}
    record["capsule_id"] = _capsule_id(record)
    return record


def _chain(tmp_path, records, *steps, **op):
    return _open(tmp_path, CAPSULE, fragment=list(records), ids=["ritualMount", *DETAIL], steps=list(steps), **op)


def _assert_unrecognised(view):
    assert NOTICE in view["graphContent"] and SIGNED["capsule_id"] not in view["graphContent"]
    assert view["privlogContent"] == "" and view["regPanelMount"] == ""
    assert [view["display"][s] for s in SECTIONS] == ["block", "none", "none"]


def _assert_detail_of(view, record):
    assert record["capsule_id"] in view["graphContent"] and NOTICE not in view["graphContent"]
    assert view["privlogContent"] and view["regPanelMount"]
    assert [view["display"][s] for s in SECTIONS] == ["block", "block", "block"]


@pytest.mark.parametrize("away,back", [
    ({"row": 1}, {"row": 0}),
    ({"click": "chainNextBtn"}, {"click": "chainPrevBtn"}),
], ids=["rows", "previous-next"])
def test_an_unrecognised_record_shows_nothing_of_the_one_before(tmp_path, away, back):
    page = _chain(tmp_path, [SIGNED, UNKNOWN], {"snapshot": True}, away, {"snapshot": True}, back)
    before, there = page["snapshots"]
    _assert_detail_of(before, SIGNED)
    _assert_unrecognised(there)
    _assert_detail_of(page, SIGNED)


def test_an_unrecognised_first_record_says_so(tmp_path):
    page = _chain(tmp_path, [UNKNOWN, SIGNED], {"snapshot": True}, {"click": "chainNextBtn"})
    _assert_unrecognised(page["snapshots"][0])
    _assert_detail_of(page, SIGNED)


def test_a_graph_node_still_selects_the_record_it_names(tmp_path):
    page = _chain(tmp_path, [SIGNED, _child(SIGNED)], {"row": 1}, {"node": SIGNED["capsule_id"]})
    assert page["chainPos"] == "1 of 2"
    _assert_detail_of(page, SIGNED)


def test_a_render_that_ends_after_the_move_writes_nothing(tmp_path):
    page = _chain(tmp_path, [UNKNOWN, SIGNED], {"holdDetail": True}, {"row": 1}, {"row": 0},
                  {"releaseDetail": True}, {"snapshot": True}, {"row": 1})
    _assert_unrecognised(page["snapshots"][0])
    _assert_detail_of(page, SIGNED)


def test_a_mandate_does_not_keep_the_privilege_log_of_the_record_before(tmp_path):
    page = _chain(tmp_path, [SIGNED, MANDATES[0]], {"row": 1})
    assert page["privlogContent"] == "" and page["display"]["privlogSection"] == "none"


@pytest.mark.parametrize("answered_on", [0, 1, 2, 3], ids=["its-record", "unrecognised", "another-record", "altered"])
def test_the_receipt_rows_go_only_to_the_urls_record(tmp_path, answered_on):
    altered = {**SIGNED, "action_type": "act-altered"}  # the URL's id on another body
    records = [SIGNED, UNKNOWN, OTHER, altered]
    # the first look is taken as the answer lands, before anything is selected again
    steps = [{"row": answered_on}, {"anchor": ANCHORED}, {"snapshot": True}]
    for i in range(len(records)):
        steps += [{"row": i}, {"snapshot": True}]
    landed, own, unknown, other, changed = _chain(tmp_path, records, *steps, capsuleId=URL_ID)["snapshots"]
    assert (RECEIPT_ROW in landed["regPanelMount"]) == (answered_on == 0)
    assert RECEIPT_ROW in own["regPanelMount"]
    _assert_unrecognised(unknown)
    for view in (other, changed):
        assert view["regPanelMount"] and RECEIPT_ROW not in view["regPanelMount"]


# ---------- the anchor banner is about the URL's record (issue #161) ----------

URL_ID_ALTERED = {**SIGNED, "action_type": "act-altered"}  # the URL's id on another body
GREEN, MISMATCH, UNCHECKED = "inclusion proof verified", "CAPSULE ID MISMATCH", "In the anchor log, not checked here"


def _banner(tmp_path, *steps, **op):
    page = _open(tmp_path, CAPSULE, ids=["anchorBanner"], capsuleId=URL_ID, steps=list(steps), **op)
    return page["anchorBanner"]


def _assert_banner(banner, expected):
    assert [s for s in (GREEN, MISMATCH, UNCHECKED) if s in banner] == [expected], banner


@pytest.mark.parametrize("records,moves,expected", [
    ([URL_ID_ALTERED, OTHER], [{"row": 1}], MISMATCH),
    ([OTHER, URL_ID_ALTERED], [], MISMATCH),
    ([SIGNED, URL_ID_ALTERED], [], MISMATCH),
    ([{**OTHER, "action_type": "act-changed"}, SIGNED], [], GREEN),
    ([SIGNED, OTHER], [{"row": 1}], GREEN),
    ([OTHER], [], UNCHECKED),
], ids=["moved-off-altered", "altered-not-first", "one-copy-altered", "sound-not-first",
        "moved-off-sound", "absent"])
def test_the_banner_judges_the_urls_record_whatever_is_selected(tmp_path, records, moves, expected):
    _assert_banner(_banner(tmp_path, *moves, {"anchor": ANCHORED}, records=records), expected)


@pytest.mark.parametrize("anchor_first", [True, False], ids=["answer-then-paste", "paste-then-answer"])
@pytest.mark.parametrize("pasted,expected", [
    (URL_ID_ALTERED, MISMATCH), (OTHER, UNCHECKED), ({"x": 1}, UNCHECKED), ([URL_ID_ALTERED], UNCHECKED), (SIGNED, GREEN),
], ids=["altered", "another-record", "unknown", "a-list", "the-same"])
def test_a_paste_has_the_banner_judged_again(tmp_path, anchor_first, pasted, expected):
    steps = [{"anchor": ANCHORED}, _paste(pasted)]
    if not anchor_first:
        steps.reverse()
    _assert_banner(_banner(tmp_path, *steps, fragment=SIGNED), expected)


def test_a_body_that_cannot_be_checked_gets_no_green_banner(tmp_path):
    _assert_banner(_banner(tmp_path, {"anchor": ANCHORED}, fragment=SIGNED, noSubtle=True), UNCHECKED)


def test_with_no_body_the_banner_still_reports_the_log_entry(tmp_path):
    _assert_banner(_banner(tmp_path, {"anchor": ANCHORED}), GREEN)


# ---------- a chain with a null entry is refused whole (issue #166) ----------


@pytest.mark.parametrize("fragment", [
    [SIGNED, None], [None, SIGNED], {"bundle": [SIGNED, None]},
], ids=["null-last", "null-first", "wrapped"])
def test_a_chain_with_a_null_entry_is_refused(tmp_path, fragment):
    page = _open(tmp_path, CAPSULE, fragment=fragment, capsuleId=URL_ID,
                 ids=["parseErr", "ritualMount", "chainTableContent", "anchorBanner"],
                 steps=[{"anchor": ANCHORED}])
    assert page["parseErr"] == "Chain not loaded: it holds a null entry."
    assert page["ritualMount"] == page["chainTableContent"] == ""
    _assert_banner(page["anchorBanner"], UNCHECKED)


@pytest.mark.parametrize("answer_first", [True, False], ids=["answer-then-paste", "paste-then-answer"])
def test_a_pasted_null_is_refused_and_changes_nothing(tmp_path, answer_first):
    steps = [{"anchor": ANCHORED}, _paste(None)]
    if not answer_first:
        steps.reverse()
    page = _open(tmp_path, CAPSULE, fragment=URL_ID_ALTERED, capsuleId=URL_ID,
                 ids=["parseErr", "anchorBanner"], steps=steps)
    assert page["parseErr"] == "Record not loaded: it is null."
    _assert_banner(page["anchorBanner"], MISMATCH)


def test_a_null_link_is_refused(tmp_path):
    page = _open(tmp_path, CAPSULE, records=None, hash="bnVsbA==", capsuleId=URL_ID,
                 ids=["parseErr", "anchorBanner"], steps=[{"anchor": ANCHORED}])
    assert page["parseErr"] == "Record not loaded: it is null."
    _assert_banner(page["anchorBanner"], UNCHECKED)


def test_an_altered_copy_under_the_id_in_capitals_fails_the_banner(tmp_path):
    capitals = {**URL_ID_ALTERED, "capsule_id": URL_ID.upper()}
    _assert_banner(_banner(tmp_path, {"anchor": ANCHORED}, records=[SIGNED, capitals]), MISMATCH)


def test_the_log_index_is_written_as_text(tmp_path):
    for fragment in (SIGNED, OTHER):
        banner = _banner(tmp_path, {"anchor": {**ANCHORED, "log_index": "<em>1</em>"}}, fragment=fragment)
        assert "<em>" not in banner and "&lt;em&gt;" in banner


# ---------- a format this page cannot check is not a mismatch (issue #168) ----------

OLD = {**SIGNED, "format_version": "2"}  # the URL's id on a record of another format
NOT_CHECKED = "Not checked: unsupported record format."
OLD_DETAIL = 'not checked — 1 record uses a format this page does not support (format_version "2")'
DETAIL_IDS = ["anchorBanner", "ritualMount", "recordsTableContent", "completenessMount", "privlogContent"]


def _v(tmp_path, record, **op):
    return _open(tmp_path, CAPSULE, ids=DETAIL_IDS, capsuleId=record.get("capsule_id", URL_ID),
                 fragment=record, steps=[{"anchor": ANCHORED}], **op)


def _nothing_called_altered(page):
    text = " ".join(page.get(i, "") for i in DETAIL_IDS)
    for claim in ("MISMATCH", "digest_mismatch", "does not hash", "has been altered", "✓ match"):
        assert claim not in text, claim


def test_capsule_page_says_it_cannot_check_another_format(tmp_path):
    page = _v(tmp_path, OLD)
    banner = page["anchorBanner"]
    assert NOT_CHECKED in banner and 'format_version "2"' in banner, banner
    assert "holds the id in this address" in banner and GREEN not in banner and "✓" not in banner
    assert _row(page, "Integrity") == ("skip", OLD_DETAIL)
    assert _row(page, "Witness")[0] != "pass"
    assert _row(page, "Producer signatures")[0] == "skip"
    assert "unsupported format, not checked" in page["ritualMount"]
    assert "1 record uses a format this page does not support and is not counted: " in page["ritualMount"]
    assert "ritual-fail" not in page["ritualMount"]
    _nothing_called_altered(page)


def test_bundle_page_says_it_cannot_check_another_format(tmp_path):
    page = _open(tmp_path, HOSTED, bundle=_bundle(OLD))
    assert _row(page, "Integrity") == ("skip", OLD_DETAIL)
    status, detail = _row(page, "Range membership")
    assert status == "skip" and detail.endswith("were not evaluated"), detail
    assert "– unsupported format, not checked" in page["recordsTableContent"]
    assert "ritual-fail" not in page["ritualMount"]
    _nothing_called_altered({**page, "anchorBanner": "", "privlogContent": ""})


def test_two_old_records_are_counted_in_the_plural(tmp_path):
    other = {**OTHER, "format_version": "3"}
    page = _open(tmp_path, HOSTED, bundle=_bundle(OLD, other))
    assert _row(page, "Integrity") == (
        "skip", 'not checked — 2 records use a format this page does not support (format_version "2", "3")')
    assert "2 records use a format this page does not support and are not counted: " in page["ritualMount"]


@pytest.mark.parametrize("old", [True, False], ids=["old-first", "altered-first"])
def test_an_old_record_does_not_hide_an_altered_one(tmp_path, old):
    altered = {**OTHER, "action_type": "act-altered"}
    records = [OLD, altered] if old else [altered, OLD]
    for scripts, op in ((CAPSULE, {"records": records}), (HOSTED, {"bundle": _bundle(*records)})):
        page = _open(tmp_path, scripts, **op)
        status, detail = _row(page, "Integrity")
        assert status == "fail" and "does not match the recomputed digest" in detail, detail


def test_a_checked_copy_under_the_same_id_still_speaks(tmp_path):
    page = _open(tmp_path, CAPSULE, ids=DETAIL_IDS, capsuleId=URL_ID, records=[SIGNED, OLD],
                 steps=[{"anchor": ANCHORED}])
    assert GREEN in page["anchorBanner"]
    assert _row(page, "Integrity") == ("skip", OLD_DETAIL)


def _disclosing(format_version):
    digest = hashlib.sha256(json.dumps("published payload").encode()).hexdigest()
    record = {**_unsigned("act-discloses"), "format_version": format_version,
              "model_attestation": {"compute_attestation": {"agent_input_digest": digest}}}
    record["capsule_id"] = _capsule_id(record)
    return record


@pytest.mark.parametrize("payload", ["published payload", "different payload"], ids=["matching", "differing"])
def test_a_disclosure_on_another_format_is_neither_a_match_nor_a_mismatch(tmp_path, payload):
    record = _disclosing("2")
    envelope = {"capsule": record, "disclosures": {"agent_input": payload}}
    bundle = _bundle(record)
    bundle["disclosures"] = {record["capsule_id"]: {"agent_input": payload}}
    for scripts, op in ((CAPSULE, {"fragment": envelope}), (HOSTED, {"bundle": bundle})):
        page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
        assert "REVEALED · not checked: unsupported record format" in page["privlogContent"]
        assert _row(page, "Integrity") == ("skip", OLD_DETAIL)
        _nothing_called_altered(page)


def test_a_differing_disclosure_on_format_4_still_fails(tmp_path):
    record = _disclosing("4")
    bundle = _bundle(record)
    bundle["disclosures"] = {record["capsule_id"]: {"agent_input": "different payload"}}
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, bundle=bundle)
    assert _row(page, "Integrity")[0] == "fail"
    assert "MISMATCH" in page["privlogContent"]


def _invalid(**change):
    record = {**_unsigned("act-invalid"), **change}
    record = {k: v for k, v in record.items() if v is not None}
    record["capsule_id"] = _capsule_id(record)
    return record


@pytest.mark.parametrize("record", [
    _invalid(timestamp=None), _invalid(format_version=None), _invalid(format_version=4),
], ids=["no-timestamp", "no-format-version", "numeric-format-version"])
def test_an_invalid_record_fails_without_being_called_altered(tmp_path, record):
    page = _v(tmp_path, record)
    status, detail = _row(page, "Integrity")
    assert status == "fail"
    assert detail.startswith('record is not a valid format_version "4" record: '), detail
    assert detail.endswith(", but the record is invalid."), detail
    assert "INVALID RECORD" in page["anchorBanner"] and GREEN not in page["anchorBanner"]
    _nothing_called_altered(page)


def test_an_invalid_record_whose_body_matches_says_so(tmp_path):
    page = _v(tmp_path, _invalid(timestamp=None))
    assert "Its body matches its capsule_id, but the record is invalid." in _row(page, "Integrity")[1]


def test_with_no_webcrypto_integrity_is_not_a_pass(tmp_path):
    page = _open(tmp_path, CAPSULE, records=[SIGNED], noSubtle=True)
    assert _row(page, "Integrity") == ("skip", "not checked — this browser cannot compute the digest")


@pytest.mark.parametrize("change", [
    {"constraints": {"a": 1}}, {"constraints": [None]}, {"references": {"a": 1}},
], ids=["constraints-object", "constraints-null", "references-object"])
def test_another_formats_shapes_do_not_stop_the_page(tmp_path, change):
    record = {**OLD, **change}
    for scripts, op in ((CAPSULE, {"records": [record]}), (HOSTED, {"bundle": _bundle(record)})):
        assert _row(_open(tmp_path, scripts, **op), "Integrity") == ("skip", OLD_DETAIL)


def test_unchecked_records_do_not_make_sequence_green(tmp_path):
    child = {**OTHER, "format_version": "2", "chain": {"parent_capsule_id": URL_ID}}
    for scripts, op in ((CAPSULE, {"records": [OLD, child]}), (HOSTED, {"bundle": _bundle(OLD, child)})):
        page = _open(tmp_path, scripts, **op)
        assert _row(page, "Sequence")[0] == "skip"
        assert "ritual-pass" not in page["ritualMount"]


def test_an_old_record_does_not_hide_a_bad_certificate(tmp_path):
    bundle = _bundle(SIGNED, {**OTHER, "format_version": "2"})
    bundle["completeness_certificate"] = {}
    status, detail = _row(_open(tmp_path, HOSTED, bundle=bundle), "Range membership")
    assert status == "fail" and "completeness_certificate_invalid" in detail, detail


def test_a_capsule_id_in_capitals_is_invalid_not_altered(tmp_path):
    page = _v(tmp_path, {**SIGNED, "capsule_id": URL_ID.upper()})
    assert _row(page, "Integrity")[1].startswith(
        'record is not a valid format_version "4" record: capsule_id is not lowercase hex')
    _nothing_called_altered(page)


def test_the_invalid_reason_is_the_errors_own_words(tmp_path):
    detail = _row(_v(tmp_path, _invalid(timestamp=None)), "Integrity")[1]
    assert "timestamp" in detail.split(": ", 1)[1], detail


@pytest.mark.parametrize("change", [
    {"timestamp": 7}, {"action_type": {"toString": None}}, {"disposition": "x"}, {"chain": 7},
    {"references": [{"digest": 7, "type": "agent-action-capsule"}]}, {"model_attestation": 7},
], ids=["timestamp", "action-type", "disposition", "chain", "reference-digest", "model-attestation"])
def test_no_field_type_of_another_format_stops_the_page(tmp_path, change):
    record = {**OLD, **change}
    bundle = {**_bundle(record), "root": URL_ID}
    for scripts, op in ((CAPSULE, {"records": [record]}), (CAPSULE, {"fragment": record}), (HOSTED, {"bundle": bundle})):
        assert _row(_open(tmp_path, scripts, **op), "Integrity") == ("skip", OLD_DETAIL)


@pytest.mark.parametrize("parent", [URL_ID, "d" * 64], ids=["parent-present", "parent-absent"])
@pytest.mark.parametrize("own_id", [True, False], ids=["with-id", "no-id"])
def test_an_unchecked_records_link_gives_no_sequence_verdict(tmp_path, parent, own_id):
    child = {**OTHER, "format_version": "2", "chain": {"parent_capsule_id": parent}}
    if not own_id:
        del child["capsule_id"]
    for scripts, op in ((CAPSULE, {"records": [SIGNED, child]}), (HOSTED, {"bundle": _bundle(SIGNED, child)})):
        assert _row(_open(tmp_path, scripts, **op), "Sequence")[0] == "skip"


def test_cross_check_does_not_call_a_capital_id_another_digest(tmp_path):
    record = {**SIGNED, "capsule_id": URL_ID.upper()}
    bundle = {**_bundle(record), "verification": {record["capsule_id"]: {"ok": True}}}
    assert _row(_open(tmp_path, HOSTED, bundle=bundle), "Cross-check")[0] == "skip"


def test_non_array_references_on_format_4_still_get_a_verdict(tmp_path):
    record = {**SIGNED, "references": {"a": 1}}
    page = _open(tmp_path, HOSTED, ids=[*DETAIL_IDS, "parseErr"], bundle={**_bundle(record), "root": URL_ID})
    assert page["parseErr"] == ""
    assert _row(page, "Integrity")[0] == "fail"
    assert URL_ID[:16] in page["recordsTableContent"]


def test_an_old_member_of_a_binding_does_not_stop_the_page(tmp_path):
    buyer = {**OLD, "constraints": {"a": 1}}
    binding = {"buyer_capsule": buyer, "seller_capsule": OTHER}
    page = _open(tmp_path, CAPSULE, ids=["parseErr", "graphContent", "ritualMount"], fragment=binding)
    assert page["parseErr"] == ""
    assert URL_ID in page["graphContent"]
    assert _row(page, "Integrity") == ("skip", OLD_DETAIL)
    assert "ritual-pass" not in page["ritualMount"] and "digest_mismatch" not in page["ritualMount"]


def test_the_records_table_draws_no_gap_that_sequence_did_not_check(tmp_path):
    child = {**OTHER, "format_version": "2", "chain": {"parent_capsule_id": "d" * 64}}
    page = _open(tmp_path, CAPSULE, records=[SIGNED, child])
    assert _row(page, "Sequence")[0] == "skip"
    assert "chain_gap" not in page["ritualMount"]


def _both_pages(*records):
    return ((CAPSULE, {"records": list(records)}), (HOSTED, {"bundle": _bundle(*records)}))


@pytest.mark.parametrize("seller,status,note", [
    (OTHER, "pass", None),
    ({**OTHER, "action_type": "act-altered"}, "fail", "digest_mismatch"),
    ({**OTHER, "format_version": "2"}, "skip", "unsupported format, not checked"),
], ids=["sound", "altered-side", "old-side"])
def test_a_binding_is_judged_on_its_two_sides(tmp_path, seller, status, note):
    binding = {"buyer_capsule": SIGNED, "seller_capsule": seller}
    for scripts, op in _both_pages(binding):
        page = _open(tmp_path, scripts, **op)
        assert _row(page, "Integrity")[0] == status
        table = page["recordsTableContent"] or page["ritualMount"]
        if note:
            assert note in table
        if status != "fail":
            assert "digest_mismatch" not in table


def test_a_binding_is_not_green_when_nothing_can_be_compared(tmp_path):
    page = _open(tmp_path, CAPSULE, records=[{"buyer_capsule": SIGNED, "seller_capsule": OTHER}], noSubtle=True)
    assert _row(page, "Integrity")[0] == "skip"
    assert "digest_mismatch" not in page["ritualMount"]


@pytest.mark.parametrize("record", [
    {**SIGNED, "constraints": {"a": 1}},
    {"buyer_capsule": SIGNED, "seller_capsule": {**OTHER, "constraints": {"a": 1}}},
], ids=["record", "binding-side"])
def test_constraints_that_are_no_list_still_get_a_verdict(tmp_path, record):
    for scripts, op in ((CAPSULE, {"fragment": record}), (HOSTED, {"bundle": _bundle(record)})):
        page = _open(tmp_path, scripts, ids=[*DETAIL_IDS, "graphContent", "parseErr"], **op)
        assert page["parseErr"] == ""
        assert _row(page, "Integrity")[0] == "fail"  # the body was changed


def test_a_reference_digest_that_is_no_string_still_gets_a_verdict(tmp_path):
    record = {**SIGNED, "references": [{"type": "agent-action-capsule", "digest": 7}]}
    page = _open(tmp_path, HOSTED, ids=[*DETAIL_IDS, "parseErr"], bundle={**_bundle(record), "root": URL_ID})
    assert page["parseErr"] == ""
    assert _row(page, "Integrity")[0] == "fail"


@pytest.mark.parametrize("payload,status", [("published payload", "pass"), ("different payload", "fail")],
                         ids=["matching", "differing"])
@pytest.mark.parametrize("page_name", ["capsule", "bundle"])
def test_a_bindings_disclosure_is_compared_with_its_own_side(tmp_path, page_name, payload, status):
    binding = {"buyer_capsule": _disclosing("4"), "seller_capsule": OTHER,
               "disclosures": {"buyer": {"agent_input": payload}}}
    scripts, op = ((CAPSULE, {"fragment": binding}) if page_name == "capsule"
                   else (HOSTED, {"bundle": _bundle(binding)}))
    page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
    assert _row(page, "Integrity")[0] == status
    shown = page["privlogContent"]
    assert ("✓ match" in shown) == (status == "pass"), shown
    assert ("MISMATCH" in shown) == (status == "fail"), shown


_FLOAT_TERMS = {"buyer_capsule": OTHER, "seller_capsule": _unsigned("act-seller"),
                "sealed_terms_hash": "a" * 64, "terms": 1.25}
_NULL_CONSTRAINT = {**_unsigned("act-null"), "constraints": [None]}  # the page's reader throws on it


def _pasted_on_both_pages(*records):
    """Pasted, since the harness's own fragment encoder refuses a float."""
    return ((CAPSULE, {"records": list(records)}), (HOSTED, {"steps": [_paste(_bundle(*records))]}))


@pytest.mark.parametrize("bad", [_FLOAT_TERMS, _NULL_CONSTRAINT], ids=["float-terms", "null-constraint"])
def test_a_record_that_cannot_be_read_does_not_take_the_panel_with_it(tmp_path, bad):
    for scripts, op in _pasted_on_both_pages(SIGNED, bad):
        page = _open(tmp_path, scripts, ids=[*DETAIL_IDS, "parseErr"], **op)
        assert page["parseErr"] == ""
        assert _row(page, "Integrity")[0] != "pass"
        table = page["recordsTableContent"] or page["ritualMount"]
        assert "✓ verifies" in table  # the good record beside it keeps its own result
        assert "digest_mismatch" not in table or bad is _NULL_CONSTRAINT


def test_terms_that_cannot_be_hashed_are_not_checked(tmp_path):
    for scripts, op in _pasted_on_both_pages(_FLOAT_TERMS):
        page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
        assert _row(page, "Integrity") == ("skip", "not checked — this browser cannot compute the digest")
        assert "REVEALED · not checked" in page["privlogContent"] or scripts is CAPSULE
        _nothing_called_altered(page)


@pytest.mark.parametrize("page_name", ["capsule", "bundle"])
def test_a_fractional_disclosure_is_a_mismatch_on_purpose(tmp_path, page_name):
    """A float cannot occur in a digest-bearing field (draft-mih-scitt-agent-action-capsule
    section 5.1), so this payload cannot be the sealed one; the AAC library says
    disclosure_mismatch and the page keeps its verdict."""
    binding = {"buyer_capsule": _disclosing("4"), "seller_capsule": OTHER,
               "disclosures": {"buyer": {"agent_input": 1.25}}}
    scripts, op = ((CAPSULE, {"records": [binding]}) if page_name == "capsule"
                   else (HOSTED, {"steps": [_paste(_bundle(binding))]}))
    page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
    assert _row(page, "Integrity")[0] == "fail"


# ---------- a disclosed value that differs, on both pages (issue #172) ----------

PAYLOAD = "published payload"
PAYLOAD_DIGEST = hashlib.sha256(json.dumps(PAYLOAD).encode()).hexdigest()
NO_COMMITMENT = ("not checked — a disclosed value has no committed digest in its record, "
                 "so it was not compared")


def _committing(**compute_attestation):
    """A signed-format record whose body matches its id, committing the given digests."""
    record = {**_unsigned("act-commits"), "model_attestation": {"compute_attestation": compute_attestation}}
    record["capsule_id"] = _capsule_id(record)
    return record


def _disclosed_on_both_pages(record, disclosures):
    bundle = _bundle(record)
    bundle["disclosures"] = {record["capsule_id"]: disclosures}
    envelope = {"capsule": record, "disclosures": disclosures}
    return ((CAPSULE, {"fragment": envelope}), (HOSTED, {"bundle": bundle}),
            (HOSTED, {"bundle": _bundle(envelope)}))


def _both(tmp_path, record, disclosures):
    for scripts, op in _disclosed_on_both_pages(record, disclosures):
        yield _open(tmp_path, scripts, ids=DETAIL_IDS, **op)


def test_a_matching_disclosure_passes(tmp_path):
    record = _committing(agent_input_digest=PAYLOAD_DIGEST)
    for page in _both(tmp_path, record, {"agent_input": PAYLOAD}):
        assert _row(page, "Integrity")[0] == "pass"
        assert "REVEALED · ✓ match" in page["privlogContent"]


@pytest.mark.parametrize("committed, disclosures", [
    ({"agent_input_digest": PAYLOAD_DIGEST}, {"agent_input": "another payload"}),
    # both fields commit one digest and only the second differs
    ({"agent_input_digest": PAYLOAD_DIGEST, "agent_output_digest": PAYLOAD_DIGEST},
     {"agent_input": PAYLOAD, "agent_output": "another payload"}),
    ({"agent_input_digest": PAYLOAD_DIGEST}, {"agent_input": None}),
], ids=["one-field", "shared-digest", "null"])
def test_a_differing_disclosure_fails_integrity_and_the_record_is_not_counted(tmp_path, committed, disclosures):
    for page in _both(tmp_path, _committing(**committed), disclosures):
        status, detail = _row(page, "Integrity")
        assert status == "fail" and "digest_mismatch" in detail, detail
        table = page["recordsTableContent"] or page["ritualMount"]
        assert "✕ digest_mismatch" in table and "✓ verifies" not in table
        assert "capsule_id does not match" not in page["ritualMount"]  # the body does match
        assert "REVEALED · ✗ MISMATCH" in page["privlogContent"]


@pytest.mark.parametrize("disclosures, detail", [
    ({"agent_output": PAYLOAD}, NO_COMMITMENT),
    ({"something_else": PAYLOAD}, NO_COMMITMENT),
    ({"agent_output": PAYLOAD, "something_else": 1}, "not checked — 2 disclosed values have no committed "
     "digest in their records, so they were not compared"),
], ids=["no-digest", "unknown-member", "two"])
def test_a_disclosure_with_no_committed_digest_is_not_checked(tmp_path, disclosures, detail):
    for page in _both(tmp_path, _committing(agent_input_digest=PAYLOAD_DIGEST), disclosures):
        assert _row(page, "Integrity") == ("skip", detail)


def test_a_signed_record_with_a_differing_disclosure_is_left_out_of_the_summary(tmp_path):
    for page in _both(tmp_path, SIGNED, {"agent_input": "another payload"}):
        assert _row(page, "Integrity")[0] == "fail"
        assert ("1 record discloses a value that does not match its committed digest and is left out of "
                "this summary&#39;s counts: " + SIGNED["capsule_id"][:16]) in page["ritualMount"].replace("'", "&#39;")


def test_a_binding_whose_terms_differ_fails_integrity(tmp_path):
    binding = {"buyer_capsule": SIGNED, "seller_capsule": OTHER,
               "sealed_terms_hash": PAYLOAD_DIGEST, "terms": "another payload"}
    for scripts, op in _pasted_on_both_pages(binding):
        page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
        assert _row(page, "Integrity")[0] == "fail"


@pytest.mark.parametrize("disclosed, green", [(PAYLOAD, True), ("another payload", False)],
                         ids=["matching", "differing"])
def test_the_anchor_banner_is_not_green_over_a_differing_disclosure(tmp_path, disclosed, green):
    record = _committing(agent_input_digest=PAYLOAD_DIGEST)
    page = _open(
        tmp_path, CAPSULE, ids=DETAIL_IDS, capsuleId=record["capsule_id"],
        fragment={"capsule": record, "disclosures": {"agent_input": disclosed}}, steps=[{"anchor": ANCHORED}])
    assert (GREEN in page["anchorBanner"]) is green
    assert ("DISCLOSED VALUE MISMATCH" in page["anchorBanner"]) is not green


def test_the_records_tree_classifies_only_from_a_matching_disclosure(tmp_path):
    summary = {"spec_version": "evaluation-summary/v1"}
    digest = hashlib.sha256(json.dumps(summary, separators=(",", ":")).encode()).hexdigest()
    record = _committing(agent_input_digest=digest)
    for sent, expected in ((summary, "aggregate"), ({"spec_version": "evaluation-report/v1"}, "interaction"),
                           ({"spec_version": 7}, "interaction")):
        bundle = _bundle(record)
        bundle["root"] = record["capsule_id"]
        bundle["disclosures"] = {record["capsule_id"]: {"agent_input": sent}}
        page = _open(tmp_path, HOSTED, ids=[*DETAIL_IDS, "parseErr"], bundle=bundle)
        assert page["parseErr"] == ""
        assert f"rt-{expected}" in page["recordsTableContent"]



# ---------- what the library says beyond a match or a mismatch ----------

SALTED = {"salt": "ab" * 16, "value": PAYLOAD}


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _salted(value, mark="salted-pair/1"):
    return _committing(agent_input_digest=_digest(value), agent_input_commitment=mark)


def _signed_as_errored(**effect):
    """A signed record of an action that errored, with the effect given or none."""
    key = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    public = key.public_key().public_bytes_raw()
    record = {k: v for k, v in SIGNED.items() if k not in ("signature", "key_id")}
    record.update(disposition={"decision": "accept", "verdict_class": "errored", "approver": "policy",
                               "human_disposed": False},
                  assurance={**SIGNED["assurance"], "effect_mode": "dispatched_unconfirmed"}, **effect)
    record["capsule_id"] = _capsule_id(record)
    protected = (b"\xa3\x03\x78\x23application/agent-action-capsule-id\x04\x58\x20" + public + b"\x01\x27")
    payload = bytes.fromhex(record["capsule_id"])
    signed = b"\x84\x6aSignature1\x58" + bytes([len(protected)]) + protected + b"\x40\x58\x20" + payload
    record["signature"] = (b"\xd2\x84\x58" + bytes([len(protected)]) + protected + b"\xa0\x58\x20" + payload
                           + b"\x58\x40" + key.sign(signed)).hex()
    record["key_id"] = public.hex()
    return record


@pytest.mark.parametrize("sent", [SALTED, "another payload"], ids=["same-digest", "another-digest"])
def test_a_commitment_form_the_page_does_not_know_is_not_checked(tmp_path, sent):
    record = _salted(SALTED, mark="future/1")
    for page in _both(tmp_path, record, {"agent_input": sent}):
        assert _row(page, "Integrity") == (
            "skip", "not checked — a disclosed value is committed in a form this page does not know, "
                    "so it was not compared")
        assert "not checked: unknown commitment form" in page["privlogContent"]
        assert "✓ match" not in page["privlogContent"] and "MISMATCH" not in page["privlogContent"]
        assert "not compared" in page["privlogContent"] and "recomputed against" not in page["privlogContent"]
    page = _open(tmp_path, CAPSULE, ids=DETAIL_IDS, capsuleId=record["capsule_id"],
                 fragment={"capsule": record, "disclosures": {"agent_input": sent}}, steps=[{"anchor": ANCHORED}])
    assert GREEN not in page["anchorBanner"] and "a form this page does not know" in page["anchorBanner"]


def test_a_salted_pair_matches(tmp_path):
    for page in _both(tmp_path, _salted(SALTED), {"agent_input": SALTED}):
        assert _row(page, "Integrity")[0] == "pass"
        assert "REVEALED · ✓ match" in page["privlogContent"]


def test_a_value_not_in_the_form_the_record_names_fails_without_a_digest_claim(tmp_path):
    record = _salted({})
    for page in _both(tmp_path, record, {"agent_input": {}}):
        status, detail = _row(page, "Integrity")
        assert status == "fail" and "is not in the form the record names for it" in detail, detail
        assert "✗ not in the form the record names" in page["privlogContent"]
        shown = page["ritualMount"] + page["recordsTableContent"] + page["privlogContent"]
        assert "disclosure_wrong_form" in shown
        assert "digest_mismatch" not in shown and "MISMATCH" not in shown and "✓ verifies" not in shown
    page = _open(tmp_path, CAPSULE, ids=DETAIL_IDS, capsuleId=record["capsule_id"],
                 fragment={"capsule": record, "disclosures": {"agent_input": {}}}, steps=[{"anchor": ANCHORED}])
    assert "DISCLOSED VALUE NOT VALID" in page["anchorBanner"] and GREEN not in page["anchorBanner"]


def test_a_refused_value_whose_digest_fails_here_is_not_called_a_mismatch(tmp_path):
    record = _salted({})
    seen = set()
    for call in range(1, 12):
        page = _open(tmp_path, CAPSULE, ids=DETAIL_IDS, fragment={"capsule": record, "disclosures": {"agent_input": {}}},
                     failDigest={"call": call, "mode": "reject"})
        shown = page["ritualMount"] + page["privlogContent"]
        assert "digest_mismatch" not in shown and "MISMATCH" not in shown
        assert "rec-altered" in page["ritualMount"]
        for place in (page["privlogContent"], page["ritualMount"]):
            assert not ("not verify" in place and "recomputed against" in place), place
        # the panel and the privacy log each compute the digest once
        seen |= {place for place, text in (("privlogContent", "✗ does not verify"), ("ritualMount", "disclosure_invalid"))
                 if text in page[place]}
    assert seen == {"privlogContent", "ritualMount"}


def test_the_context_claims_a_comparison_only_where_one_was_made(tmp_path):
    old = {**_salted(SALTED), "format_version": "2"}
    for page in _both(tmp_path, old, {"agent_input": SALTED}):
        assert "unsupported record format" in page["privlogContent"]
        assert "not compared" in page["privlogContent"] and "recomputed against" not in page["privlogContent"]
    record = _salted(SALTED)
    page = _open(tmp_path, CAPSULE, ids=DETAIL_IDS, noSubtle=True,
                 fragment={"capsule": record, "disclosures": {"agent_input": SALTED}})
    assert "not compared" in page["privlogContent"] and "recomputed against" not in page["privlogContent"]


@pytest.mark.parametrize("committed", [
    {"agent_input_digest": PAYLOAD_DIGEST},
    {"agent_input_digest": PAYLOAD_DIGEST, "agent_input_commitment": "salted-pair/1"},
], ids=["plain", "salted"])
def test_a_value_with_no_digest_is_a_mismatch_that_claims_no_digest(tmp_path, committed):
    # pasted: the harness's own fragment encoder takes no float
    envelope = {"capsule": _committing(**committed), "disclosures": {"agent_input": 1.5}}
    for scripts, op in ((CAPSULE, {"steps": [_paste(envelope)]}), (HOSTED, {"steps": [_paste(_bundle(envelope))]})):
        page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
        assert "✗ MISMATCH" in page["privlogContent"]
        status, detail = _row(page, "Integrity")
        assert status == "fail" and "digest_mismatch" in detail and "no canonical form" in detail, detail
        for place in (page["privlogContent"], page["ritualMount"]):
            assert "no canonical form" in place and "recomputed against" not in place, place


def test_a_salted_pair_that_differs_is_a_digest_mismatch(tmp_path):
    for page in _both(tmp_path, _salted(SALTED), {"agent_input": {**SALTED, "value": "another payload"}}):
        status, detail = _row(page, "Integrity")
        assert status == "fail" and "digest_mismatch" in detail, detail


def test_the_records_tree_reads_the_value_inside_a_salted_pair(tmp_path):
    pair = {"salt": "ab" * 16, "value": {"spec_version": "evaluation-report/v1"}}
    record = _salted(pair)
    bundle = {**_bundle(record), "root": record["capsule_id"],
              "disclosures": {record["capsule_id"]: {"agent_input": pair}}}
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, bundle=bundle)
    assert "rt-report" in page["recordsTableContent"]


def test_a_checkpoint_in_the_earlier_form_is_named_so(tmp_path):
    status, detail = _row(_open(tmp_path, HOSTED, bundle=_bundle(SIGNED)), "Range membership")
    assert status == "pass"
    assert "earlier form of draft -01, so it is not verified under the current checkpoint format" in detail


def test_the_earlier_form_is_named_when_closure_is_withheld(tmp_path):
    bundle = _bundle(SIGNED)
    bundle["completeness"] = {**bundle["completeness"], "records_mode": "declared_incomplete", "missing": ["d" * 64]}
    status, detail = _row(_open(tmp_path, HOSTED, bundle=bundle), "Range membership")
    assert status == "skip" and "graph closure" in detail and "earlier form of draft -01" in detail, detail


def test_the_summary_says_an_errored_records_effect_is_unknown(tmp_path):
    silent = _signed_as_errored()
    stated = _signed_as_errored(effect={"status": "dispatched_unconfirmed", "type": "test.effect",
                                         "effect_attestation": "runtime_claimed"})
    for record, known in ((silent, False), (stated, True)):
        for scripts, op in _both_pages(record):
            page = _open(tmp_path, scripts, **op)
            assert "This record is not counted" not in page["ritualMount"], page["ritualMount"]
            assert ("whether the action took effect is not known" in page["ritualMount"]) is not known
            assert ("the runtime says it sent the action" in page["ritualMount"]) is known


# ---------- a malformed field never refuses the bundle (issue #171) ----------

UNPRINTABLE = {"toString": None, "valueOf": None}  # JavaScript cannot make this a string
WRONG = [None, 7, True, "x", [], [None], {}, UNPRINTABLE, [UNPRINTABLE]]
# every field the pages read from a record
FIELDS = [
    "capsule_id", "format_version", "action_type", "action_id", "timestamp", "operator", "developer",
    "signature", "key_id", "canonicalization_id", "verdict_class",
    "signed_statement", "signed_statement.statement_b64", "signed_statement.pubkey_pem",
    "chain", "chain.parent_capsule_id", "chain.relation",
    "disposition", "disposition.decision", "disposition.approver", "disposition.human_disposed",
    "disposition.verdict_class", "assurance", "assurance.attestation_mode", "assurance.effect_mode",
    "model_attestation", "model_attestation.compute_attestation",
    "model_attestation.compute_attestation.agent_input_digest",
    "model_attestation.compute_attestation.agent_output_digest",
    "model_attestation.compute_attestation.subject_digest",
    "effect", "effect.response_digest", "effect.status", "effect.type",
    "constraints", "constraints.0", "constraints.0.id", "constraints.0.evidence_digest",
    "references", "references.0", "references.0.type", "references.0.digest",
    "sealed_terms_hash", "terms", "buyer_capsule", "seller_capsule", "capsule", "disclosures",
    "withheld_commitments", "vct", "eat_profile", "credential_claims",
]


def _malformed(path, value):
    record = {**_unsigned("act-bad"), "constraints": [{"id": "c1", "evidence_digest": "a" * 64}],
              "references": [{"type": "agent-action-capsule", "digest": "a" * 64}]}
    record = json.loads(json.dumps(record))
    *parents, last = path.split(".")
    node = record
    for part in parents:
        node = node[int(part)] if isinstance(node, list) else node.setdefault(part, {})
    node[int(last) if isinstance(node, list) else last] = value
    return record


def _assert_loaded(page):
    assert page["parseErr"] == ""
    table = page["recordsTableContent"] or page["ritualMount"]
    assert "✓ verifies" in table  # the good record beside them keeps its own result
    assert _row(page, "Integrity")[0] in ("pass", "fail", "skip")


def test_two_sides_beside_an_id_are_not_loaded(tmp_path):
    record = {"action_type": "act-bad", "buyer_capsule": {}, "seller_capsule": {}, "capsule_id": "abc"}
    ids = [*DETAIL_IDS, "parseErr"]
    for page in (_open(tmp_path, CAPSULE, ids=ids, fragment=[record]),
                 _open(tmp_path, HOSTED, ids=ids, steps=[_paste(_bundle(SIGNED, record))])):
        assert "more than one record" in page["parseErr"]
        assert page["ritualMount"] == ""


def _second_record(path, value):
    """An object or a list under "capsule" reads as a second record."""
    return path == "capsule" and isinstance(value, (dict, list))


@pytest.mark.parametrize("path", FIELDS)
def test_a_field_of_any_type_loads_on_both_pages(tmp_path, path):
    records = [SIGNED, *(_malformed(path, value) for value in WRONG if not _second_record(path, value))]
    bundle = {**_bundle(*records), "root": SIGNED["capsule_id"]}
    ids = [*DETAIL_IDS, "parseErr"]
    _assert_loaded(_open(tmp_path, HOSTED, ids=ids, steps=[_paste(bundle)]))
    _assert_loaded(_open(tmp_path, CAPSULE, ids=ids, fragment=records))


@pytest.mark.parametrize("disclosed", WRONG + [{"spec_version": v} for v in WRONG], ids=json.dumps)
def test_a_disclosed_value_of_any_type_loads(tmp_path, disclosed):
    other = _committing(agent_input_digest=PAYLOAD_DIGEST)
    for table in (disclosed, {"agent_input": disclosed}):
        bundle = {**_bundle(SIGNED, other), "root": other["capsule_id"],
                  "disclosures": {other["capsule_id"]: table}}
        page = _open(tmp_path, HOSTED, ids=[*DETAIL_IDS, "parseErr"], steps=[_paste(bundle)])
        assert page["parseErr"] == ""
        assert SIGNED["capsule_id"][:16] in page["recordsTableContent"]


def test_the_summary_reads_a_signed_record_with_wrong_types(tmp_path):
    """Only a signed record reaches the summary, and its signer chooses its
    types. Both pages carry the same describeBundle; /bundle's is reachable."""
    records = [{**SIGNED, key: UNPRINTABLE} for key in ("action_type", "timestamp", "operator")]
    records += [{**SIGNED, key: {k: UNPRINTABLE}} for key, k in
                (("disposition", "decision"), ("assurance", "attestation_mode"))]
    call = f"document.getElementById('bundleSummary').textContent=describeBundle({json.dumps(records)},false).text;"
    page = _open(tmp_path, (*HOSTED, call), ids=["bundleSummary"])
    assert page["bundleSummary"].startswith("5 records")


# ---------- review of the #172 change ----------


@pytest.mark.parametrize("table, own", [(PAYLOAD, "another payload"), ("another payload", PAYLOAD)],
                         ids=["envelope-differs", "table-differs"])
def test_neither_disclosure_source_hides_the_other(tmp_path, table, own):
    record = _committing(agent_input_digest=PAYLOAD_DIGEST)
    bundle = _bundle({"capsule": record, "disclosures": {"agent_input": own}})
    bundle["disclosures"] = {record["capsule_id"]: {"agent_input": table}}
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, bundle=bundle)
    assert _row(page, "Integrity")[0] == "fail"
    assert "✗ MISMATCH" in page["privlogContent"] and "✓ match" in page["privlogContent"]


def test_a_differing_disclosure_does_not_mark_the_records_that_cite_its_record(tmp_path):
    parent = _committing(agent_input_digest=PAYLOAD_DIGEST)
    envelope = {"capsule": parent, "disclosures": {"agent_input": "another payload"}}
    for scripts, op in ((CAPSULE, {"fragment": [envelope, _child(parent)]}),
                        (HOSTED, {"bundle": _bundle(envelope, _child(parent))})):
        page = _open(tmp_path, scripts, ids=DETAIL_IDS, **op)
        assert _row(page, "Integrity")[0] == "fail"
        assert "cites an altered record" not in page["recordsTableContent"] + page["ritualMount"]


def test_the_records_tree_takes_a_type_only_from_the_copy_it_shows(tmp_path):
    summary = {"spec_version": "evaluation-summary/v1"}
    digest = hashlib.sha256(json.dumps(summary, separators=(",", ":")).encode()).hexdigest()
    record = _committing(agent_input_digest="b" * 64)
    # a copy under the same id, its commitment changed to match the disclosure it brings
    forged = {"capsule": {**record, "model_attestation": {"compute_attestation": {"agent_input_digest": digest}}},
              "disclosures": {"agent_input": summary}}
    bundle = {**_bundle(record, forged), "root": record["capsule_id"]}
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, bundle=bundle)
    assert "rt-interaction" in page["recordsTableContent"] and "rt-aggregate" not in page["recordsTableContent"]


def test_a_disclosed_member_named_proto_is_counted(tmp_path):
    record = _committing(agent_input_digest=PAYLOAD_DIGEST)
    table = f',"disclosures":{{"{record["capsule_id"]}":{{"__proto__":1}}}}}}'
    bundle = json.dumps(_bundle(record))[:-1] + table
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, steps=[{"paste": bundle}])
    assert _row(page, "Integrity") == ("skip", NO_COMMITMENT)


def test_an_empty_bundle_compares_nothing_and_does_not_pass(tmp_path):
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, steps=[_paste({**_bundle(), "disclosures": {}})])
    assert _row(page, "Integrity") == ("skip", "not checked — there are no records to compare")


def test_the_records_tree_never_follows_an_altered_copy_beside_one_with_a_bad_disclosure(tmp_path):
    record = _committing(agent_input_digest=PAYLOAD_DIGEST)
    altered = {**record, "references": [{"type": "agent-action-capsule", "digest": "e" * 64}]}
    shown = {"capsule": record, "disclosures": {"agent_input": "another payload"}}
    bundle = {**_bundle(altered, shown), "root": record["capsule_id"]}
    page = _open(tmp_path, HOSTED, ids=DETAIL_IDS, bundle=bundle)
    assert "e" * 16 not in page["recordsTableContent"]


def test_two_disclosure_sources_are_named_in_the_privilege_log(tmp_path):
    record = _committing(agent_input_digest=PAYLOAD_DIGEST)
    bundle = _bundle({"capsule": record, "disclosures": {"agent_input": PAYLOAD}})
    bundle["disclosures"] = {record["capsule_id"]: {"agent_input": "another payload"}}
    log = _open(tmp_path, HOSTED, ids=DETAIL_IDS, bundle=bundle)["privlogContent"]
    assert "from the bundle's disclosure table" in log.replace("&#39;", "'")
    assert "from the record's own envelope" in log.replace("&#39;", "'")
