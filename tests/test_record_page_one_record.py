# SPDX-License-Identifier: Apache-2.0
"""The record a page checks is the record it draws: an input that can be read as
more than one record is not loaded.
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest
import test_bundle_page
import test_record_page_numbers as numbers
from test_record_page_numbers import MATCHES, RECORD, run

from hosted_profiles.hosted import BUNDLE_JS, MMR_JS

pages = numbers.pages
HERE = Path(__file__).parent

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")

REFUSED = "it can be read as more than one record"
MANDATE = "https://vocab.tyche.institute/vct/machine-mandate"
FORGED = dict(RECORD, operator="mallory-co", capsule_id="f" * 64)
AMBIGUOUS = {
    "envelope-and-two-sides": {"capsule": RECORD, "buyer_capsule": FORGED, "seller_capsule": FORGED},
    "envelope-and-own-id": {"capsule": RECORD, "capsule_id": "f" * 64},
    "side-is-an-envelope": {"buyer_capsule": dict(FORGED, capsule=RECORD), "seller_capsule": RECORD},
    "two-sides-and-own-id": dict(RECORD, buyer_capsule=FORGED, seller_capsule=FORGED),
    "inside-an-envelope": {"capsule": {"capsule": RECORD, "capsule_id": "f" * 64}},
    "mandate-around-two-sides": {
        "vct": MANDATE, "jti": "f" * 24, "capsule": {"buyer_capsule": RECORD, "seller_capsule": RECORD}},
    "mandate-claims-around-two-sides": {
        "credential_claims": {"vct": MANDATE}, "jti": "f" * 24,
        "capsule": {"buyer_capsule": RECORD, "seller_capsule": RECORD}},
}
IDS = ["ritualMount", "graphContent", "parseErr", "recordsTableContent", "anchorBanner"]


def open_page(pages, page, obj, how):
    value = obj if page == "record" else {"records": [obj]}
    text = json.dumps(value)
    if how == "paste":
        return run(pages[page], {"ids": IDS, "steps": [{"paste": text}]})
    return run(pages[page], {"ids": IDS, "hash": base64.b64encode(text.encode()).decode()})


def drawn(got):
    return got["ritualMount"] + got["graphContent"] + got["recordsTableContent"]


@pytest.mark.parametrize("how", ["paste", "address"])
@pytest.mark.parametrize("page", ["record", "bundle"])
@pytest.mark.parametrize("shape", AMBIGUOUS)
def test_an_input_that_reads_as_two_records_is_not_loaded(pages, shape, page, how):
    got = open_page(pages, page, AMBIGUOUS[shape], how)
    assert REFUSED in got["parseErr"]
    assert MATCHES not in drawn(got)
    assert "f" * 12 not in drawn(got)


@pytest.mark.parametrize("value", [
    [AMBIGUOUS["envelope-and-two-sides"]],
    {"bundle": [RECORD, AMBIGUOUS["side-is-an-envelope"]]},
], ids=["list", "chain"])
def test_a_list_holding_one_is_not_loaded_on_the_record_page(pages, value):
    got = open_page(pages, "record", value, "address")
    assert REFUSED in got["parseErr"]
    assert drawn(got) == ""


@pytest.mark.parametrize("page", ["record", "bundle"])
@pytest.mark.parametrize("value", [
    RECORD,
    {"capsule": RECORD, "disclosures": {}},
    {"buyer_capsule": RECORD, "seller_capsule": RECORD},
], ids=["record", "envelope", "two-party"])
def test_the_ordinary_shapes_still_load(pages, page, value):
    got = open_page(pages, page, value, "paste")
    assert REFUSED not in got["parseErr"]
    assert MATCHES in got["ritualMount"]


@pytest.mark.parametrize("wrapped, status", [(False, "pass"), (True, "fail")], ids=["enveloped", "another-id-outside"])
def test_the_range_certificate_speaks_for_the_record_that_is_checked(tmp_path, wrapped, status):
    cases = json.loads((HERE.parent / "test-vectors" / "mmr" / "range-vectors.json").read_text())["range_cases"]
    bundle = test_bundle_page._range_case_bundle(next(c for c in cases if c["name"] == "three-leaf"))
    ids = [r["capsule_id"] for r in bundle["records"]]
    bundle["records"] = [
        # the certified id outside another record, or on the record inside its envelope
        {"capsule_id": i, "capsule": RECORD} if wrapped else {"capsule": {"capsule_id": i}} for i in ids
    ]
    paths = []
    for index, body in enumerate((MMR_JS, BUNDLE_JS)):
        path = tmp_path / f"{index}.js"
        path.write_text(body)
        paths.append(str(path))
    done = subprocess.run(
        ["node", str(HERE / "js_harness_bundle.mjs"), *paths],
        input=json.dumps({"fn": "checkCompleteness", "bundle": bundle}), capture_output=True, text=True, timeout=30,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["status"] == status, done.stdout


@pytest.mark.parametrize("name", ["capsule-id", "fixture"])
def test_a_bundle_of_several_records_still_opens(pages, name):
    vectors = HERE.parent / "test-vectors" / "capsule-id"
    records = [json.loads((vectors / f"capsule-{i}.json").read_text()) for i in (1, 2, 3)]
    if name == "capsule-id":
        bundle = {"records": records}
    else:  # one of each ordinary shape
        bundle = {"records": [records[0], {"capsule": records[1], "disclosures": {}},
                              {"buyer_capsule": records[2], "seller_capsule": records[0]}]}
    got = run(pages["bundle"], {"ids": IDS, "steps": [{"paste": json.dumps(bundle)}]})
    assert got["parseErr"] == ""
    assert MATCHES in got["ritualMount"]
    for record in records[:2]:
        assert record["capsule_id"][:12] in got["recordsTableContent"]


# a settlement record as our tools write it: the inner record's id stated outside too
SETTLEMENT = json.loads((HERE / "fixtures" / "record-page" / "settlement-record.json").read_text())
DRAWN_IDS = [*IDS, "privlogContent", "regPanelMount", "bundleSummary", "completenessMount", "chainTableContent"]


@pytest.mark.parametrize("how", ["paste", "address"])
@pytest.mark.parametrize("page", ["record", "bundle"])
def test_a_settlement_record_loads_and_matches(pages, page, how):
    got = open_page(pages, page, SETTLEMENT, how)
    assert got["parseErr"] == ""
    assert MATCHES in got["ritualMount"]


@pytest.mark.parametrize("page", ["record", "bundle"])
def test_only_the_inner_record_is_drawn(pages, page):
    outer = {
        "label": "OUTERMARK-label", "action_type": "OUTERMARK-action", "action_id": "OUTERMARK-id",
        "operator": "OUTERMARK-operator", "developer": "OUTERMARK-developer",
        "timestamp": "2031-01-01T00:00:00Z", "amount": {"value": "OUTERMARK-amount"},
        "settlement": {"leg": "OUTERMARK-leg", "amount": {"value": "OUTERMARK-value"}},
        "disposition": {"decision": "OUTERMARK-decision", "verdict_class": "OUTERMARK-verdict"},
        "assurance": {"attestation_mode": "OUTERMARK-mode", "effect_mode": "OUTERMARK-effect"},
        "chain": {"parent_capsule_id": "e" * 64}, "sealed_terms_hash": "d" * 64, "terms": "OUTERMARK-terms",
        "model_attestation": {"compute_attestation": {"agent_input_digest": "c" * 64}},
    }
    record = {**outer, "capsule": SETTLEMENT["capsule"], "capsule_id": SETTLEMENT["capsule_id"]}
    value = record if page == "record" else {"records": [record]}
    got = run(pages[page], {"ids": DRAWN_IDS, "steps": [{"paste": json.dumps(value)}]})
    assert got["parseErr"] == ""
    assert MATCHES in got["ritualMount"]
    written = "".join(got[i] for i in DRAWN_IDS)
    for mark in ("OUTERMARK", "2031-01-01", "e" * 8, "d" * 8, "c" * 8):
        assert mark not in written, mark


@pytest.mark.parametrize("page", ["record", "bundle"])
def test_an_outer_id_in_another_case_is_not_the_inner_one(pages, page):
    record = {**SETTLEMENT, "capsule_id": SETTLEMENT["capsule_id"].upper()}
    got = open_page(pages, page, record, "paste")
    assert REFUSED in got["parseErr"]
    assert MATCHES not in drawn(got)


INNER = SETTLEMENT["capsule"]
ID = SETTLEMENT["capsule_id"]
UNSTATED = {k: v for k, v in INNER.items() if k != "capsule_id"}
TWO = {"buyer_capsule": INNER, "seller_capsule": INNER}
NOT_ONE_RECORD = {
    "an id outside only": {"capsule": UNSTATED, "capsule_id": ID},
    "an id beside two sides": {**TWO, "capsule_id": ID},
    "an id around two sides": {"capsule": TWO, "capsule_id": ID},
    # the two ids agree, so only the sides beside the envelope are left to refuse it
    "two sides beside a settlement record": {**SETTLEMENT, **TWO},
}


@pytest.mark.parametrize("how", ["paste", "address"])
@pytest.mark.parametrize("page", ["record", "bundle"])
@pytest.mark.parametrize("shape", sorted(NOT_ONE_RECORD))
def test_an_id_that_is_not_the_inner_records_is_not_loaded(pages, page, shape, how):
    got = open_page(pages, page, NOT_ONE_RECORD[shape], how)
    assert REFUSED in got["parseErr"]
    assert MATCHES not in drawn(got)
