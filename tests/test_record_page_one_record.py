# SPDX-License-Identifier: Apache-2.0
"""The record a page checks is the record it draws: an input that can be read as
more than one record is not loaded.
"""
from __future__ import annotations

import base64
import json
import shutil

import pytest
import test_record_page_numbers as numbers
from test_record_page_numbers import MATCHES, RECORD, run

pages = numbers.pages

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")

REFUSED = "it can be read as more than one record"
FORGED = dict(RECORD, operator="mallory-co", capsule_id="f" * 64)
AMBIGUOUS = {
    "envelope-and-two-sides": {"capsule": RECORD, "buyer_capsule": FORGED, "seller_capsule": FORGED},
    "envelope-and-own-id": {"capsule": RECORD, "capsule_id": "f" * 64},
    "side-is-an-envelope": {"buyer_capsule": dict(FORGED, capsule=RECORD), "seller_capsule": RECORD},
    "two-sides-and-own-id": dict(RECORD, buyer_capsule=FORGED, seller_capsule=FORGED),
    "inside-an-envelope": {"capsule": {"capsule": RECORD, "capsule_id": "f" * 64}},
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
