# SPDX-License-Identifier: Apache-2.0
"""A record page reports a match only for a capsule_id it computed, and a record
holding a number the format does not allow is invalid.

Each page's own scripts run whole in Node (``tests/js_harness_signed_page.mjs``) on
the record's source text, as a reader pastes it or opens it in the address.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from hosted_profiles.hosted import (
    AAC_CRYPTO_JS,
    BUNDLE_JS,
    CAPSULE_JS,
    MMR_JS,
    WITNESS_CHECK_JS,
    WITNESS_LIST_JS,
)
from scitt_cose.statement import build_signed_statement

HERE = Path(__file__).parent
HARNESS = HERE / "js_harness_signed_page.mjs"
RECORD = json.loads((HERE.parent / "test-vectors" / "capsule-id" / "capsule-1.json").read_text())
STATED = RECORD["capsule_id"]

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")

REASON = "it holds a number the format does not allow"
MATCHES = "every record matches its fingerprint"

VALID = json.dumps(RECORD, separators=(",", ":"))
CHANGED = VALID.replace('"operator":"acme-co"', '"operator":"mallory-co"')


def with_member(text, member):
    return text[:-1] + "," + member + "}"


NOT_ALLOWED = {
    "fraction": with_member(CHANGED, '"x_note":1.5'),
    "above-2^53": with_member(CHANGED, '"x_note":9007199254740993'),
    "written-1.0": with_member(VALID, '"x_note":1.0'),
    "exponent": with_member(VALID, '"x_note":1e2'),
    "nested-in-a-list": with_member(VALID, '"x_note":[{"a":[0,1.0]}]'),
}


@pytest.fixture(scope="module")
def pages(tmp_path_factory):
    out = {}
    for name, bodies in (
        ("record", (AAC_CRYPTO_JS, CAPSULE_JS)),
        ("bundle", (AAC_CRYPTO_JS, MMR_JS, WITNESS_CHECK_JS, WITNESS_LIST_JS, BUNDLE_JS)),
    ):
        folder = tmp_path_factory.mktemp(name)
        paths = []
        for i, body in enumerate(bodies):
            path = folder / f"{i}.js"
            path.write_text(body)
            paths.append(str(path))
        (folder / "scripts.json").write_text(json.dumps(paths))
        out[name] = folder / "scripts.json"
    return out


def run(scripts, op):
    done = subprocess.run(
        ["node", str(HARNESS), str(scripts)],
        input=json.dumps(op), capture_output=True, text=True, timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def integrity(html):
    """The Integrity row's status: "pass", "fail" or "skip"."""
    return re.search(
        r"ritual-(\w+)'><span class='ritual-mark'>.</span><span class='ritual-name'>Integrity</span>", html
    ).group(1)


def shown(pages, page, text):
    """Everything the page wrote after the reader pasted the record."""
    pasted = text if page == "record" else '{"records":[' + text + "]}"
    got = run(pages[page], {"ids": ["ritualMount"], "steps": [{"paste": pasted}]})
    return got["ritualMount"]


@pytest.mark.parametrize("page", ["record", "bundle"])
def test_a_true_record_still_matches(pages, page):
    assert MATCHES in shown(pages, page, VALID)


@pytest.mark.parametrize("page", ["record", "bundle"])
def test_a_changed_record_is_a_mismatch(pages, page):
    html = shown(pages, page, CHANGED)
    assert MATCHES not in html
    assert "does not match the recomputed digest" in html


@pytest.mark.parametrize("page", ["record", "bundle"])
@pytest.mark.parametrize("case", NOT_ALLOWED)
def test_a_number_the_format_does_not_allow_is_invalid(pages, page, case):
    html = shown(pages, page, NOT_ALLOWED[case])
    assert integrity(html) == "fail"
    assert MATCHES not in html
    assert REASON in html


@pytest.mark.parametrize("page", ["record", "bundle"])
def test_a_whole_number_in_the_safe_range_is_not_refused(pages, page):
    # its capsule_id is the old one, so it reads as changed, not as invalid
    html = shown(pages, page, with_member(VALID, '"x_note":-9007199254740991'))
    assert REASON not in html
    assert "does not match the recomputed digest" in html


@pytest.mark.parametrize("text, logged", [
    (VALID, True),
    (NOT_ALLOWED["fraction"], False),
    (NOT_ALLOWED["above-2^53"], False),
    (NOT_ALLOWED["written-1.0"], False),
    (NOT_ALLOWED["exponent"], False),
], ids=["true-record", "fraction", "above-2^53", "written-1.0", "exponent"])
def test_the_log_receipt_goes_only_to_a_record_that_matches(pages, text, logged):
    got = run(pages["record"], {
        "hash": base64.b64encode(text.encode()).decode(),
        "capsuleId": STATED,
        "ids": ["anchorBanner", "regPanelMount"],
        "steps": [{"anchor": {"anchored": True, "receipt_verified": True, "log_index": 3,
                              "rung": "publicly-anchored"}}],
    })
    # these rows appear only with the log's receipt
    assert ("EU AI Act Art 12(1)" in got["regPanelMount"]) is logged, got["regPanelMount"]
    assert ("INVALID RECORD" in got["anchorBanner"]) is not logged, got["anchorBanner"]
    # the banner's colour is its class: green only for the record that matches
    colour = got["classes"]["anchorBanner"]
    assert (colour == "anchor-banner anchor-fail") is not logged, colour


@pytest.mark.parametrize("member", [
    '"x_meta":1.5',
    '"x_meta":1.0',
    '"disclosures":{"x_meta":{"score":0.25,"big":9007199254740993}}',
], ids=["fraction", "written-1.0", "disclosures"])
def test_a_number_outside_the_record_does_not_touch_it(pages, member):
    pasted = '{"records":[' + VALID + "]," + member + "}"
    got = run(pages["bundle"], {"ids": ["ritualMount"], "steps": [{"paste": pasted}]})
    assert MATCHES in got["ritualMount"]
    assert REASON not in got["ritualMount"]


@pytest.mark.parametrize("name", [
    "demo.aep.json", "ear-A_good_fresh.json", "ear-B_outcome_swapped.json",
    "run-credential-mint-record.json",
])
def test_the_pinned_mandate_files_are_still_read(pages, name):
    text = (HERE / "fixtures" / "mm" / name).read_text()
    got = run(pages["record"], {
        "ids": ["ritualMount", "graphContent", "parseErr"], "steps": [{"paste": text}],
    })
    assert got["parseErr"] == ""
    assert got["graphContent"]
    assert REASON not in got["ritualMount"] + got["graphContent"]


WRAPPED = {
    "disclosure-envelope": '{"capsule":' + NOT_ALLOWED["written-1.0"] + ',"disclosures":{}}',
    "two-party-side": '{"buyer_capsule":' + NOT_ALLOWED["written-1.0"] + ',"seller_capsule":' + VALID + "}",
}


@pytest.mark.parametrize("page", ["record", "bundle"])
@pytest.mark.parametrize("shape", WRAPPED)
def test_the_record_inside_a_wrapper_is_refused_too(pages, page, shape):
    html = shown(pages, page, WRAPPED[shape])
    assert integrity(html) == "fail"
    assert REASON in html


@pytest.mark.parametrize("name, text", [
    ("bundle.json", '{"records":[' + NOT_ALLOWED["written-1.0"] + "]}"),
    ("report.html", '<script>window.__BUNDLE__ = {"records":[' + NOT_ALLOWED["written-1.0"] + "]};</script>"),
])
def test_a_dropped_file_keeps_the_way_its_numbers_were_written(pages, name, text):
    got = run(pages["bundle"], {"ids": ["ritualMount"], "steps": [{"drop": text}]})
    assert integrity(got["ritualMount"]) == "fail", name
    assert REASON in got["ritualMount"], name


@pytest.mark.parametrize("page", ["record", "bundle"])
def test_a_reopened_permalink_still_refuses_1_0(pages, page):
    pasted = NOT_ALLOWED["written-1.0"]
    if page == "bundle":
        pasted = '{"records":[' + pasted + "]}"
    first = run(pages[page], {"ids": ["ritualMount"], "steps": [{"paste": pasted}]})
    fragment = first["url"].split("#", 1)[1]
    again = run(pages[page], {"hash": fragment, "ids": ["ritualMount"]})
    assert integrity(again["ritualMount"]) == "fail"
    assert REASON in again["ritualMount"]


# signed over a record that holds "x_note": 1
SIGNED_ONE = (HERE / "fixtures" / "record-page" / "signed-whole-number.json").read_text().strip()


@pytest.mark.parametrize("written, confirmed", [("1", True), ("1.0", False)])
def test_a_signature_is_not_confirmed_over_a_record_holding_such_a_number(pages, written, confirmed):
    text = SIGNED_ONE.replace('"x_note":1,', '"x_note":' + written + ",")
    assert '"x_note":' + written + "," in text
    got = run(pages["bundle"], {"ids": ["ritualMount"], "steps": [{"paste": '{"records":[' + text + "]}"}]})
    assert ("unaltered since signing" in got["ritualMount"]) is confirmed
    assert ("could not check" in got["ritualMount"]) is not confirmed


@pytest.mark.parametrize("written, confirmed", [("1", True), ("1.0", False)])
def test_a_statement_is_not_confirmed_over_a_record_holding_such_a_number(pages, written, confirmed):
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    record = dict(RECORD, x_note=1)
    del record["capsule_id"]
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    record["capsule_id"] = hashlib.sha256(canonical).hexdigest()
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    statement = build_signed_statement(
        payload, alg="EdDSA", private_key_pem=private, issuer="acme",
        subject=record["capsule_id"], content_type="application/json",
    )
    record["signed_statement"] = {
        "statement_b64": base64.b64encode(statement).decode(), "pubkey_pem": public.decode(),
    }
    text = json.dumps(record, separators=(",", ":")).replace('"x_note":1,', '"x_note":' + written + ",")
    assert '"x_note":' + written + "," in text
    got = run(pages["record"], {"ids": ["ritualMount"], "steps": [{"paste": text}]})
    assert ("unaltered since signing" in got["ritualMount"]) is confirmed, got["ritualMount"]


@pytest.mark.parametrize("page_js", [CAPSULE_JS, BUNDLE_JS], ids=["record", "bundle"])
def test_a_record_citing_a_refused_one_still_carries_the_warning(page_js):
    # the two copies of the function, each run as the page defines it
    start = page_js.index("function annotateRecords(")
    function = page_js[start:page_js.index("\n}\n", start) + 3]
    script = (
        'var NUMBER_NOT_ALLOWED="n";function unwrapEnvelope(c){return c;}'
        "function idOf(c){return c.capsule_id;}"
        "function isH64(s){return /^[0-9a-f]{64}$/.test(s);}"
        "function bodyDiffers(i){return !!i&&i.ok===false&&!i.invalid;}" + function +
        'var a="a".repeat(64),b="b".repeat(64);'
        "console.log(JSON.stringify(annotateRecords([{capsule_id:a},{capsule_id:b,chain:{parent_capsule_id:a}}],"
        '[{ok:false,invalid:"n"},{ok:true}])));'
    )
    done = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)[1] == {
        "note": "cites an altered record", "isAltered": False, "citesAltered": True,
    }
