# SPDX-License-Identifier: Apache-2.0
"""The hosted verify page's headline: INVALID only for a part that failed
(scitt-cose#183).

The served ``VERIFY_JS`` runs in node against a small DOM stub. The test fills
the form, presses Verify and reads what the page rendered; the answer it gets
back is what ``verify_payload`` returns for the request the page posted.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from hosted_profiles import mldsa_backend
from hosted_profiles.hosted import _RATE_LIMITED, VERIFY_JS, render_landing_page, verify_payload
from scitt_cose import merkle
from scitt_cose.receipt import build_receipt
from scitt_cose.statement import build_signed_statement

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")

ENTRIES = [bytes([i, 3, i]).hex() for i in range(5)]
IDX = 2

#: Just enough DOM for VERIFY_JS: elements by id, classList, value, listeners,
#: and a fetch that records the posted body and answers with the given JSON.
_HARNESS = r"""
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
const els = {};
function el() {
  const cls = new Set();
  return {
    value: "", textContent: "", innerHTML: "", disabled: false, listeners: {},
    classList: {
      add: (...c) => c.forEach((x) => cls.add(x)),
      remove: (...c) => c.forEach((x) => cls.delete(x)),
      list: () => [...cls],
    },
    addEventListener(type, fn) { this.listeners[type] = fn; },
  };
}
global.document = {
  getElementById: (id) => (els[id] = els[id] || el()),
  querySelectorAll: () => [],
};
let posted = null;
global.fetch = (url, opts) => {
  posted = JSON.parse(opts.body);
  return Promise.resolve({ json: () => Promise.resolve(input.response) });
};
eval(input.js);
for (const [id, value] of Object.entries(input.form)) document.getElementById(id).value = value;
document.getElementById("verifyBtn").listeners.click();
setTimeout(() => {
  console.log(JSON.stringify({
    posted,
    badge: document.getElementById("vbadge").textContent,
    text: document.getElementById("vtext").textContent,
    classes: document.getElementById("verdict").classList.list(),
    body: document.getElementById("vbody").innerHTML,
  }));
}, 0);
"""


def _run(form: dict[str, str], response: dict) -> dict:
    out = subprocess.run(
        ["node", "-e", _HARNESS],
        input=json.dumps({"js": VERIFY_JS, "form": form, "response": response}),
        capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _verify_on_page(form: dict[str, str]) -> dict:
    """Press Verify with ``form`` filled in and render the server's answer."""
    request = {k: v.strip() for k, v in form.items() if v}  # the page trims
    page = _run(form, verify_payload(request))
    assert page["posted"] in (request, None)  # None: the page posted nothing
    return page


def _row(page: dict, name: str) -> str:
    return re.search(rf"<dt>{name}</dt><dd[^>]*>([^<]*)</dd>", page["body"]).group(1)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@pytest.fixture
def statement_form(eddsa_keys):
    priv, pub = eddsa_keys
    msg = build_signed_statement(
        b"{}", private_key_pem=priv, alg="EdDSA", issuer="did:example:i",
        subject="s", content_type="application/json",
    )
    return {"statement_b64": _b64(msg), "statement_pubkey_pem": pub.decode()}


@pytest.fixture
def receipt_form(eddsa_keys):
    priv, pub = eddsa_keys
    receipt = build_receipt(
        leaf_entry_hex=ENTRIES[IDX], leaf_index=IDX, tree_entries_hex=ENTRIES,
        alg="EdDSA", log_private_key_pem=priv, detached=True,
    )
    return {
        "receipt_b64": _b64(receipt),
        "log_pubkey_pem": pub.decode(),
        "leaf_entry_hex": ENTRIES[IDX],
    }


def _assert_headline(page, badge, cls, text):
    assert (page["badge"], page["classes"], page["text"]) == (badge, [cls, "show"], text)


def _assert_not_checked(page):
    _assert_headline(
        page, "NOT CHECKED", "err", "Not everything was checked — see reasons below."
    )


def _assert_invalid(page):
    _assert_headline(page, "INVALID", "no", "Did not verify — see reasons below.")


def _assert_error(page):
    _assert_headline(page, "ERROR", "err", "Nothing was verified — see reasons below.")


@needs_node
def test_all_checked_and_valid(statement_form, receipt_form):
    page = _verify_on_page({**statement_form, **receipt_form})
    _assert_headline(page, "VALID", "ok", "Everything submitted verified.")
    assert (_row(page, "signature"), _row(page, "inclusion")) == ("verified", "verified")


@needs_node
def test_a_failed_part_reads_invalid(statement_form, receipt_form):
    page = _verify_on_page({**statement_form, **receipt_form, "leaf_entry_hex": ENTRIES[0]})
    _assert_invalid(page)
    assert _row(page, "inclusion") == "NOT verified"


@needs_node
def test_statement_without_key_is_not_checked(statement_form, receipt_form):
    del statement_form["statement_pubkey_pem"]
    page = _verify_on_page({**statement_form, **receipt_form})
    _assert_not_checked(page)
    assert (_row(page, "signature"), _row(page, "inclusion")) == ("not checked", "verified")


@needs_node
@pytest.mark.parametrize(
    "drop, reason",
    [
        (("log_pubkey_pem",), "not checked: no log key submitted"),
        (("leaf_entry_hex",), "not checked: no leaf submitted"),
        (("log_pubkey_pem", "leaf_entry_hex"), "not checked: no log key and no leaf submitted"),
    ],
)
def test_receipt_missing_an_input_is_not_checked(receipt_form, drop, reason):
    for field in drop:
        del receipt_form[field]
    res = verify_payload(receipt_form)
    assert res["valid"] is False
    assert res["receipt"] == {"ok": False, "not_checked": reason}
    assert res["reasons"] == [f"receipt: {reason}"]
    page = _verify_on_page(receipt_form)
    _assert_not_checked(page)
    assert _row(page, "inclusion") == "not checked"
    assert reason in page["body"]


@needs_node
def test_hash_failure_is_not_checked(monkeypatch, receipt_form):
    def sha256(*args, **kwargs):
        raise ValueError("unsupported hash type sha256")

    monkeypatch.setattr(merkle, "hashlib", SimpleNamespace(sha256=sha256))
    page = _verify_on_page(receipt_form)
    _assert_not_checked(page)
    assert _row(page, "inclusion") == "not checked"


@needs_node
def test_ml_dsa_without_backend_is_not_checked(monkeypatch, receipt_form):
    monkeypatch.setattr(mldsa_backend, "backend_supports_ml_dsa", lambda: False)
    monkeypatch.setattr(mldsa_backend, "message_alg", lambda msg, **kw: -49)
    page = _verify_on_page(receipt_form)
    _assert_not_checked(page)
    assert _row(page, "inclusion") == "not checked"


@needs_node
def test_a_failed_part_wins_over_a_not_checked_part(statement_form, receipt_form):
    del receipt_form["log_pubkey_pem"]
    statement_form["statement_pubkey_pem"] = "not a key"
    page = _verify_on_page({**statement_form, **receipt_form})
    _assert_invalid(page)
    assert (_row(page, "signature"), _row(page, "inclusion")) == ("NOT verified", "not checked")


@needs_node
def test_a_failed_receipt_wins_over_a_not_checked_statement(statement_form, receipt_form):
    del statement_form["statement_pubkey_pem"]
    page = _verify_on_page({**statement_form, **receipt_form, "leaf_entry_hex": ENTRIES[0]})
    _assert_invalid(page)
    assert (_row(page, "signature"), _row(page, "inclusion")) == ("not checked", "NOT verified")


@needs_node
def test_nothing_to_check_is_an_error_not_a_verdict():
    for page, reason in (
        (_verify_on_page({}), "Supply at least one of"),
        (_verify_on_page({"statement_b64": "!!!"}), "statement_b64:"),
        (_run({"statement_b64": "AAAA"}, _RATE_LIMITED), "rate limited"),
    ):
        _assert_error(page)
        assert reason in page["body"]


def test_the_page_description_names_the_three_outcomes():
    assert "get valid, invalid or not checked, with reasons." in render_landing_page()
