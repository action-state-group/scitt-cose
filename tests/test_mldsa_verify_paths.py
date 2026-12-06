# SPDX-License-Identifier: Apache-2.0
"""ML-DSA-65 (-49) and ML-DSA-87 (-50) on the hosted verifier's paths.

The hosted Python entries (``hosted_profiles.aac._check_authenticity`` and the
hosted API ``hosted.verify_payload``, statement and receipt branches) reach
``scitt_cose.verify_sign1`` and verify ML-DSA with an SPKI PEM key; this
module pins that against the Python-generated fixtures
(``scripts/generate_mldsa_receipt_fixtures.py``), including tamper, wrong key,
parameter-set mismatch, and the explicit "not checked" outcome when the
backend has no ML-DSA. The browser check (CAPSULE_JS ``checkAuthenticity``)
never verifies ML-DSA and says so, whatever else is in the record.
"""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import cbor2
import pytest

from hosted_profiles import aac, mldsa_backend
from hosted_profiles.hosted import CAPSULE_JS, verify_payload

FIX = Path(__file__).parent / "fixtures" / "mldsa"
HARNESS = Path(__file__).parent / "js_harness_capsule_ritual.mjs"
SETS = ["65", "87"]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _manifest() -> dict:
    return json.loads((FIX / "receipt_fixtures.json").read_text())


def _other(n: str) -> str:
    return "87" if n == "65" else "65"


def _stmt(n: str) -> bytes:
    return (FIX / f"statement_ml_dsa_{n}.cbor").read_bytes()


def _receipt(n: str) -> bytes:
    return (FIX / f"receipt_ml_dsa_{n}.cbor").read_bytes()


def _pem(n: str) -> str:
    return (FIX / f"key_ml_dsa_{n}.pem").read_text()


def _flip_last_third(data: bytes) -> bytes:
    """Flip one bit inside the signature (the last item of the message)."""
    bad = bytearray(data)
    bad[len(bad) - 100] ^= 1
    return bytes(bad)


def _leaf() -> str:
    m = _manifest()
    return m["entries_hex"][m["leaf_index"]]


def _capsule(stmt: bytes, pem: str) -> dict:
    return {
        "capsule_id": "a1" * 32,
        "signed_statement": {"statement_b64": _b64(stmt), "pubkey_pem": pem},
    }


@pytest.fixture
def no_ml_dsa_backend(monkeypatch):
    monkeypatch.setattr(mldsa_backend, "backend_supports_ml_dsa", lambda: False)


# --- hosted API: statement ----------------------------------------------------


@pytest.mark.parametrize("n", SETS)
def test_api_statement_verifies(n):
    res = verify_payload({"statement_b64": _b64(_stmt(n)), "statement_pubkey_pem": _pem(n)})
    assert res["valid"] is True, res
    assert res["statement"]["signature_verified"] is True


@pytest.mark.parametrize("n", SETS)
def test_api_statement_refusals(n):
    cases = {
        "tampered": {"statement_b64": _b64(_flip_last_third(_stmt(n))), "statement_pubkey_pem": _pem(n)},
        "other parameter set key": {"statement_b64": _b64(_stmt(n)), "statement_pubkey_pem": _pem(_other(n))},
    }
    for what, req in cases.items():
        res = verify_payload(req)
        assert res["valid"] is False, what
        assert res["statement"]["signature_verified"] is False, what


@pytest.mark.parametrize("n", SETS)
def test_api_statement_backend_missing_is_not_checked_and_invalid(n, no_ml_dsa_backend):
    res = verify_payload({"statement_b64": _b64(_stmt(n)), "statement_pubkey_pem": _pem(n)})
    assert res["valid"] is False
    assert res["statement"]["signature_verified"] is None
    assert any("not checked" in r and "ML-DSA" in r for r in res["reasons"]), res["reasons"]
    assert not any("did not verify" in r for r in res["reasons"]), res["reasons"]


# --- hosted API: receipt ------------------------------------------------------


def _receipt_req(n: str, **over) -> dict:
    req = {"receipt_b64": _b64(_receipt(n)), "log_pubkey_pem": _pem(n), "leaf_entry_hex": _leaf()}
    req.update(over)
    return req


@pytest.mark.parametrize("n", SETS)
def test_api_receipt_verifies(n):
    res = verify_payload(_receipt_req(n))
    assert res["valid"] is True, res
    assert res["receipt"]["ok"] is True
    assert (res["receipt"]["tree_size"], res["receipt"]["leaf_index"]) == (4, 2)


@pytest.mark.parametrize("n", SETS)
def test_api_receipt_refusals(n):
    for what, req in {
        "tampered": _receipt_req(n, receipt_b64=_b64(_flip_last_third(_receipt(n)))),
        "other parameter set key": _receipt_req(n, log_pubkey_pem=_pem(_other(n))),
    }.items():
        res = verify_payload(req)
        assert res["valid"] is False, what
        assert res["receipt"]["ok"] is False, what


@pytest.mark.parametrize("n", SETS)
def test_api_receipt_backend_missing_is_not_checked_and_invalid(n, no_ml_dsa_backend):
    res = verify_payload(_receipt_req(n))
    assert res["valid"] is False
    assert res["receipt"]["ok"] is False
    assert any("not checked" in r and "ML-DSA" in r for r in res["reasons"]), res["reasons"]
    assert not any("malformed input" in r for r in res["reasons"]), res["reasons"]


# --- AAC authenticity stage (Python) ------------------------------------------


@pytest.mark.parametrize("n", SETS)
def test_aac_authenticity_verified_is_the_self_asserted_skip_never_pass(n):
    stage = aac._check_authenticity([_capsule(_stmt(n), _pem(n))])
    assert stage.status == "skip"
    # A signature under the record's own key proves the bytes are unchanged,
    # not who signed them.
    assert stage.detail == aac.AUTHENTICITY_SELF_ASSERTED_DETAIL


@pytest.mark.parametrize("n", SETS)
def test_aac_authenticity_refusals_fail(n):
    for what, capsule in {
        "tampered": _capsule(_flip_last_third(_stmt(n)), _pem(n)),
        "other parameter set key": _capsule(_stmt(n), _pem(_other(n))),
    }.items():
        assert aac._check_authenticity([capsule]).status == "fail", what


@pytest.mark.parametrize("n", SETS)
def test_aac_authenticity_backend_missing_is_not_checked(n, no_ml_dsa_backend):
    stage = aac._check_authenticity([_capsule(_stmt(n), _pem(n))])
    assert stage.status == "skip"
    assert stage.detail.startswith("not checked") and "ML-DSA" in stage.detail
    # ... and a real failure elsewhere in the bundle still fails the stage.
    unreadable = {"capsule_id": "b2" * 32, "signed_statement": {"statement_b64": "AAAA", "pubkey_pem": "x"}}
    assert aac._check_authenticity([_capsule(_stmt(n), _pem(n)), unreadable]).status == "fail"


# --- browser check (CAPSULE_JS) -----------------------------------------------

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


@pytest.fixture(scope="module")
def capsule_js_path():
    f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
    f.write(CAPSULE_JS)
    f.close()
    yield Path(f.name)
    Path(f.name).unlink(missing_ok=True)


def _js(path, capsules):
    proc = subprocess.run(
        ["node", str(HARNESS), str(path)],
        input=json.dumps({"fn": "checkAuthenticity", "capsules": capsules}),
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def _ed25519_capsule(tamper: bool = False) -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from scitt_cose.statement import build_signed_statement

    key = ed25519.Ed25519PrivateKey.generate()
    priv = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    stmt = build_signed_statement(
        b"x", alg="EdDSA", private_key_pem=priv, issuer="i", subject="s", content_type="text/plain"
    )
    if tamper:
        stmt = stmt[:-1] + bytes([stmt[-1] ^ 0xFF])
    return _capsule(stmt, pub)


def _with_unprotected_half_float(stmt: bytes) -> bytes:
    """The same signed statement with a canonical half-float in the
    unprotected header, which the page's CBOR decoder does not read. The
    signature covers only the protected header, so the message is still valid."""
    top = cbor2.loads(stmt)
    arr = list(top.value)
    arr[1] = {99: 1.5}
    return cbor2.dumps(cbor2.CBORTag(18, arr), canonical=True)


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_says_not_checked_for_ml_dsa(capsule_js_path, n):
    r = _js(capsule_js_path, [_capsule(_stmt(n), _pem(n))])
    assert r["status"] == "skip"
    assert r["detail"].startswith("not checked") and "ML-DSA" in r["detail"]
    assert r["detail"] != aac.AUTHENTICITY_SELF_ASSERTED_DETAIL


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_ml_dsa_without_a_key_or_with_unreadable_cbor_is_still_not_checked(capsule_js_path, n):
    no_key = {"capsule_id": "a1" * 32, "signed_statement": {"statement_b64": _b64(_stmt(n))}}
    assert _js(capsule_js_path, [no_key])["detail"].startswith("not checked")
    odd = _capsule(_with_unprotected_half_float(_stmt(n)), _pem(n))
    r = _js(capsule_js_path, [odd])
    assert r["status"] == "skip" and r["detail"].startswith("not checked"), r


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_a_real_failure_elsewhere_still_fails_in_either_order(capsule_js_path, n):
    ml = _capsule(_stmt(n), _pem(n))
    bad = _ed25519_capsule(tamper=True)
    assert _js(capsule_js_path, [ml, bad])["status"] == "fail"
    assert _js(capsule_js_path, [bad, ml])["status"] == "fail"
    good = _ed25519_capsule()
    r = _js(capsule_js_path, [good, ml])
    assert r["status"] == "skip" and r["detail"].startswith("not checked"), r
