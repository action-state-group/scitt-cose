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
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

from hosted_profiles import aac, mldsa_backend
from hosted_profiles.hosted import CAPSULE_JS, VERIFY_JS, verify_payload
from scitt_cose import sign_sign1, verify_sign1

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
def test_aac_authenticity_verified_is_a_skip_never_a_pass(n):
    stage = aac._check_authenticity([_capsule(_stmt(n), _pem(n))])
    assert stage.status == "skip"
    # The signature verifies, and the fixture's payload says nothing about this record.
    assert stage.detail == aac.UNBOUND_STATEMENT_DETAIL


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


# --- malformed messages are never "not checked" ----------------------------


def _malformed_variants(n: str) -> dict[str, bytes]:
    good = _stmt(n)
    top = cbor2.loads(good)
    arr = list(top.value)
    return {
        "wrong tag": cbor2.dumps(cbor2.CBORTag(997, arr), canonical=True),
        "three items": cbor2.dumps(cbor2.CBORTag(18, arr[:3]), canonical=True),
        "trailing bytes": good + b"\x00",
        "protected header not a map": cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps(1)] + arr[1:]), canonical=True),
    }


@pytest.mark.parametrize("n", SETS)
def test_python_backend_missing_does_not_hide_a_malformed_message(n, no_ml_dsa_backend):
    for what, msg in _malformed_variants(n).items():
        assert mldsa_backend.ml_dsa_not_checked(msg) is None, what
        res = verify_payload({"statement_b64": _b64(msg), "statement_pubkey_pem": _pem(n)})
        assert res["valid"] is False and not any("not checked" in r for r in res["reasons"]), (what, res)


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_does_not_hide_a_malformed_message_as_not_checked(capsule_js_path, n):
    for what, msg in _malformed_variants(n).items():
        r = _js(capsule_js_path, [_capsule(msg, _pem(n))])
        assert r["status"] == "fail", (what, r)
    truncated = _stmt(n)[:200]
    assert _js(capsule_js_path, [_capsule(truncated, _pem(n))])["status"] == "fail"


def _resigned_header(n: str, extra: dict) -> bytes:
    """A message whose protected header carries `extra` beside its alg; the
    signature is not valid for it, which the browser never checks for ML-DSA."""
    top = cbor2.loads(_stmt(n))
    arr = list(top.value)
    protected = cbor2.loads(arr[0])
    protected.update(extra)
    arr[0] = cbor2.dumps(protected, canonical=True)
    return cbor2.dumps(cbor2.CBORTag(18, arr), canonical=True)


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_reads_the_alg_past_unusual_protected_headers(capsule_js_path, n):
    for what, extra in {
        "half float": {-70000: 1.5},
        "large header (70 KB)": {-70001: b"\x00" * 70000},
        "nested array and tag": {-70002: [1, [2, cbor2.CBORTag(55, "x")], {3: 4.5}]},
    }.items():
        msg = _resigned_header(n, extra)
        r = _js(capsule_js_path, [_capsule(msg, _pem(n))])
        assert r["status"] == "skip" and r["detail"].startswith("not checked"), (what, r)


def test_api_receipt_not_checked_is_marked_for_the_page(no_ml_dsa_backend):
    res = verify_payload(_receipt_req("65"))
    assert res["valid"] is False and res["receipt"]["ok"] is False
    assert "ML-DSA" in res["receipt"]["not_checked"]
    # The verify form renders that marker as "not checked", not a red "NOT verified".
    assert 'r.ok===true?"verified":(r.not_checked?"not checked":"NOT verified")' in VERIFY_JS


def _stmt_variant(n: str, edit) -> bytes:
    arr = list(cbor2.loads(_stmt(n)).value)
    edit(arr)
    return cbor2.dumps(cbor2.CBORTag(18, arr), canonical=True)


@pytest.mark.parametrize("n", SETS)
def test_payload_shape_is_checked_before_not_checked(n, no_ml_dsa_backend):
    # A statement needs an attached byte string; a receipt needs a nil payload.
    int_payload = _stmt_variant(n, lambda a: a.__setitem__(2, 5))
    detached_stmt = _stmt_variant(n, lambda a: a.__setitem__(2, None))
    assert mldsa_backend.ml_dsa_not_checked(int_payload) is None
    assert mldsa_backend.ml_dsa_not_checked(detached_stmt) is None
    attached_receipt = cbor2.dumps(
        cbor2.CBORTag(18, [*list(cbor2.loads(_receipt(n)).value)[:2], b"root", list(cbor2.loads(_receipt(n)).value)[3]]),
        canonical=True,
    )
    assert mldsa_backend.ml_dsa_not_checked(attached_receipt, payload="detached") is None
    assert mldsa_backend.ml_dsa_not_checked(_receipt(n), payload="detached") is not None
    res = verify_payload(_receipt_req(n, receipt_b64=_b64(attached_receipt)))
    assert not any("not checked" in r for r in res["reasons"]), res["reasons"]


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_protected_header_must_be_one_unambiguous_map(capsule_js_path, n):
    arr = list(cbor2.loads(_stmt(n)).value)
    good = arr[0]
    # Trailing value after the map inside the protected bstr.
    trailing = cbor2.dumps(cbor2.CBORTag(18, [good + b"\x00"] + arr[1:]), canonical=True)
    # alg -8 then -49: the same label twice (hand-built, since a dict cannot).
    dup_header = b"\xa2\x01\x27\x01\x38\x30"
    dup = cbor2.dumps(cbor2.CBORTag(18, [dup_header] + arr[1:]), canonical=True)
    int_payload = _stmt_variant(n, lambda a: a.__setitem__(2, 5))
    for what, msg in {
        "trailing value": trailing,
        "repeated alg": dup,
        "integer payload": int_payload,
    }.items():
        assert _js(capsule_js_path, [_capsule(msg, _pem(n))])["status"] == "fail", what


@needs_node
@pytest.mark.parametrize("n", SETS)
def test_browser_distinct_64_bit_labels_are_not_a_repeat(capsule_js_path, n):
    # Two different labels, 2**53 and 2**53+1, differ only past a JavaScript
    # Number's precision: a valid ML-DSA statement carrying both reads "not
    # checked", not a generic failure (the peek is lenient by design, see
    # _peekProtectedAlg; malformed-message strictness stays on the Python paths).
    # Signed validly with the fixture key (fixed seed, as the generator does) so
    # the Python verifier accepts it; the labels are extra protected members.
    cls = {"65": MLDSA65PrivateKey, "87": MLDSA87PrivateKey}[n]
    key = cls.from_seed_bytes(hashlib.sha256(f"scitt-cose mldsa fixture {n}".encode()).digest())
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    msg = sign_sign1(
        b"payload",
        alg=f"ML-DSA-{n}",
        private_key_pem=priv_pem,
        protected={2**53: 0, 2**53 + 1: 0},
    )
    assert b"\x1b\x00\x20\x00\x00\x00\x00\x00\x00\x00" in msg
    assert verify_sign1(msg, public_key_pem=_pem(n))
    r = _js(capsule_js_path, [_capsule(msg, _pem(n))])
    assert r["status"] == "skip" and r["detail"].startswith("not checked"), r


# --- CLL -03 generic vectors through the hosted entry points -------------------
# tests/fixtures/mldsa/cll03_signature_vectors.json (pinned by #138): every
# -49/-50 COSE_Sign1 case goes through the hosted API and the browser check.


def _cll03_ml_dsa_cases() -> list[dict]:
    cases = json.loads((FIX / "cll03_signature_vectors.json").read_text())["cases"]
    return [c for c in cases if c["alg"] in (-49, -50)]


def _spki_pem(case: dict) -> str:
    pub = bytes.fromhex(case["key"]["pub"])
    if case["key"]["kty"] == 1:  # an OKP Ed25519 key offered for an ML-DSA message
        return Ed25519PublicKey.from_public_bytes(pub).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
    cls = {-49: MLDSA65PublicKey, -50: MLDSA87PublicKey}[case["key"]["alg"]]
    return cls.from_public_bytes(pub).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _api_cases() -> list[dict]:
    # An ML-DSA key whose alg matches the message: the cases whose outcome is the
    # signature itself (valid, or a wrong, tampered, mis-contexted or wrong-length one).
    return [
        c for c in _cll03_ml_dsa_cases()
        if c["expect"] in ("valid", "signature-invalid", "signature-length")
        or c["id"] in ("fail-ml-dsa-65-with-okp-key", "fail-ml-dsa-level-mismatch")
    ]


def test_cll03_cases_cover_valid_and_each_signature_failure():
    expects = {c["expect"] for c in _api_cases()}
    ids = {c["id"] for c in _api_cases()}
    assert expects == {"valid", "signature-invalid", "signature-length", "alg-key-mismatch"}
    # Left out on purpose: fail-akp-key-alg-label (an AKP label a PEM key cannot
    # carry; covered by the Rust and Go AKP tests), and the CLL profile cases
    # (kid, algorithm set), which tests/test_cose_sign1_mldsa.py covers.
    assert {"fail-ml-dsa-65-tampered-signature", "fail-ml-dsa-65-nonempty-context",
            "fail-ml-dsa-65-truncated-signature", "fail-ml-dsa-87-truncated-signature",
            "fail-ml-dsa-65-extended-signature"} <= ids


@pytest.mark.parametrize("case", _api_cases(), ids=lambda c: c["id"])
def test_api_cll03_vectors(case):
    res = verify_payload({"statement_b64": _b64(bytes.fromhex(case["cose_hex"])),
                          "statement_pubkey_pem": _spki_pem(case)})
    if case["expect"] == "valid":
        assert res["valid"] is True, res
        assert res["statement"]["signature_verified"] is True
    else:
        # A bad signature is a failure that names the signature, never "not
        # checked", never a pass and never a generic malformed-input error.
        assert res["valid"] is False, res
        assert res["statement"]["signature_verified"] is False, res
        assert "statement signature did not verify" in res["reasons"], res["reasons"]
        assert not any("not checked" in r for r in res["reasons"]), res["reasons"]


@needs_node
@pytest.mark.parametrize("case", _cll03_ml_dsa_cases(), ids=lambda c: c["id"])
def test_browser_cll03_vectors_are_all_not_checked(capsule_js_path, case):
    # The page never reads the key for ML-DSA, so any key (here a fixture's) will do,
    # including for the cases whose own key is not an ML-DSA key.
    r = _js(capsule_js_path, [_capsule(bytes.fromhex(case["cose_hex"]), _pem("65"))])
    assert r["status"] == "skip" and r["detail"].startswith("not checked"), (case["id"], r)
    assert "ML-DSA" in r["detail"], (case["id"], r)  # the ML-DSA branch, not "no statement"


def test_alg_peek_refuses_a_tag_before_decoding(monkeypatch):
    """The hosted peek reaches cbor2 only through the strict decoder."""
    msg = b"\xd2\x84\x40\xa1\x04\xd8\x1c\x00\x41p\x41s"  # tag 28
    seen = []

    def stop(*args, **kwargs):
        seen.append(args)
        raise AssertionError("decoded before it was refused")

    monkeypatch.setattr(cbor2, "loads", stop)
    monkeypatch.setattr(cbor2, "CBORDecoder", stop)
    assert mldsa_backend.message_alg(msg) is None
    assert seen == []


def test_the_alg_peek_applies_the_statement_limits_to_a_statement_only():
    """A detached receipt may carry an integer a statement may not (2**63); a
    statement past the limits is no ML-DSA statement to report as not checked."""
    protected = cbor2.dumps({1: -49, 99: 2**63})
    detached = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, None, bytes(64)]))
    attached = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, b"payload", bytes(64)]))
    assert mldsa_backend.message_alg(detached, payload="detached") == -49
    assert mldsa_backend.message_alg(attached) is None
