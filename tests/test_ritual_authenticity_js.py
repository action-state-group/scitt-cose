# SPDX-License-Identifier: Apache-2.0
"""Authenticity is three-valued in both the Python and browser (CAPSULE_JS)
verify surfaces — a verifying signature over a self-asserted key must render
as a qualified "skip", never a green "pass". This exercises the *real* CAPSULE_JS ``checkAuthenticity`` in Node
(real ``crypto.subtle`` Ed25519 verification, not a reimplementation) against
genuine COSE_Sign1 statements built with this repo's own signer, and checks
it against ``hosted_profiles.aac._check_authenticity`` for parity.

Mutant check: a bit-flipped signature must flip the JS verdict from "skip" to
"fail" — never to "skip" (which would mean a tampered statement silently hid
in the self-asserted tier instead of being caught).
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
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from test_unsigned_records import _capsule_id, _open, _row, _unsigned

from hosted_profiles import aac
from hosted_profiles.hosted import AAC_CRYPTO_JS, CAPSULE_JS
from scitt_cose.statement import build_signed_statement

HERE = Path(__file__).parent
HARNESS = HERE / "js_harness_capsule_ritual.mjs"

pytestmark_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


@pytest.fixture(scope="module")
def capsule_js_path():
    f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
    f.write(CAPSULE_JS)
    f.close()
    yield Path(f.name)
    Path(f.name).unlink(missing_ok=True)


def _run_js(capsule_js_path, op: dict):
    result = subprocess.run(
        ["node", str(HARNESS), str(capsule_js_path)],
        input=json.dumps(op),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _signed_capsule(alg: str = "EdDSA") -> tuple[dict, bytes]:
    """A capsule carrying a genuine, self-asserted-key COSE_Sign1 statement."""
    key = ed25519.Ed25519PrivateKey.generate()
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    capsule = _record()
    payload = _canonical(capsule)
    stmt = build_signed_statement(
        payload, alg=alg, private_key_pem=priv_pem, issuer="acme",
        subject=capsule["capsule_id"], content_type="application/json",
    )
    capsule["signed_statement"] = {
        "statement_b64": base64.b64encode(stmt).decode(),
        "pubkey_pem": pub_pem.decode(),
    }
    return capsule, stmt


@pytestmark_node
def test_js_no_statement_is_skip(capsule_js_path):
    r = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [{"capsule_id": "a1" * 32}]})
    assert r["status"] == "skip"
    assert "no signed statement" in r["detail"]


@pytestmark_node
def test_js_self_asserted_verifying_signature_is_skip_not_pass(capsule_js_path):
    """The decision this task implements, verified against REAL browser
    crypto.subtle Ed25519 verification, not a stub: a verifying signature
    over a self-asserted key must skip, with the exact required wording, and
    must never render pass."""
    capsule, _ = _signed_capsule()
    r = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [capsule]})
    assert r["status"] == "skip"
    assert r["status"] != "pass"
    assert r["detail"] == (
        "signature verifies against a key supplied with the record — this shows "
        "the bytes are unaltered since signing, not who signed them"
    )


@pytestmark_node
def test_js_tampered_signature_fails_not_skips(capsule_js_path):
    """Mutant check: flipping a byte in the signed statement must flip the
    real crypto.subtle verdict to fail — a tampered statement must not be
    able to hide in the self-asserted skip tier."""
    capsule, stmt = _signed_capsule()
    tampered = bytearray(stmt)
    tampered[-1] ^= 0xFF  # corrupt the COSE signature
    capsule["signed_statement"]["statement_b64"] = base64.b64encode(bytes(tampered)).decode()
    r = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [capsule]})
    assert r["status"] == "fail", "tampered signature must fail, not skip"
    assert r["status"] != "skip"


@pytestmark_node
def test_js_alg_19_verifies_and_tamper_fails(capsule_js_path):
    """RFC 9864 Ed25519 (-19) takes the same real-WebCrypto path as -8."""
    capsule, stmt = _signed_capsule("Ed25519")
    r = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [capsule]})
    assert r["status"] == "skip" and "unaltered since signing" in r["detail"]
    tampered = bytearray(stmt)
    tampered[-1] ^= 0xFF
    capsule["signed_statement"]["statement_b64"] = base64.b64encode(bytes(tampered)).decode()
    r = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [capsule]})
    assert r["status"] == "fail"


@pytestmark_node
@pytest.mark.parametrize("case", ["no_statement", "self_asserted", "tampered"])
def test_js_and_python_agree(capsule_js_path, case):
    """Both verify surfaces must agree on the same input -- the whole point
    of porting the same tiering to both."""
    if case == "no_statement":
        capsules = [{"capsule_id": "a1" * 32}]
    elif case == "self_asserted":
        capsule, _ = _signed_capsule()
        capsules = [capsule]
    else:
        capsule, stmt = _signed_capsule()
        tampered = bytearray(stmt)
        tampered[-1] ^= 0xFF
        capsule["signed_statement"]["statement_b64"] = base64.b64encode(bytes(tampered)).decode()
        capsules = [capsule]

    py_stage = aac._check_authenticity(capsules)
    js_result = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": capsules})

    assert js_result["status"] == py_stage.status, (case, js_result, py_stage)
    if case == "self_asserted":
        # only the page can recompute a capsule_id and say what the statement is about
        assert js_result["detail"] == aac.AUTHENTICITY_SELF_ASSERTED_DETAIL
        assert py_stage.detail == aac.UNBOUND_STATEMENT_DETAIL
    else:
        assert js_result["detail"] == py_stage.detail, (case, js_result, py_stage)


@pytestmark_node
def test_js_harness_can_evaluate_an_input_with_no_capsule_id(capsule_js_path):
    r = _run_js(capsule_js_path, {"fn": "evaluateRitual", "capsules": [{"x": 1}]})
    assert r["stages"][0]["status"] == "fail"


@pytestmark_node
def test_js_evaluate_ritual_authenticity_stage_matches_check(capsule_js_path):
    """evaluateRitual's Authenticity stage must be exactly checkAuthenticity's
    output -- not a second, drifted code path."""
    capsule, _ = _signed_capsule()
    direct = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [capsule]})
    ritual = _run_js(
        capsule_js_path,
        {"fn": "evaluateRitual", "capsules": [capsule], "witness": None, "integrity": None},
    )
    auth_stage = next(s for s in ritual["stages"] if s["name"] == "Authenticity")
    assert auth_stage["status"] == direct["status"]
    assert auth_stage["detail"] == direct["detail"]


# ---------- the statement has to be about the record shown (issue #174) ----------

VERIFIED = ("skip", aac.AUTHENTICITY_SELF_ASSERTED_DETAIL)
FOREIGN = ("fail", "a signed statement verifies, but what it signed is not the record shown")
UNBOUND = "not checked — a signed statement verifies, but this page cannot tell whether it is about the record shown"
BY_TYPE = ("skip", UNBOUND + " (its content type is not one this page reads)")
BY_KEY = ("skip", UNBOUND + " (it repeats a JSON key)")
BY_ID = ("skip", UNBOUND + " (this page cannot compute the capsule_id to compare)")
ID_TYPE = "application/agent-action-capsule-id"
VND = "application/vnd.agent-action-capsule+json"
KEY = ed25519.Ed25519PrivateKey.generate()
KEY_PEM = KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
PUB_PEM = KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _record(action_id="act-signed", **extra):
    record = {**_unsigned(action_id), **extra}
    record["capsule_id"] = _capsule_id(record)
    return record


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _sidecar(payload: bytes, content_type: str) -> dict:
    stmt = build_signed_statement(
        payload, alg="EdDSA", private_key_pem=KEY_PEM, issuer="acme", subject="s", content_type=content_type)
    return {"statement_b64": base64.b64encode(stmt).decode(), "pubkey_pem": PUB_PEM}


def _with(record, payload: bytes, content_type="application/json"):
    return {**record, "signed_statement": _sidecar(payload, content_type)}


def _js(capsule_js_path, capsule):
    got = _run_js(capsule_js_path, {"fn": "checkAuthenticity", "capsules": [capsule]})
    return got["status"], got["detail"]


@pytestmark_node
@pytest.mark.parametrize("content_type", ["application/json", VND, VND + "; profile=draft-06"])
def test_a_statement_over_the_record_verifies(capsule_js_path, content_type):
    record = _record()
    assert _js(capsule_js_path, _with(record, _canonical(record), content_type)) == VERIFIED


@pytestmark_node
@pytest.mark.parametrize("signed", [
    _record("act-another"),
    {**_record(), "action_type": "decide"},
    {**_record(), "extra": 1},
], ids=["another-record", "one-member-differs", "one-member-more"])
def test_a_statement_that_signed_another_record_fails(capsule_js_path, signed):
    assert _js(capsule_js_path, _with(_record(), _canonical(signed))) == FOREIGN


@pytestmark_node
def test_a_member_named_proto_is_part_of_the_record(capsule_js_path, tmp_path):
    signed = _canonical(_record()).decode()[:-1] + ',"__proto__":{"a":1}}'
    assert _js(capsule_js_path, _with(_record(), signed.encode())) == FOREIGN
    shown = json.dumps(_with(_record(), _canonical(_record())))[:-1] + ',"__proto__":{"a":1}}'
    assert _authenticity(tmp_path, shown) == FOREIGN


@pytestmark_node
def test_an_id_statement_is_compared_with_the_body_not_the_stated_id(capsule_js_path):
    record = _record()
    sound = _with(record, bytes.fromhex(record["capsule_id"]), ID_TYPE)
    altered = {**sound, "action_type": "decide"}  # the old id left in place
    other = _with(record, bytes.fromhex(_record("act-another")["capsule_id"]), ID_TYPE)
    assert [_js(capsule_js_path, c) for c in (sound, altered, other)] == [VERIFIED, FOREIGN, FOREIGN]
    assert aac._check_authenticity([sound]).detail == aac.UNBOUND_STATEMENT_DETAIL


@pytestmark_node
@pytest.mark.parametrize("payload, content_type, expected", [
    (bytes.fromhex(_record()["capsule_id"]), "application/octet-stream", BY_TYPE),
    (_canonical(_record()), "text/plain", BY_TYPE),
    (b"not json", "application/json", BY_ID),
    (b"7", "application/json", BY_ID),
    (_canonical({"capsule_id": _record()["capsule_id"]}), "application/json", BY_ID),
    (_canonical({**_record(), "n": 1.5}), "application/json", BY_ID),
    (_canonical({**_record(), "n": 2312897626142815701}), "application/json", BY_ID),
    (_canonical({**_record(), "format_version": "2"}), "application/json", BY_ID),
    (b'{"a":1,"a":1}', "application/json", BY_KEY),
], ids=["id-bytes-other-type", "record-other-type", "not-json", "not-an-object", "id-alone", "float",
        "unsafe-integer", "old-format", "repeated-key"])
def test_a_statement_the_page_cannot_compare_is_not_checked(capsule_js_path, payload, content_type, expected):
    assert _js(capsule_js_path, _with(_record(), payload, content_type)) == expected


def _authenticity(tmp_path, text, **op):
    return _row(_open(tmp_path, (AAC_CRYPTO_JS, CAPSULE_JS), steps=[{"paste": text}], **op), "Authenticity")


@pytestmark_node
def test_a_statement_gets_the_same_verdict_wherever_it_travels(tmp_path):
    record = _record()
    for signed, expected in ((record, VERIFIED), (_record("act-another"), FOREIGN)):
        sidecar = _sidecar(_canonical(signed), "application/json")
        bare = {**record, "signed_statement": sidecar}
        for sent in (bare, {"capsule": record, "disclosures": {}, "signed_statement": sidecar},
                     {"capsule": bare, "disclosures": {}}):
            assert _authenticity(tmp_path, json.dumps(sent)) == expected


@pytestmark_node
def test_an_envelope_that_is_also_a_two_party_record_is_not_loaded(tmp_path):
    record = _record()
    both = {"capsule": record, "buyer_capsule": _record("act-buyer"), "seller_capsule": _record("act-seller"),
            "signed_statement": _sidecar(_canonical(record), "application/json")}
    page = _open(tmp_path, (AAC_CRYPTO_JS, CAPSULE_JS), ids=["ritualMount", "parseErr"],
                 steps=[{"paste": json.dumps(both)}])
    assert "more than one record" in page["parseErr"]
    assert page["ritualMount"] == ""


@pytestmark_node
def test_an_id_statement_binds_with_no_subtle_crypto(tmp_path):
    record = _record()
    text = json.dumps(_with(record, bytes.fromhex(record["capsule_id"]), ID_TYPE))
    assert _authenticity(tmp_path, text, noSubtle=True) == VERIFIED


def _label_value(label: bytes, content_type: str) -> bytes:
    return label + cbor2.dumps(content_type)


@pytestmark_node
@pytest.mark.parametrize("protected", [
    # {1: -8, 3: "text/plain", 3: "application/json"}
    b"\xa3\x01\x27" + _label_value(b"\x03", "text/plain") + _label_value(b"\x03", "application/json"),
    # the float 3.0 as the only content type: JavaScript reads it as label 3
    b"\xa2\x01\x27" + _label_value(b"\xf9\x42\x00", "application/json"),
    b"\xa2\x01\x27" + _label_value(b"\xfa\x40\x40\x00\x00", "application/json"),
    # a sound map with a byte after it
    b"\xa2\x01\x27" + _label_value(b"\x03", "application/json") + b"\x00",
], ids=["repeated-label", "float16-label", "float32-label", "trailing-bytes"])
def test_a_protected_header_the_page_cannot_trust_refuses_the_statement(capsule_js_path, protected):
    record = _record()
    payload = _canonical(record)
    signature = KEY.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    stmt = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    capsule = {**record, "signed_statement": {"statement_b64": base64.b64encode(stmt).decode(), "pubkey_pem": PUB_PEM}}
    assert _js(capsule_js_path, capsule) == ("fail", "at least one signature did not verify")
