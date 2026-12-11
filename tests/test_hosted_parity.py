# SPDX-License-Identifier: Apache-2.0
"""The hosted endpoint runs the IDENTICAL library — proven, not promised.

The credibility link for a hosted verifier is: "it is the same verified logic you
would run locally." This test asserts that on a fixture set, the hosted path's
verdict equals the local library's verdict — for valid statements, tampered
statements, valid/invalid receipts, and malformed input. It checks both the
in-process core (:func:`verify_payload`) and a real HTTP round-trip through the
stdlib handler, so the wire layer is covered too.
"""
from __future__ import annotations

import base64
import json
import threading
from http.server import HTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from hosted_profiles.hosted import make_asgi_app, make_handler, verify_payload
from scitt_cose import build_receipt, build_signed_statement
from scitt_cose.receipt import verify_receipt
from scitt_cose.statement import parse_signed_statement


def _keys():
    sk = ed25519.Ed25519PrivateKey.generate()
    priv = sk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub = sk.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


@pytest.fixture
def fixtures():
    priv, pub = _keys()
    stmt = build_signed_statement(
        b'{"opaque":"bytes"}', alg="EdDSA", private_key_pem=priv,
        issuer="https://issuer.example", subject="urn:x", content_type="application/json",
    )
    # tampered statement (rebuild — cbor2>=6 CBORTag.value is an immutable tuple)
    tag = cbor2.loads(stmt)
    v = list(tag.value)
    body = bytearray(v[2])
    body[0] ^= 0x01
    v[2] = bytes(body)
    tampered = cbor2.dumps(cbor2.CBORTag(tag.tag, v))

    entries = [bytes([i]).hex() for i in range(5)]
    receipt = build_receipt(
        leaf_entry_hex=entries[2], leaf_index=2, tree_entries_hex=entries,
        alg="EdDSA", log_private_key_pem=priv,
    )
    return {
        "priv": priv, "pub": pub, "stmt": stmt, "tampered": tampered,
        "receipt": receipt, "entries": entries,
    }


def _requests(fx):
    """A spread of requests covering valid/invalid statement + receipt + nothing."""
    pub = fx["pub"].decode()
    return [
        {"statement_b64": _b64(fx["stmt"]), "statement_pubkey_pem": pub},
        {"statement_b64": _b64(fx["tampered"]), "statement_pubkey_pem": pub},
        {"statement_b64": _b64(fx["stmt"])},  # no key -> not checked
        {
            "receipt_b64": _b64(fx["receipt"]),
            "log_pubkey_pem": pub,
            "leaf_entry_hex": fx["entries"][2],
        },
        {  # wrong leaf
            "receipt_b64": _b64(fx["receipt"]),
            "log_pubkey_pem": pub,
            "leaf_entry_hex": fx["entries"][3],
        },
        {},  # nothing supplied
    ]


def _local_verdict(req, fx) -> dict:
    """Compute the verdict by calling the library DIRECTLY (the parity oracle).

    Mirrors the hosted FAIL-CLOSED rule: a request is valid only when every
    component it carried affirmatively verified (statement signature is True, or
    receipt ok is True), and at least one component was present. A statement with
    no key (signature_verified is None) is NOT a success.
    """
    out = {"statement": None, "receipt": None}
    components = []
    if req.get("statement_b64"):
        try:
            raw = base64.b64decode(req["statement_b64"] + "===")
            pub = req.get("statement_pubkey_pem")
            parsed = parse_signed_statement(
                raw, public_key_pem=pub.encode() if pub else None
            )
            out["statement"] = parsed.get("signature_verified")
            components.append(parsed.get("signature_verified") is True)
        except Exception:  # noqa: BLE001
            out["statement"] = False
            components.append(False)
    if req.get("receipt_b64"):
        if not req.get("log_pubkey_pem") or not req.get("leaf_entry_hex"):
            out["receipt"] = False
            components.append(False)
        else:
            res = verify_receipt(
                base64.b64decode(req["receipt_b64"] + "==="),
                leaf_entry_hex=req["leaf_entry_hex"],
                log_public_key_pem=req["log_pubkey_pem"].encode(),
            )
            out["receipt"] = res.ok
            components.append(res.ok is True)
    out["valid"] = bool(components) and all(components)
    return out


def test_core_parity_hosted_equals_local(fixtures):
    for req in _requests(fixtures):
        hosted = verify_payload(req)
        local = _local_verdict(req, fixtures)
        assert hosted["valid"] == local["valid"], (req, hosted, local)
        if local["statement"] is not None:
            assert hosted["statement"]["signature_verified"] == local["statement"], req
        if local["receipt"] is not None:
            assert hosted["receipt"]["ok"] == local["receipt"], req


def test_http_roundtrip_parity(fixtures):
    httpd = HTTPServer(("127.0.0.1", 0), make_handler())
    t = threading.Thread(target=httpd.handle_request)  # serve exactly one request
    host, port = httpd.server_address

    for req in _requests(fixtures):
        t = threading.Thread(target=httpd.handle_request)
        t.start()
        data = json.dumps(req).encode()
        http_req = Request(
            f"http://{host}:{port}/verify", data=data,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        # Missing-required-input is a 400 (malformed transport); the verdict
        # body is still returned and still mirrors the local library.
        expect_bad = not (req.get("statement_b64") or req.get("receipt_b64"))
        try:
            with urlopen(http_req, timeout=10) as resp:
                assert not expect_bad
                wire = json.loads(resp.read())
        except HTTPError as err:
            assert expect_bad and err.code == 400, (req, err.code)
            wire = json.loads(err.read())
        t.join(timeout=10)

        local = _local_verdict(req, fixtures)
        assert wire["valid"] == local["valid"], (req, wire, local)

    httpd.server_close()


def _drive_asgi(app, method, path, body=b"", root_path=""):
    """Minimal in-process ASGI client: returns (status, json-decoded body)."""
    import asyncio

    async def run():
        scope = {
            "type": "http", "method": method, "path": path,
            "root_path": root_path, "headers": [],
        }
        sent = []
        received = [
            {"type": "http.request", "body": body, "more_body": False},
        ]

        async def receive():
            return received.pop(0)

        async def send(message):
            sent.append(message)

        await app(scope, receive, send)
        status = next(m["status"] for m in sent if m["type"] == "http.response.start")
        payload = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return status, json.loads(payload)

    return asyncio.run(run())


def test_asgi_ride_along_parity(fixtures):
    """The mountable ASGI app returns the same verdict as the local library."""
    app = make_asgi_app()
    for req in _requests(fixtures):
        status, wire = _drive_asgi(app, "POST", "/verify", json.dumps(req).encode())
        expect_bad = not (req.get("statement_b64") or req.get("receipt_b64"))
        assert status == (400 if expect_bad else 200)
        local = _local_verdict(req, fixtures)
        assert wire["valid"] == local["valid"], (req, wire, local)

    # Capabilities at root, and it must declare it is NOT a transparency service.
    status, caps = _drive_asgi(app, "GET", "/")
    assert status == 200
    assert "transparency service" in " ".join(caps["does_not"]).lower()


def test_asgi_mounted_under_prefix(fixtures):
    """Routing must work when mounted under a prefix (root_path set, prefix in path).

    This mirrors how Starlette/FastAPI deliver a mounted sub-app: the mount prefix
    stays in scope['path'] and is also in scope['root_path']. Regression guard for
    the ride-along mount (e.g. app.mount('/scitt-verify', make_asgi_app())).
    """
    app = make_asgi_app()
    pub = fixtures["pub"].decode()
    req = {"statement_b64": _b64(fixtures["stmt"]), "statement_pubkey_pem": pub}

    status, caps = _drive_asgi(app, "GET", "/scitt-verify/", root_path="/scitt-verify")
    assert status == 200 and "does_not" in caps

    status, wire = _drive_asgi(
        app, "POST", "/scitt-verify/verify",
        body=json.dumps(req).encode(), root_path="/scitt-verify",
    )
    assert status == 200
    assert wire["valid"] is True
    assert wire["statement"]["signature_verified"] is True


def test_capabilities_endpoint_states_not_a_transparency_service(fixtures):
    httpd = HTTPServer(("127.0.0.1", 0), make_handler())
    host, port = httpd.server_address
    t = threading.Thread(target=httpd.handle_request)
    t.start()
    with urlopen(f"http://{host}:{port}/", timeout=10) as resp:
        caps = json.loads(resp.read())
    t.join(timeout=10)
    httpd.server_close()

    does_not = " ".join(caps["does_not"]).lower()
    assert "transparency service" in does_not
    assert "store" in does_not or "retain" in does_not
    assert caps["retention"].startswith("nothing retained")


def test_hosted_tree_head_cases_from_the_shared_vector():
    """scitt-cose#110: /verify runs the same tree_head_cases every verifier runs."""
    from pathlib import Path

    d = Path(__file__).resolve().parent.parent / "test-vectors/receipt-v1/position-size-edit"
    exp = json.loads((d / "expected.json").read_text())
    for case in exp["tree_head_cases"]:
        req = {
            "receipt_b64": _b64((d / case["receipt"]).read_bytes()),
            "log_pubkey_pem": (d / "log-key.pub").read_text(),
            "leaf_entry_hex": exp["leaf_entry_hex"],
        }
        if case["tree_head"]:
            req["tree_head_root_hex"] = case["tree_head"]["root"]
            req["tree_head_size"] = case["tree_head"]["tree_size"]
        out = verify_payload(req)
        rcpt = out["receipt"]
        assert rcpt["ok"] is case["ok"], (case["description"], out)
        assert out["valid"] is case["ok"], case["description"]
        assert rcpt["position_authenticated"] is case["position_authenticated"], case["description"]
        assert rcpt["failed_at"] == case["failed_at"], case["description"]
        assert rcpt["tree_size"] == case["tree_size"], case["description"]


def test_hosted_rejects_a_half_given_tree_head():
    d = __import__("pathlib").Path(__file__).resolve().parent.parent / "test-vectors/receipt-v1/position-size-edit"
    exp = json.loads((d / "expected.json").read_text())
    req = {
        "receipt_b64": _b64((d / "receipt.cose").read_bytes()),
        "log_pubkey_pem": (d / "log-key.pub").read_text(),
        "leaf_entry_hex": exp["leaf_entry_hex"],
        "tree_head_size": 34,
    }
    out = verify_payload(req)
    assert out["valid"] is False and out["receipt"] == {"ok": False}
    assert any("tree_head_root_hex" in r for r in out["reasons"])


def test_hosted_ccf_receipt_with_a_tree_head_fails_closed():
    import hashlib
    from pathlib import Path

    d = Path(__file__).resolve().parent.parent / "test-vectors/v1/valid-ccf-vds2"
    out = verify_payload(
        {
            "receipt_b64": _b64((d / "receipt.cose").read_bytes()),
            "log_pubkey_pem": (d / "log-key.pub").read_text(),
            "leaf_entry_hex": hashlib.sha256((d / "statement.cose").read_bytes()).hexdigest(),
            "tree_head_root_hex": "00" * 32,
            "tree_head_size": 1,
        }
    )
    assert out["valid"] is False
    assert out["receipt"]["failed_at"] == "tree_head"
    assert out["receipt"]["position_authenticated"] is False


# ---------------------------------------------------------------------------
# base64 transport (#141): either alphabet, never silently different bytes
# ---------------------------------------------------------------------------

#: Bytes whose encoding uses both characters the two alphabets differ in.
_BOTH = bytes([0xFB, 0xEF, 0xBE, 0xFF, 0xFF, 0xFE]) * 20


def _std(data):
    return base64.b64encode(data).decode()


def _url(data):
    return base64.urlsafe_b64encode(data).decode()


@pytest.mark.parametrize(
    "text",
    [
        _std(_BOTH),
        _url(_BOTH),
        _std(_BOTH + b"a").rstrip("="),
        _url(_BOTH + b"ab").rstrip("="),
        "  " + "\r\n".join(_std(_BOTH)[i:i + 16] for i in range(0, len(_std(_BOTH)), 16)) + "\n",
    ],
)
def test_b64_decodes_each_alphabet_exactly(text):
    from hosted_profiles.hosted import _b64 as decode

    assert decode(text).startswith(_BOTH)


def test_b64_alphabets_really_differ_here():
    assert set("+/") <= set(_std(_BOTH)) and set("-_") <= set(_url(_BOTH))


_BAD_B64 = ["!!!not base64!!!", " \n ", "ab+_", "ab-/", "abcd=", "ab=cd", "a", "abc==", "ab===", 7, ["YQ=="], False]


def _bad_requests(fx):
    pub = fx["pub"].decode()
    good = _std(fx["stmt"])
    for bad in _BAD_B64:
        yield "statement_b64", {"statement_b64": bad, "statement_pubkey_pem": pub}
        # refused before the missing log key and leaf are noticed
        yield "receipt_b64", {"statement_b64": good, "receipt_b64": bad}


def test_bad_base64_is_a_bad_request_naming_the_field(fixtures):
    for field, req in _bad_requests(fixtures):
        verdict = verify_payload(req)
        assert verdict["bad_request"] is True and verdict["valid"] is False, req
        assert verdict["reasons"][0].startswith(f"{field}: "), (req, verdict)


@pytest.mark.parametrize("encode", [_std, _url])
def test_both_alphabets_verify_over_asgi(fixtures, encode):
    body = json.dumps(
        {"statement_b64": encode(fixtures["stmt"]), "statement_pubkey_pem": fixtures["pub"].decode()}
    ).encode()
    status, verdict = _drive_asgi(make_asgi_app(), "POST", "/verify", body)
    assert status == 200 and verdict["valid"] is True, verdict


def test_bad_base64_is_400_over_asgi_and_a_failed_verification_is_200(fixtures):
    app = make_asgi_app(verify_rpm=1000)
    for field, req in _bad_requests(fixtures):
        status, verdict = _drive_asgi(app, "POST", "/verify", json.dumps(req).encode())
        assert status == 400 and verdict["reasons"][0].startswith(f"{field}: "), (req, verdict)
    status, verdict = _drive_asgi(app, "POST", "/verify", json.dumps({"statement_b64": "YWJj"}).encode())
    assert status == 200 and verdict["valid"] is False, verdict


def test_bad_base64_is_400_over_http(fixtures):
    httpd = HTTPServer(("127.0.0.1", 0), make_handler())
    host, port = httpd.server_address
    body = json.dumps({"statement_b64": "ab+_"}).encode()
    t = threading.Thread(target=httpd.handle_request)
    t.start()
    try:
        with pytest.raises(HTTPError) as err:
            urlopen(Request(f"http://{host}:{port}/verify", data=body, method="POST"), timeout=10)
        assert err.value.code == 400
        assert json.loads(err.value.read())["reasons"][0].startswith("statement_b64: ")
    finally:
        t.join(timeout=10)
        httpd.server_close()
