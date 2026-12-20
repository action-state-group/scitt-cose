# SPDX-License-Identifier: Apache-2.0
"""Cross-LANGUAGE conformance for the GENERIC scitt-cose library.

This is the credibility backbone. A COSE_Sign1 / Receipt that round-trips through
its own emitter can be internally consistent yet non-conformant — e.g. reading
CWT_Claims at the wrong integer label (the python-cwt ``CWT_CLAIMS`` enum bug,
``13`` vs the conformant ``15``). Agreement across two *independent
implementations in different languages* is the cure.

Here a clean-room **Go** stack (``tools/scitt-cose-go-verify`` on
``github.com/veraison/go-cose`` + ``github.com/fxamacker/cbor``, with a
clean-room RFC 9162 Merkle fold) independently verifies the bytes the **generic**
``scitt_cose`` Python library produces — Signed Statements *and* Receipts — and
agrees on accept/reject and on the reconstructed Merkle root.

The Go tool is PROFILE-OPAQUE: it knows nothing about any application profile.
This test therefore asserts only generic SCITT/COSE/CWT fields.

CI gate: by default this module SKIPS gracefully when ``go`` is missing or the
verifier can't be built (e.g. no module-proxy network). Set ``SCITT_REQUIRE_GO=1``
(CI does) to turn those skips into FAILURES — so the cross-language check can
never silently disappear from the credibility story.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from importlib.metadata import version
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from scitt_cose import build_receipt, build_signed_statement, merkle_root, parse_signed_statement


def _go_tool_dir() -> Path:
    """Locate the Go verifier across layouts: env override, then the package's
    sibling (monorepo: tools/scitt-cose-go-verify), then a subdir of the package
    root (standalone repo: ./scitt-cose-go-verify)."""
    override = os.environ.get("SCITT_GO_VERIFIER_DIR")
    if override:
        return Path(override)
    pkg_root = Path(__file__).resolve().parents[1]
    for candidate in (pkg_root.parent / "scitt-cose-go-verify",
                      pkg_root / "scitt-cose-go-verify"):
        if candidate.is_dir():
            return candidate
    return pkg_root.parent / "scitt-cose-go-verify"  # default; build will skip/fail


_GO_TOOL_DIR = _go_tool_dir()
_REQUIRE_GO = os.environ.get("SCITT_REQUIRE_GO") == "1"


def _skip_or_fail(reason: str) -> None:
    """SKIP normally; FAIL when SCITT_REQUIRE_GO=1 (the cross-check must run)."""
    if _REQUIRE_GO:
        pytest.fail(f"SCITT_REQUIRE_GO=1 but cross-language check unavailable: {reason}")
    pytest.skip(reason)


def _pem(kind: str) -> tuple[bytes, bytes]:
    if kind == "EdDSA":
        sk = ed25519.Ed25519PrivateKey.generate()
    else:
        sk = ec.generate_private_key(ec.SECP256R1())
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


@pytest.fixture(scope="session")
def go_verifier(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Build the Go verifier once per session; SKIP/FAIL if Go is unavailable."""
    go = shutil.which("go")
    if go is None:
        _skip_or_fail("go is not on PATH")
    out = tmp_path_factory.mktemp("go-bin") / "scitt-cose-go-verify"
    try:
        proc = subprocess.run(
            [go, "build", "-o", str(out), "."],
            cwd=str(_GO_TOOL_DIR),
            capture_output=True,
            text=True,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:  # pragma: no cover - env
        _skip_or_fail(f"could not run `go build`: {exc}")
    if proc.returncode != 0:  # pragma: no cover - env
        _skip_or_fail(f"Go verifier failed to build (likely no module proxy):\n{proc.stderr}")
    return str(out)


def _run_go(binary: str, args: list[str]):
    proc = subprocess.run([binary, *args], capture_output=True, text=True, timeout=60)
    return proc, json.loads(proc.stdout)


def _write(tmp_path: Path, name: str, data: bytes) -> str:
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


# --- Signed Statement: accept ----------------------------------------------


@pytest.mark.parametrize("alg", ["EdDSA", "ES256"])
def test_generic_statement_verifies_under_go_cose(alg, go_verifier, tmp_path):
    priv, pub = _pem(alg)
    stmt = build_signed_statement(
        b'{"opaque":"bytes"}',
        alg=alg,
        private_key_pem=priv,
        issuer="https://issuer.example",
        subject="urn:anything:goes",
        content_type="application/widget+json",
        extra_cwt_claims={"profile_thing": "abc"},
    )
    s = _write(tmp_path, "stmt.cose", stmt)
    k = _write(tmp_path, "pub.pem", pub)

    proc, report = _run_go(go_verifier, ["--statement", s, "--pubkey", k, "--alg", alg])

    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    assert report["valid"] is True, report
    # Cross-language agreement on the generic envelope fields.
    assert report["alg"] == alg
    assert report["iss"] == "https://issuer.example"
    assert report["sub"] == "urn:anything:goes"
    assert report["content_type"] == "application/widget+json"
    # Profile claims surface verbatim — the Go tool does not interpret them.
    assert report["string_claims"]["profile_thing"] == "abc"


# --- Signed Statement: reject tampered payload ------------------------------


def test_tampered_statement_rejected_by_go_cose(go_verifier, tmp_path):
    priv, pub = _pem("EdDSA")
    stmt = build_signed_statement(
        b"original payload",
        alg="EdDSA",
        private_key_pem=priv,
        issuer="i",
        subject="s",
        content_type="text/plain",
    )
    tag = cbor2.loads(stmt)
    v = list(tag.value)  # cbor2>=6 returns an immutable tuple — rebuild
    payload = bytearray(v[2])
    payload[0] ^= 0x01
    v[2] = bytes(payload)
    s = _write(tmp_path, "tampered.cose", cbor2.dumps(cbor2.CBORTag(tag.tag, v)))
    k = _write(tmp_path, "pub.pem", pub)

    proc, report = _run_go(go_verifier, ["--statement", s, "--pubkey", k, "--alg", "EdDSA"])

    assert proc.returncode != 0
    assert report["valid"] is False, report


# --- Receipt: accept + Merkle-root agreement --------------------------------


@pytest.mark.parametrize("alg", ["EdDSA", "ES256"])
def test_generic_receipt_verifies_under_go(alg, go_verifier, tmp_path):
    priv, pub = _pem(alg)
    entries = [bytes([i]).hex() for i in range(5)]
    receipt = build_receipt(
        leaf_entry_hex=entries[2],
        leaf_index=2,
        tree_entries_hex=entries,
        alg=alg,
        log_private_key_pem=priv,
    )
    r = _write(tmp_path, "r.cose", receipt)
    k = _write(tmp_path, "log.pem", pub)

    proc, report = _run_go(
        go_verifier,
        ["--receipt", r, "--log-pubkey", k, "--leaf-entry-hex", entries[2]],
    )

    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    rc = report["receipt"]
    assert rc["ok"] is True, report
    assert rc["tree_size"] == 5
    assert rc["leaf_index"] == 2
    # The Go tool reconstructs the root clean-room; it must equal Python's root.
    assert rc["root"] == merkle_root(entries)


# --- Receipt: reject wrong leaf ---------------------------------------------


def test_receipt_wrong_leaf_rejected_by_go(go_verifier, tmp_path):
    priv, pub = _pem("EdDSA")
    entries = [bytes([i]).hex() for i in range(5)]
    receipt = build_receipt(
        leaf_entry_hex=entries[2],
        leaf_index=2,
        tree_entries_hex=entries,
        alg="EdDSA",
        log_private_key_pem=priv,
    )
    r = _write(tmp_path, "r.cose", receipt)
    k = _write(tmp_path, "log.pem", pub)

    proc, report = _run_go(
        go_verifier,
        ["--receipt", r, "--log-pubkey", k, "--leaf-entry-hex", entries[3]],
    )

    assert proc.returncode != 0
    assert report["receipt"]["ok"] is False, report


# --- Signed Statement: header claims only after the signature verifies ------

_CLAIMS_WITHHELD_PREFIX = "protected header claims withheld"


def _claims_statement(priv: bytes) -> bytes:
    return build_signed_statement(
        b'{"opaque":"bytes"}',
        alg="EdDSA",
        private_key_pem=priv,
        issuer="https://issuer.example",
        subject="urn:anything:goes",
        content_type="application/widget+json",
        extra_cwt_claims={"profile_thing": "abc"},
    )


def _corrupt_signature(stmt: bytes) -> bytes:
    tag = cbor2.loads(stmt)
    v = list(tag.value)
    sig = bytearray(v[3])
    sig[0] ^= 0x01
    v[3] = bytes(sig)
    return cbor2.dumps(cbor2.CBORTag(tag.tag, v))


@pytest.mark.parametrize("case", ["wrong_key", "corrupted_signature"])
def test_unverified_statement_withholds_claims_in_python_and_go(case, go_verifier, tmp_path):
    """Python and Go agree: a statement that does not verify under the pinned
    key yields no authenticated iss/sub/content_type/claims in either."""
    priv, pub = _pem("EdDSA")
    stmt = _claims_statement(priv)
    if case == "wrong_key":
        _, pub = _pem("EdDSA")
    else:
        stmt = _corrupt_signature(stmt)

    py = parse_signed_statement(stmt, public_key_pem=pub)
    assert py["signature_verified"] is False
    assert py["issuer"] is None and py["subject"] is None
    assert py["content_type"] is None and py["claims"] == {}

    s = _write(tmp_path, "stmt.cose", stmt)
    k = _write(tmp_path, "pub.pem", pub)
    proc, report = _run_go(go_verifier, ["--statement", s, "--pubkey", k, "--alg", "EdDSA"])

    assert proc.returncode != 0
    assert report["valid"] is False, report
    assert report["iss"] == "" and report["sub"] == ""
    assert report["content_type"] == ""
    assert "kid" not in report and "string_claims" not in report
    assert _CLAIMS_WITHHELD_PREFIX in report["error"]


def test_verified_statement_exposes_claims_in_python_and_go(go_verifier, tmp_path):
    priv, pub = _pem("EdDSA")
    stmt = _claims_statement(priv)

    py = parse_signed_statement(stmt, public_key_pem=pub)
    assert py["signature_verified"] is True

    s = _write(tmp_path, "stmt.cose", stmt)
    k = _write(tmp_path, "pub.pem", pub)
    proc, report = _run_go(go_verifier, ["--statement", s, "--pubkey", k, "--alg", "EdDSA"])

    assert proc.returncode == 0, f"{proc.stdout}\n{proc.stderr}"
    assert report["valid"] is True
    assert report["iss"] == py["issuer"] == "https://issuer.example"
    assert report["sub"] == py["subject"] == "urn:anything:goes"
    assert report["content_type"] == py["content_type"] == "application/widget+json"
    assert report["string_claims"]["profile_thing"] == py["claims"]["profile_thing"] == "abc"
    assert _CLAIMS_WITHHELD_PREFIX not in report.get("error", "")


def test_ccf_unsupported_alg_keeps_the_root_like_python(go_verifier, tmp_path):
    """scitt-cose#91: an unsupported alg fails the signature step after the CCF
    root is rebuilt, so Go reports that root with ok false, as Python does."""
    import hashlib

    from scitt_cose import verify_receipt

    vector = Path(__file__).resolve().parents[1] / "test-vectors" / "v1" / "valid-ccf-vds2"
    leaf = hashlib.sha256((vector / "statement.cose").read_bytes()).hexdigest()
    tagged = cbor2.loads((vector / "receipt.cose").read_bytes())
    protected, unprotected, payload, signature = tagged.value
    header = cbor2.loads(protected)
    header[1] = -36  # ES512, which neither verifier supports
    receipt = cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps(header), unprotected, payload, signature]))
    log_pub = (vector / "log-key.pub").read_bytes()

    py_res = verify_receipt(receipt, leaf_entry_hex=leaf, log_public_key_pem=log_pub)
    assert not py_res.ok and py_res.root is not None

    r = _write(tmp_path, "r.cose", receipt)
    k = _write(tmp_path, "log.pem", log_pub)
    _proc, report = _run_go(go_verifier, ["--receipt", r, "--log-pubkey", k, "--leaf-entry-hex", leaf])
    assert report["receipt"]["ok"] is False
    assert report["receipt"]["root"] == py_res.root
    assert "unsupported alg code point" in report["receipt"]["error"]


# --- ML-DSA (-49 / -50): verified on Go 1.27+, "not checked" below ----------


def _mldsa_keys(alg: str) -> tuple[bytes, bytes, bytes]:
    """A fresh ML-DSA key as (private PEM, public SPKI PEM, AKP public COSE_Key)."""
    import cbor2
    from cryptography.hazmat.primitives.asymmetric import mldsa

    sk = (mldsa.MLDSA65PrivateKey if alg == "ML-DSA-65" else mldsa.MLDSA87PrivateKey).generate()
    priv = sk.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pk = sk.public_key()
    pub = pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    akp = cbor2.dumps({1: 7, 3: -49 if alg == "ML-DSA-65" else -50, -1: pk.public_bytes_raw()})
    return priv, pub, akp


@pytest.mark.parametrize("alg", ["ML-DSA-65", "ML-DSA-87"])
def test_ml_dsa_statement_and_receipt_under_go(alg, go_verifier, tmp_path):
    """A fresh Python ML-DSA signature is verified by the Go tool when it was
    built with Go 1.27+ (crypto/mldsa) and reported as "ML-DSA not checked",
    never a pass, when it was not; a tampered signature never verifies."""
    priv, pub, akp = _mldsa_keys(alg)
    entries = [bytes([i]).hex() for i in range(5)]
    stmt = build_signed_statement(
        b"payload", alg=alg, private_key_pem=priv, issuer="https://issuer.example",
        subject="s", content_type="text/plain",
    )
    receipt = build_receipt(
        leaf_entry_hex=entries[2], leaf_index=2, tree_entries_hex=entries,
        alg=alg, log_private_key_pem=priv,
    )
    s, r = _write(tmp_path, "stmt.cose", stmt), _write(tmp_path, "r.cose", receipt)
    bad_r = _write(tmp_path, "bad.cose", receipt[:-100] + bytes([receipt[-100] ^ 1]) + receipt[-99:])
    pem, akp_file = _write(tmp_path, "pub.pem", pub), _write(tmp_path, "akp.cbor", akp)
    leaf = entries[2]

    runs = {
        "statement pem": ["--statement", s, "--pubkey", pem, "--alg", alg],
        "statement akp": ["--statement", s, "--akp-key", akp_file, "--alg", alg],
        "receipt pem": ["--receipt", r, "--log-pubkey", pem, "--leaf-entry-hex", leaf],
        "receipt akp": ["--receipt", r, "--log-akp-key", akp_file, "--leaf-entry-hex", leaf],
    }
    tampered = ["--receipt", bad_r, "--log-pubkey", pem, "--leaf-entry-hex", leaf]

    proc, report = _run_go(go_verifier, runs["statement pem"])
    verified = proc.returncode == 0
    expected = os.environ.get("SCITT_MLDSA_GO")
    if expected:
        assert verified == (expected == "verify"), (expected, report)
    for what, args in runs.items():
        proc, report = _run_go(go_verifier, args)
        err = report.get("error") or (report.get("receipt") or {}).get("error") or ""
        if verified:
            assert proc.returncode == 0 and report["valid"] is True, (what, report)
        else:
            assert proc.returncode != 0 and report["valid"] is False, (what, report)
            assert "ML-DSA not checked" in err, (what, report)
    proc, report = _run_go(go_verifier, tampered)
    assert proc.returncode != 0 and report["valid"] is False, report
    if verified:
        assert "ML-DSA not checked" not in report["receipt"]["error"], report


# --- Signed Statement: encoding ---------------------------------------------

_ENCODING = Path(__file__).resolve().parents[1] / "test-vectors" / "statement-encoding"
_ENCODING_CASES = json.loads((_ENCODING / "cases.json").read_text())
_CBOR2_5 = version("cbor2").startswith("5.")


@pytest.mark.parametrize("case", _ENCODING_CASES, ids=lambda c: c["name"])
def test_statement_encoding_in_python_and_go(case, go_verifier):
    path = _ENCODING / f"{case['name']}.cose"
    pub = (_ENCODING / "issuer-key.pub").read_bytes()
    # The signature in the message covers the protected and payload octets the
    # message carries, so a refusal below is about the encoding and not about
    # the signature.
    message = path.read_bytes()
    protected, _, payload, signature = cbor2.loads(message).value
    if "protected_sha256" in case:  # a large header, pinned by its hash
        assert hashlib.sha256(protected).hexdigest() == case["protected_sha256"]
    else:
        assert protected == bytes.fromhex(case["protected"])
    serialization.load_pem_public_key(pub).verify(
        signature, cbor2.dumps(["Signature1", protected, b"", payload])
    )

    python = case.get("python_cbor2_5", case["python"]) if _CBOR2_5 else case["python"]
    parsed = parse_signed_statement(message, public_key_pem=pub)
    assert (parsed["signature_verified"] is True) == (python == "accept"), parsed

    proc, report = _run_go(
        go_verifier, ["--statement", str(path), "--pubkey", str(_ENCODING / "issuer-key.pub")]
    )
    assert (proc.returncode == 0) == (case["go"] == "accept"), report
    assert report["valid"] is (case["go"] == "accept"), report
    # What Python 6 and Go both refuse is refused by the encoding check itself.
    if case["go"] == "reject" and case["python"] == "reject":
        outer = case["name"].startswith("outer-") or case["name"].endswith("-unprotected")
        where = "message" if outer else "protected header"
        assert f"{where} encoding:" in report["error"], report
