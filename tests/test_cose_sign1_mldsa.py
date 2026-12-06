# SPDX-License-Identifier: Apache-2.0
"""ML-DSA-65 (-49) / ML-DSA-87 (-50) COSE_Sign1 and the signer seam.

Covers: sign + verify through a caller-supplied signer and through
``local_signer``; the generic ``verify_sign1`` refusals (alg/key mismatch, wrong
signature length, HashML-DSA / non-empty context), each with its own test; the
Go-generated ML-DSA cases of the CLL -03 signature vectors; and a Go
``crypto/mldsa`` check of this package's output.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

from scitt_cose import cose_sign1 as cs
from scitt_cose.cose_sign1 import CoseError, local_signer, sign_sign1, verify_sign1

ROOT = Path(__file__).resolve().parent
VECTORS = ROOT / "fixtures" / "mldsa" / "cll03_signature_vectors.json"
GO_CHECK = ROOT / "mldsa_go_crosscheck"

ALGS = [("ML-DSA-65", -49, mldsa.MLDSA65PrivateKey, 1952, 3309),
        ("ML-DSA-87", -50, mldsa.MLDSA87PrivateKey, 2592, 4627)]
IDS = [a[0] for a in ALGS]


def _priv_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _pub_pem(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _akp_pub(name: str, code: int, key) -> dict:
    return {1: 7, 3: code, -1: key.public_key().public_bytes_raw()}


def _akp_priv(code: int, key) -> dict:
    return {1: 7, 3: code, -1: key.public_key().public_bytes_raw(), -2: key.private_bytes_raw()}


def _resign(msg: bytes, signature: bytes) -> bytes:
    tag = cbor2.loads(msg)
    prot, unprot, payload, _ = tag.value
    return cbor2.dumps(cbor2.CBORTag(18, [prot, unprot, payload, signature]))


def _signature(msg: bytes) -> bytes:
    return bytes(cbor2.loads(msg).value[3])


@pytest.fixture(params=ALGS, ids=IDS)
def mldsa_case(request):
    name, code, cls, pub_len, sig_len = request.param
    return name, code, cls.generate(), pub_len, sig_len


# --- round trip through the seam ---------------------------------------------


def test_round_trip_through_custom_seam(mldsa_case):
    """A caller-supplied signer that holds the key itself signs; the library
    never sees the key. The seam gets the Sig_structure bytes and the alg name."""
    name, code, key, _, sig_len = mldsa_case
    seen = []

    def kms_like(sig_structure: bytes, alg: str) -> bytes:
        seen.append((sig_structure, alg))
        return key.sign(sig_structure)

    msg = sign_sign1(b"payload", alg=name, signer=kms_like)
    assert len(seen) == 1 and seen[0][1] == name
    # The seam saw exactly the RFC 9052 §4.4 Sig_structure of this message.
    prot = cbor2.loads(msg).value[0]
    assert seen[0][0] == cbor2.dumps(["Signature1", prot, b"", b"payload"])
    assert cbor2.loads(prot)[1] == code
    assert len(_signature(msg)) == sig_len

    assert verify_sign1(msg, public_key_pem=_pub_pem(key)).payload == b"payload"
    assert verify_sign1(msg, cose_key=_akp_pub(name, code, key)).payload == b"payload"


def test_round_trip_local_signer_pem_and_akp_seed(mldsa_case):
    name, code, key, _, _ = mldsa_case
    for signer in (local_signer(_priv_pem(key)), local_signer(_akp_priv(code, key))):
        msg = sign_sign1(b"x", alg=name, signer=signer)
        verify_sign1(msg, public_key_pem=_pub_pem(key))
    msg = sign_sign1(b"x", alg=name, private_key_pem=_priv_pem(key), detached=True)
    assert verify_sign1(msg, cose_key=_akp_pub(name, code, key), detached_payload=b"x").payload == b"x"


def test_seam_default_matches_private_key_pem_path_for_deterministic_alg():
    pem = _priv_pem(ed25519.Ed25519PrivateKey.generate())
    direct = sign_sign1(b"p", alg="Ed25519", private_key_pem=pem)
    via_seam = sign_sign1(b"p", alg="Ed25519", signer=local_signer(pem))
    assert direct == via_seam


def test_seam_must_return_exact_raw_signature(mldsa_case):
    name, _, key, _, sig_len = mldsa_case
    good = key.sign(b"x")
    for bad in (None, "text", good[:-1], good + b"\x00", b""):
        with pytest.raises(CoseError, match="signer for"):
            sign_sign1(b"x", alg=name, signer=lambda tbs, alg, b=bad: b)


def test_seam_der_ecdsa_is_refused_by_length():
    key = ec.generate_private_key(ec.SECP256R1())
    from cryptography.hazmat.primitives import hashes

    der_signer = lambda tbs, alg: key.sign(tbs, ec.ECDSA(hashes.SHA256()))  # noqa: E731
    # A DER signature is almost never exactly 64 bytes; the adapter converts.
    with pytest.raises(CoseError, match="signer for ES256 must return a 64-byte"):
        for _ in range(8):
            sign_sign1(b"x", alg="ES256", signer=der_signer)


def test_exactly_one_signing_and_verifying_key_input():
    pem = _priv_pem(ed25519.Ed25519PrivateKey.generate())
    with pytest.raises(CoseError, match="exactly one"):
        sign_sign1(b"x", alg="EdDSA")
    with pytest.raises(CoseError, match="exactly one"):
        sign_sign1(b"x", alg="EdDSA", private_key_pem=pem, signer=local_signer(pem))
    msg = sign_sign1(b"x", alg="EdDSA", private_key_pem=pem)
    with pytest.raises(CoseError, match="exactly one"):
        verify_sign1(msg)
    with pytest.raises(CoseError, match="exactly one"):
        verify_sign1(msg, public_key_pem=b"x", cose_key={})


# --- local_signer key checks --------------------------------------------------


def test_local_signer_refuses_wrong_key_for_alg():
    k65 = mldsa.MLDSA65PrivateKey.generate()
    with pytest.raises(CoseError, match="requires an ML-DSA-87 private key"):
        sign_sign1(b"x", alg="ML-DSA-87", private_key_pem=_priv_pem(k65))
    with pytest.raises(CoseError, match="requires an Ed25519"):
        sign_sign1(b"x", alg="EdDSA", private_key_pem=_priv_pem(k65))
    ed = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(CoseError, match="requires an ML-DSA-65 private key"):
        sign_sign1(b"x", alg="ML-DSA-65", private_key_pem=_priv_pem(ed))


def test_akp_private_key_requires_pub_matching_seed_and_alg():
    key = mldsa.MLDSA65PrivateKey.generate()
    good = _akp_priv(-49, key)
    no_pub = {k: v for k, v in good.items() if k != -1}
    with pytest.raises(CoseError, match="public key"):
        local_signer(no_pub)
    other = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(CoseError, match="does not match"):
        local_signer({**good, -1: other})
    with pytest.raises(CoseError, match="32-byte seed"):
        local_signer({**good, -2: b"\x00" * 31})
    with pytest.raises(CoseError, match="alg label"):
        local_signer({**good, 3: -8})
    # key alg label differs from the requested alg
    with pytest.raises(CoseError, match="alg label is -49 but the message alg is -50"):
        sign_sign1(b"x", alg="ML-DSA-87", signer=local_signer(good))
    # key_ops that exclude signing
    with pytest.raises(CoseError, match="key_ops"):
        sign_sign1(b"x", alg="ML-DSA-65", signer=local_signer({**good, 4: [2]}))
    sign_sign1(b"x", alg="ML-DSA-65", signer=local_signer({**good, 4: [1]}))


def test_local_signer_reads_the_key_once_even_if_key_ops_list_changes_meanwhile(monkeypatch):
    """The caller mutates its own key_ops list in place while the key is being
    imported (a verify-only key turned into a sign-capable one): the signer must
    still carry the constraints of the one snapshot it validated."""
    key = mldsa.MLDSA65PrivateKey.generate()
    ops = [2]
    cose_key = {**_akp_priv(-49, key), 4: ops}
    real = cs._private_from_cose_key

    def mutate_then_import(k):
        ops[0] = 1  # in-place change between the first and any later read
        return real(k)

    monkeypatch.setattr(cs, "_private_from_cose_key", mutate_then_import)
    signer = local_signer(cose_key)
    with pytest.raises(CoseError, match="key_ops"):
        sign_sign1(b"x", alg="ML-DSA-65", signer=signer)


# --- verify_sign1 generic contract: alg / key-type mismatch ------------------


def _msg(name: str, key) -> bytes:
    return sign_sign1(b"m", alg=name, private_key_pem=_priv_pem(key))


def test_verify_refuses_alg_key_type_mismatch():
    k65, k87 = mldsa.MLDSA65PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
    m65, m87 = _msg("ML-DSA-65", k65), _msg("ML-DSA-87", k87)
    # -49 with an OKP key, an Ed25519 PEM, an EC PEM
    ed = ed25519.Ed25519PrivateKey.generate()
    okp = {1: 1, -1: 6, -2: ed.public_key().public_bytes_raw()}
    with pytest.raises(CoseError, match="not ML-DSA-65"):
        verify_sign1(m65, cose_key=okp)
    with pytest.raises(CoseError, match="not ML-DSA-65"):
        verify_sign1(m65, public_key_pem=_pub_pem(ed))
    with pytest.raises(CoseError, match="not ML-DSA-65"):
        verify_sign1(m65, public_key_pem=_pub_pem(ec.generate_private_key(ec.SECP256R1())))
    # an AKP key of the other parameter set, as PEM and as COSE_Key
    with pytest.raises(CoseError, match="not ML-DSA-65"):
        verify_sign1(m65, public_key_pem=_pub_pem(k87))
    with pytest.raises(CoseError, match="AKP key alg label"):
        verify_sign1(m65, cose_key=_akp_pub("ML-DSA-87", -50, k87))
    # right label, pub of the other parameter set
    with pytest.raises(CoseError, match="1952-byte"):
        verify_sign1(m65, cose_key={1: 7, 3: -49, -1: k87.public_key().public_bytes_raw()})
    with pytest.raises(CoseError, match="not ML-DSA-87"):
        verify_sign1(m87, public_key_pem=_pub_pem(k65))
    # Ed25519 / EdDSA messages with an AKP key
    ed_msg = sign_sign1(b"m", alg="Ed25519", private_key_pem=_priv_pem(ed))
    with pytest.raises(CoseError, match="AKP key alg label"):
        verify_sign1(ed_msg, cose_key=_akp_pub("ML-DSA-65", -49, k65))
    with pytest.raises(CoseError, match="not Ed25519"):
        verify_sign1(ed_msg, public_key_pem=_pub_pem(k65))


def test_verify_refuses_akp_alg_label_mismatch_with_valid_signature():
    """The signature is valid for the key; only the key's alg label is wrong
    (RFC 9964 §7.4)."""
    key = mldsa.MLDSA65PrivateKey.generate()
    msg = _msg("ML-DSA-65", key)
    verify_sign1(msg, cose_key=_akp_pub("ML-DSA-65", -49, key))
    with pytest.raises(CoseError, match="AKP key alg label is -50"):
        verify_sign1(msg, cose_key={**_akp_pub("ML-DSA-65", -49, key), 3: -50})
    with pytest.raises(CoseError, match="no alg label"):
        verify_sign1(msg, cose_key={1: 7, -1: key.public_key().public_bytes_raw()})


def test_verify_cose_key_use_constraints_with_valid_signatures():
    ed = ed25519.Ed25519PrivateKey.generate()
    msg8 = sign_sign1(b"m", alg="EdDSA", private_key_pem=_priv_pem(ed))
    okp = {1: 1, -1: 6, -2: ed.public_key().public_bytes_raw()}
    verify_sign1(msg8, cose_key=okp)
    verify_sign1(msg8, cose_key={**okp, 3: -8, 4: [2]})
    with pytest.raises(CoseError, match="alg label is -19 but the message alg is -8"):
        verify_sign1(msg8, cose_key={**okp, 3: -19})
    with pytest.raises(CoseError, match="key_ops"):
        verify_sign1(msg8, cose_key={**okp, 4: [1]})
    key = mldsa.MLDSA87PrivateKey.generate()
    msg = _msg("ML-DSA-87", key)
    with pytest.raises(CoseError, match="key_ops"):
        verify_sign1(msg, cose_key={**_akp_pub("ML-DSA-87", -50, key), 4: [1]})
    with pytest.raises(CoseError, match="unsupported COSE_Key kty"):
        verify_sign1(msg, cose_key={1: 2})
    with pytest.raises(CoseError, match="Ed25519 \\(crv 6\\)"):
        verify_sign1(msg8, cose_key={**okp, -1: 4})


def test_malformed_cose_key_constraints_are_refused_not_ignored():
    """A present but malformed alg / key_ops is a CoseError (never a TypeError,
    and never silently ignored): None, a scalar, booleans and floats."""
    key = mldsa.MLDSA65PrivateKey.generate()
    msg = _msg("ML-DSA-65", key)
    pub = _akp_pub("ML-DSA-65", -49, key)
    for bad_ops in (None, 1, "sign", [True], [2.0], [None]):
        with pytest.raises(CoseError, match="key_ops"):
            verify_sign1(msg, cose_key={**pub, 4: bad_ops})
    # RFC 9052 allows text entries beside the integers; the integer still decides
    verify_sign1(msg, cose_key={**pub, 4: ["verify", 2]})
    with pytest.raises(CoseError, match="does not allow"):
        verify_sign1(msg, cose_key={**pub, 4: ["verify"]})
    for bad_alg in ([], None, True, -49.0, "x"):
        with pytest.raises(CoseError, match="alg label"):
            verify_sign1(msg, cose_key={**pub, 3: bad_alg})
    priv = _akp_priv(-49, key)
    for bad_ops in (None, 1, [True]):
        with pytest.raises(CoseError, match="key_ops"):
            local_signer({**priv, 4: bad_ops})
    for bad_alg in ([], None, True):
        with pytest.raises(CoseError, match="alg label"):
            local_signer({**priv, 3: bad_alg})


def test_local_signer_constraints_are_frozen_at_creation():
    key = mldsa.MLDSA65PrivateKey.generate()
    cose_key = {**_akp_priv(-49, key), 4: [2]}  # verify only
    signer = local_signer(cose_key)
    del cose_key[4]  # the caller "cleans up" its map afterwards
    with pytest.raises(CoseError, match="key_ops"):
        sign_sign1(b"x", alg="ML-DSA-65", signer=signer)


# --- verify_sign1 generic contract: signature length -------------------------


def test_verify_refuses_wrong_signature_length(mldsa_case):
    name, code, key, _, sig_len = mldsa_case
    msg = _msg(name, key)
    sig = _signature(msg)
    pub = _pub_pem(key)
    assert len(sig) == sig_len
    for bad in (sig[:-1], sig + b"\x00", sig[: sig_len // 2], b""):
        with pytest.raises(CoseError, match=f"{name} COSE signature must be {sig_len} bytes"):
            verify_sign1(_resign(msg, bad), public_key_pem=pub)
    # the other parameter set's length is wrong for this alg too
    other = 4627 if sig_len == 3309 else 3309
    with pytest.raises(CoseError, match="signature must be"):
        verify_sign1(_resign(msg, sig[:1] * other), public_key_pem=pub)


def test_verify_refuses_tampered_signature(mldsa_case):
    name, _, key, _, _ = mldsa_case
    msg = _msg(name, key)
    sig = bytearray(_signature(msg))
    sig[len(sig) // 2] ^= 1
    with pytest.raises(CoseError, match="FAILED"):
        verify_sign1(_resign(msg, bytes(sig)), public_key_pem=_pub_pem(key))


# --- verify_sign1 generic contract: HashML-DSA / non-empty context -----------


def test_verify_refuses_non_empty_context(mldsa_case):
    name, _, key, _, _ = mldsa_case
    msg = sign_sign1(b"m", alg=name, signer=lambda tbs, alg: key.sign(tbs, b"ctx"))
    with pytest.raises(CoseError, match="FAILED"):
        verify_sign1(msg, public_key_pem=_pub_pem(key))
    # control: the empty-context signature verifies
    verify_sign1(sign_sign1(b"m", alg=name, signer=lambda tbs, alg: key.sign(tbs)), public_key_pem=_pub_pem(key))


@pytest.mark.skipif(
    not hasattr(mldsa.MLDSA65PrivateKey, "sign_mu"),
    reason="needs cryptography with sign_mu/verify_mu (49.0 or later) to build a HashML-DSA signature",
)
def test_verify_refuses_hashml_dsa(mldsa_case):
    """A real HashML-DSA (FIPS 204 Algorithm 4, SHA-512 pre-hash) signature over
    the Sig_structure verifies as HashML-DSA but is refused by verify_sign1."""
    name, _, key, _, _ = mldsa_case
    pub = key.public_key()
    oid_sha512 = bytes.fromhex("0609608648016503040203")

    def hash_ml_dsa(tbs: bytes, alg: str) -> bytes:
        m_prime = b"\x01" + b"\x00" + oid_sha512 + hashlib.sha512(tbs).digest()
        tr = hashlib.shake_256(pub.public_bytes_raw()).digest(64)
        mu = hashlib.shake_256(tr + m_prime).digest(64)
        sig = key.sign_mu(mu)
        pub.verify_mu(sig, mu)  # it is a valid HashML-DSA signature over M'
        return sig

    msg = sign_sign1(b"m", alg=name, signer=hash_ml_dsa)
    with pytest.raises(CoseError, match="FAILED"):
        verify_sign1(msg, public_key_pem=_pub_pem(key))


# --- CLL -03 signature vectors (generated with Go crypto/mldsa) --------------

# Generic COSE outcome per case id. The remaining cases are CLL profile cases
# (kid thumbprint, CNSA 2.0 algorithm set): their COSE_Sign1 is valid, but the
# profile's own trust inputs decide, so verify_sign1's contract does not cover
# them.
_REFUSE = {
    "alg-key-mismatch": "alg is|AKP key alg label|not Ed25519|not ML-DSA",
    "signature-length": "signature must be",
    "signature-invalid": "FAILED",
}
_PROFILE_ONLY = {
    "fail-akp-kid-raw-key": "CLL kid thumbprint rule, needs the profile's trust inputs",
    "fail-default-kid-sha384": "CLL kid thumbprint rule, needs the profile's trust inputs",
    "fail-cnsa2-kid-sha256": "CLL kid thumbprint rule, needs the profile's trust inputs",
    "fail-cnsa2-ml-dsa-65": "CNSA 2.0 profile algorithm set, not part of verify_sign1",
    "fail-cnsa2-ed25519": "CNSA 2.0 profile algorithm set, not part of verify_sign1",
}


# The source distribution ships tests/test*.py but not these fixtures (MANIFEST.in
# is not part of this change), so an unpacked sdist (it carries PKG-INFO) skips the
# vector and Go tests instead of failing at collection. In a repository checkout a
# missing asset is an error, never a skip.
_IN_SDIST = (ROOT.parent / "PKG-INFO").exists()


def _vector_cases():
    return [] if _IN_SDIST else json.loads(VECTORS.read_text())["cases"]


def _vector_key(key: dict) -> dict:
    raw = bytes.fromhex(key["pub"])
    if key["kty"] == 7:
        return {1: 7, 3: key["alg"], -1: raw}
    return {1: key["kty"], -1: key["crv"], -2: raw}


@pytest.mark.skipif(_IN_SDIST, reason="fixtures are not in the source distribution")
def test_vectors_file_is_pinned():
    line = (ROOT / "fixtures" / "mldsa" / "SHA256SUMS").read_text().split()
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == line[0]


@pytest.mark.parametrize("case", _vector_cases(), ids=lambda c: c["id"])
def test_cll03_vector_generic_cose_outcome(case):
    if case["id"] in _PROFILE_ONLY:
        pytest.skip(_PROFILE_ONLY[case["id"]])
    msg = bytes.fromhex(case["cose_hex"])
    key = _vector_key(case["key"])
    if case["expect"] == "valid":
        res = verify_sign1(msg, cose_key=key)
        assert res.payload  # the vector payload is attached
        assert res.protected[1] == case["alg"]
        return
    if case["expect"] == "alg-not-accepted":
        # ML-DSA-44 (-48): the profile does not accept it, and this library
        # does not support it at all.
        assert case["alg"] == -48
        with pytest.raises(CoseError, match="alg is|unsupported"):
            verify_sign1(msg, cose_key=key)
        return
    with pytest.raises(CoseError, match=_REFUSE[case["expect"]]):
        verify_sign1(msg, cose_key=key)


# --- Go crypto/mldsa verifies this package's output ---------------------------


def _go_has_mldsa() -> bool:
    if not shutil.which("go"):
        return False
    out = subprocess.run(["go", "version"], capture_output=True, text=True).stdout
    m = re.search(r"go(\d+)\.(\d+)", out)
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (1, 27)


def test_go_crypto_mldsa_verifies_python_output(tmp_path):
    if _IN_SDIST:
        pytest.skip("Go check is not in the source distribution")
    assert GO_CHECK.is_dir(), "tests/mldsa_go_crosscheck is missing"
    if not _go_has_mldsa():
        if os.environ.get("SCITT_REQUIRE_GO") == "1":
            pytest.fail("SCITT_REQUIRE_GO=1 but Go 1.27 or later (crypto/mldsa) is not on PATH")
        pytest.skip("needs Go 1.27 or later (crypto/mldsa)")
    cases = []
    for name, code, cls, _, _ in ALGS:
        key = cls.generate()
        for n in range(2):
            msg = sign_sign1(
                f"payload-{n}".encode() * 40,
                alg=name,
                signer=local_signer(_akp_priv(code, key)),
                protected={3: "application/octet-stream"},
            )
            cases.append(
                {
                    "name": f"{name}-{n}",
                    "alg": code,
                    "pub_hex": key.public_key().public_bytes_raw().hex(),
                    "cose_hex": msg.hex(),
                }
            )
    # Non-vacuity of the outer-structure check: the unprotected slot is not
    # signed, so replacing the map with nil keeps the signature valid, and the Go
    # check must still reject the message as malformed.
    good = bytes.fromhex(cases[0]["cose_hex"])
    prot, _, payload, sig = cbor2.loads(good).value
    nil_unprotected = cbor2.dumps(cbor2.CBORTag(18, [prot, None, payload, sig]))
    cases.append({**cases[0], "name": "malformed-unprotected", "cose_hex": nil_unprotected.hex(), "reject": True})
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(cases))
    run = subprocess.run(
        ["go", "run", ".", str(path)], cwd=GO_CHECK, capture_output=True, text=True, timeout=300
    )
    assert run.returncode == 0, run.stdout + run.stderr
    assert run.stdout.count("OK ") == len(cases)
    assert "OK malformed-unprotected" in run.stdout
