# SPDX-License-Identifier: Apache-2.0
"""The bundle page's own witness check (viewer/src/witness.js, via the real
BUNDLE_JS ``describeWitness``).

The page checks, in the reader's browser: the bundle's signed checkpoint; each
witness receipt, under a key from a witness list the READER chose (never one
the bundle supplies); a cadence chain from the checkpoint to a witnessed
checkpoint; and "in part", an earlier witnessed checkpoint the bundle's
checkpoint extends. It names the level it checked, and says when it only found
evidence present.

Fixtures in tests/fixtures/witness/ were written by a producer (capsulectl)
and pass its own ``verify --bundle --witness-directory``: ``direct.json`` (a
receipt on the bundle's checkpoint), ``cadence-all.json`` (a cadence chain to
a witnessed checkpoint of the same size), ``cadence-part.json`` (the chain
reaches an earlier checkpoint: 5 of 6 entries). Each is cut down to its
``checkpoint`` and its ``x-cadence-witness/v0`` extension, which is all the
witness check reads. The witness keys are test keys.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hosted_profiles.hosted import _PUBLISHED_WITNESS_LIST, BUNDLE_JS, MMR_JS, WITNESS_LIST_JS
from scitt_cose import merkle
from scitt_cose.receipt import build_receipt, verify_receipt

HERE = Path(__file__).parent
HARNESS = HERE / "js_harness_bundle.mjs"
FIXTURES = HERE / "fixtures" / "witness"
CADENCE = "x-cadence-witness/v0"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not available")


@pytest.fixture(scope="module")
def js_paths():
    paths = []
    for src in (MMR_JS, BUNDLE_JS):
        f = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False)
        f.write(src)
        f.close()
        paths.append(Path(f.name))
    yield paths
    for p in paths:
        p.unlink(missing_ok=True)


def check(js_paths, bundle, witness_list=None, list_name="your list"):
    op = {
        "fn": "checkWitness",
        "bundle": bundle,
        "list": None if witness_list is None else json.dumps(witness_list),
        "listName": list_name,
    }
    result = subprocess.run(
        ["node", str(HARNESS), str(js_paths[0]), str(js_paths[1])],
        input=json.dumps(op), capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    return out["checked"], out["described"]


def load(name):
    return json.loads((FIXTURES / name).read_text())


def rows_of(described, status):
    return [r for r in described["rows"] if r["status"] == status]


# ---------------------------------------------------------------------------
# The three levels, checked
# ---------------------------------------------------------------------------


def test_direct_receipt_checked_under_the_readers_list(js_paths):
    checked, described = check(js_paths, load("direct.json"), load("direct-witnesses.json"))
    assert checked["checkpoint"]["status"] == "pass"
    assert checked["rung"] == "witnessed"
    assert [r["status"] for r in checked["receipts"]] == ["pass"]
    assert described["verdict"]["label"] == "Checked: witnessed"
    assert "your list" in described["verdict"]["text"]


def test_cadence_chain_to_a_witnessed_checkpoint(js_paths):
    checked, described = check(js_paths, load("cadence-all.json"), load("cadence-witnesses.json"))
    assert checked["chain"]["status"] == "pass"
    assert checked["rung"] == "witnessed"
    assert described["verdict"]["label"] == "Checked: witnessed"


def test_witnessed_in_part_names_how_much(js_paths):
    checked, described = check(js_paths, load("cadence-part.json"), load("cadence-witnesses.json"))
    assert checked["rung"] == "witnessed_in_part"
    assert (checked["stepsWitnessed"], checked["steps"]) == (5, 6)
    assert described["verdict"]["label"] == "Checked: witnessed in part"
    text = described["verdict"]["text"]
    assert "covering the first 5 of 6 entries" in text
    assert "Entry 6 is signed by the log's key only" in text


@pytest.mark.parametrize("name", ["x-cadence-witness/v0", "cadence-witness/v0", "x-deal-cadence-v0"])
def test_the_chain_is_read_under_its_name_and_both_earlier_names(js_paths, name):
    b = load("cadence-part.json")
    chain = b["extensions"].pop(CADENCE)
    if name == "x-deal-cadence-v0":  # its chain named the log deal_log_id
        chain["deal_log_id"] = chain.pop("log_id")
    b["extensions"][name] = chain
    checked, _ = check(js_paths, b, load("cadence-witnesses.json"))
    assert checked["rung"] == "witnessed_in_part", name


def test_an_unknown_extension_is_not_read_as_a_chain(js_paths):
    b = load("cadence-part.json")
    b["extensions"]["cadence-witness/v9"] = b["extensions"].pop(CADENCE)
    checked, described = check(js_paths, b, load("cadence-witnesses.json"))
    assert checked["chain"] is None
    assert described["verdict"]["label"] == "Signed only"


# ---------------------------------------------------------------------------
# Present is not checked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["direct.json", "cadence-all.json", "cadence-part.json"])
def test_no_list_chosen_is_present_not_checked_never_a_pass(js_paths, name):
    checked, described = check(js_paths, load(name), None)
    assert checked["rung"] is None
    assert checked["status"] == "withheld"
    assert described["verdict"]["label"] == "Found present, not checked"
    assert "signed by the log's key only" in described["verdict"]["text"]
    assert all("present, not checked" in r["reason"] for r in checked["receipts"])


def test_a_list_without_this_witness_does_not_check_it(js_paths):
    other = {"witnesses": [{"name": "other", "endpoint": "https://other.example", "key_ids": ["ab" * 32]}]}
    checked, described = check(js_paths, load("direct.json"), other)
    assert checked["rung"] is None
    assert "has no entry for this witness" in checked["receipts"][0]["reason"]
    assert described["verdict"]["label"] == "Found present, not checked"


def test_a_rekor_row_is_not_checked_here(js_paths):
    row = dict(load("direct-witnesses.json")["witnesses"][0], binding="rekor")
    checked, _ = check(js_paths, load("direct.json"), {"witnesses": [row]})
    assert checked["rung"] is None
    assert checked["receipts"][0]["status"] == "withheld"


def test_the_published_list_does_not_vouch_for_a_witness_it_lacks(js_paths):
    """The published list shipped with the page names real witnesses only;
    a test witness's receipt stays unchecked under it."""
    checked, described = check(js_paths, load("direct.json"), _PUBLISHED_WITNESS_LIST, "the published list")
    assert checked["rung"] is None
    assert "the published list" in described["verdict"]["text"]


def test_the_published_list_is_offered_with_its_source():
    assert WITNESS_LIST_JS.startswith("globalThis.PUBLISHED_WITNESS_LIST=")
    payload = json.loads(WITNESS_LIST_JS[len("globalThis.PUBLISHED_WITNESS_LIST="):].rstrip().rstrip(";"))
    assert payload["source"]["url"].endswith("/witnesses.json")
    assert len(payload["source"]["commit"]) == 40
    assert payload["list"] == _PUBLISHED_WITNESS_LIST
    endpoints = [w["endpoint"] for w in payload["list"]["witnesses"]]
    assert "https://witness.agentactioncapsule.org" in endpoints


# ---------------------------------------------------------------------------
# Wrong keys and tampering fail, and say where
# ---------------------------------------------------------------------------


def test_a_receipt_under_another_key_fails(js_paths):
    lst = load("direct-witnesses.json")
    lst["witnesses"][0]["key_ids"] = ["ab" * 32]
    checked, described = check(js_paths, load("direct.json"), lst)
    assert checked["status"] == "fail"
    assert checked["rung"] is None
    assert described["verdict"]["label"] == "Witness check FAILED"


def test_a_key_listed_as_spki_der_is_used(js_paths):
    lst = load("direct-witnesses.json")
    row = lst["witnesses"][0]
    raw = bytes.fromhex(row["key_ids"][0])
    der = bytes.fromhex("302a300506032b6570032100") + raw
    row["public_keys"] = [base64.b64encode(der).decode()]
    row["key_ids"] = [hashlib.sha256(der).hexdigest()]
    checked, _ = check(js_paths, load("direct.json"), lst)
    assert checked["rung"] == "witnessed"


def _flip_signature_byte(cose_b64u: str) -> str:
    raw = bytearray(base64.urlsafe_b64decode(cose_b64u + "=" * (-len(cose_b64u) % 4)))
    raw[-1] ^= 1
    return base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")


def test_a_forged_checkpoint_signature_fails_first(js_paths):
    b = load("direct.json")
    b["checkpoint"]["cose"] = _flip_signature_byte(b["checkpoint"]["cose"])
    checked, described = check(js_paths, b, load("direct-witnesses.json"))
    assert checked["checkpoint"]["status"] == "fail"
    assert "signature does not verify" in checked["checkpoint"]["reason"]
    assert described["verdict"]["label"] == "Witness check FAILED"


def test_the_bundles_copy_of_the_root_must_match_the_signed_one(js_paths):
    b = load("direct.json")
    b["checkpoint"]["root"] = "00" * 32
    checked, _ = check(js_paths, b, load("direct-witnesses.json"))
    assert checked["checkpoint"]["status"] == "fail"
    assert "root" in checked["checkpoint"]["reason"]


def _cadence(b):
    return b["extensions"][CADENCE]


@pytest.mark.parametrize(
    "name,tamper,reason",
    [
        ("cadence-all.json", lambda c: c["path"].__setitem__(0, "ab" * 32), "not included"),
        ("cadence-all.json", lambda c: c.__setitem__("salt", "00" * 32), "not included"),
        ("cadence-all.json", lambda c: c.__setitem__("index", c["index"] ^ 1), "not included"),
        ("cadence-all.json", lambda c: c.__setitem__("size", c["size"] + 1), "does not name this checkpoint"),
        ("cadence-all.json", lambda c: c["path"].pop(), "malformed"),
        ("cadence-part.json", lambda c: c["earlier"]["consistency_proof"]["new_peaks"].__setitem__(0, "ab" * 32),
         "does not extend"),
        ("cadence-part.json", lambda c: c.__setitem__("extent", "all"), "does not name this checkpoint"),
        ("cadence-part.json",
         lambda c: c["earlier"]["checkpoint"].__setitem__("cose", c["cadence"]["checkpoint"]["cose"]),
         "not an earlier checkpoint of this log"),
    ],
)
def test_a_tampered_chain_fails_and_says_where(js_paths, name, tamper, reason):
    b = load(name)
    tamper(_cadence(b))
    checked, described = check(js_paths, b, load("cadence-witnesses.json"))
    assert checked["chain"]["status"] == "fail", checked
    assert reason in checked["chain"]["reason"]
    assert checked["rung"] is None
    assert described["verdict"]["label"] == "Witness check FAILED"


def _b64u_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _resign(cose_b64u, key, claims=None):
    """The COSE checkpoint signed again by ``key``, with ``claims`` replaced."""
    protected, unprotected, payload, _ = cbor2.loads(_b64u_decode(cose_b64u)).value
    header = cbor2.loads(protected)
    header[4] = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    protected = cbor2.dumps(header, canonical=True)
    if claims:
        payload = cbor2.dumps({**cbor2.loads(payload), **claims}, canonical=True)
    signature = key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    raw = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]))
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _cadence_over_a_positional_leaf():
    """``cadence-all.json`` signed by a test key, its cadence log a one-entry
    ``mmr-profile-01`` log over the same chain."""
    bundle = load("cadence-all.json")
    key = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
    kid = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    checkpoint, chain = bundle["checkpoint"], _cadence(bundle)
    checkpoint["cose"] = _resign(checkpoint["cose"], key)
    if "key_id" in checkpoint:
        checkpoint["key_id"] = kid
    body = json.dumps(
        {
            "checkpoint_sha256": hashlib.sha256(_b64u_decode(checkpoint["cose"])).hexdigest(),
            "log_id": chain["log_id"],
            "salt": chain["salt"],
            "size": chain["size"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    node = hashlib.sha256(b"\x00" + body.encode()).digest()
    for level, sibling in enumerate(chain["path"]):
        sibling = bytes.fromhex(sibling)
        pair = sibling + node if (chain["index"] >> level) & 1 else node + sibling
        node = hashlib.sha256(b"\x01" + pair).digest()
    # leaf 0 of an mmr-profile-01 log: node index 0, so position 1
    root = hashlib.sha256(
        b"\x00" + (1).to_bytes(8, "big") + hashlib.sha256(b"").digest() + node
    ).digest()
    inner = chain["cadence"]
    inner["checkpoint"] = {
        "cose": _resign(
            inner["checkpoint"]["cose"],
            key,
            {"log_size": 1, "commitment": root, "prev_size": 0, "prev_commitment": b""},
        )
    }
    inner.pop("witnesses", None)
    inner["entry_index"] = 0
    inner["inclusion_proof"] = {
        "v": 1, "kind": "inclusion", "size": 1, "leaf_index": 0,
        "witness": [], "peaks_left": [], "peaks_right": [],
    }
    inner["leaf"] = "mmr-profile-01"
    return bundle


def test_a_cadence_log_with_the_positional_leaf_is_included(js_paths):
    checked, _ = check(js_paths, _cadence_over_a_positional_leaf(), load("cadence-witnesses.json"))
    assert checked["chain"]["status"] == "pass", checked


@pytest.mark.parametrize(
    "leaf,reason",
    [
        (None, "checked the cll-02 leaf, as the chain names none"),
        ("cll-02", "checked the cll-02 leaf)"),
        ("other", "leaf_format_invalid"),
    ],
)
def test_only_the_leaf_the_chain_names_is_checked(js_paths, leaf, reason):
    b = _cadence_over_a_positional_leaf()
    inner = _cadence(b)["cadence"]
    if leaf is None:
        del inner["leaf"]
    else:
        inner["leaf"] = leaf
    checked, _ = check(js_paths, b, load("cadence-witnesses.json"))
    assert checked["chain"]["status"] == "fail", checked
    assert reason in checked["chain"]["reason"], checked


def test_an_older_cadence_log_is_not_retried_as_the_positional_leaf(js_paths):
    b = load("cadence-all.json")
    _cadence(b)["cadence"]["leaf"] = "mmr-profile-01"
    checked, _ = check(js_paths, b, load("cadence-witnesses.json"))
    assert "checked the mmr-profile-01 leaf)" in checked["chain"]["reason"], checked


def test_a_cadence_checkpoint_signed_by_another_key_fails(js_paths):
    b = load("cadence-all.json")
    inner = _cadence(b)["cadence"]["checkpoint"]
    inner["cose"] = _flip_signature_byte(inner["cose"])
    checked, _ = check(js_paths, b, load("cadence-witnesses.json"))
    assert checked["chain"]["status"] == "fail"
    assert "cadence checkpoint does not verify" in checked["chain"]["reason"]


# ---------------------------------------------------------------------------
# Receipts from a larger log (the fixtures' witness logs hold one entry)
# ---------------------------------------------------------------------------


def _larger_log_receipt(entry_hex: str, index: int = 4, size: int = 7):
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    entries = [hashlib.sha256(bytes([i])).hexdigest() for i in range(size)]
    entries[index] = entry_hex
    receipt = build_receipt(leaf_entry_hex=entry_hex, leaf_index=index, tree_entries_hex=entries,
                            alg="EdDSA", log_private_key_pem=pem)
    return receipt, raw, key


@pytest.mark.parametrize("index,size", [(0, 2), (4, 7), (6, 7), (5, 13)])
def test_a_receipt_from_a_larger_log_verifies(js_paths, index, size):
    b = load("direct.json")
    w = b["checkpoint"]["witnesses"][0]
    receipt, raw, key = _larger_log_receipt(w["entry_hash"], index, size)
    # the scitt-cose receipt verifier agrees with the page
    pub_pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert verify_receipt(receipt, leaf_entry_hex=w["entry_hash"], log_public_key_pem=pub_pem).ok
    w.update(receipt_b64=base64.b64encode(receipt).decode(), leaf_index=index, tree_size=str(size))
    lst = {"witnesses": [{"name": "w", "endpoint": w["ts_url"], "key_ids": [raw.hex()]}]}
    checked, _ = check(js_paths, b, lst)
    assert checked["rung"] == "witnessed", checked
    # the same receipt filed at the wrong index fails
    w["leaf_index"] = (index + 1) % size
    checked, _ = check(js_paths, copy.deepcopy(b), lst)
    assert checked["receipts"][0]["status"] == "fail"


def test_a_receipt_for_another_checkpoint_fails(js_paths):
    b = load("direct.json")
    b["checkpoint"]["witnesses"][0]["entry_hash"] = "ab" * 32
    checked, _ = check(js_paths, b, load("direct-witnesses.json"))
    assert checked["receipts"][0]["status"] == "fail"
    assert "different checkpoint" in checked["receipts"][0]["reason"]


def test_a_receipt_with_an_attached_payload_fails(js_paths):
    # The payload slot carries the root itself, so the signature verifies over
    # the rebuilt root; a Receipt's payload is detached, so it still fails.
    b = load("direct.json")
    w = b["checkpoint"]["witnesses"][0]
    receipt, raw, _ = _larger_log_receipt(w["entry_hash"])
    tag = cbor2.loads(receipt)
    protected, unprotected, _, signature = tag.value
    proof = cbor2.loads(unprotected[396][-1][0])
    root = merkle.root_from_inclusion_proof(w["entry_hash"], 4, 7, [p.hex() for p in proof[2]])
    attached = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, bytes.fromhex(root), signature]))
    lst = {"witnesses": [{"name": "w", "endpoint": w["ts_url"], "key_ids": [raw.hex()]}]}
    w.update(receipt_b64=base64.b64encode(receipt).decode(), leaf_index=4, tree_size=7)
    checked, _ = check(js_paths, copy.deepcopy(b), lst)
    assert checked["receipts"][0]["status"] == "pass", checked
    w["receipt_b64"] = base64.b64encode(attached).decode()
    checked, _ = check(js_paths, b, lst)
    assert checked["receipts"][0]["status"] == "fail", checked


def test_an_es256_receipt_never_passes(js_paths):
    # The page checks EdDSA receipts under Ed25519 keys only. A list row's
    # P-256 key is not one it loads, and the 64-hex key id it then reads as a
    # raw Ed25519 key cannot verify an ES256 receipt, so the receipt fails.
    b = load("direct.json")
    w = b["checkpoint"]["witnesses"][0]
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    entries = [hashlib.sha256(bytes([i])).hexdigest() for i in range(7)]
    entries[4] = w["entry_hash"]
    receipt = build_receipt(leaf_entry_hex=w["entry_hash"], leaf_index=4, tree_entries_hex=entries,
                            alg="ES256", log_private_key_pem=pem)
    w.update(receipt_b64=base64.b64encode(receipt).decode(), leaf_index=4, tree_size=7)
    row = {"name": "w", "endpoint": w["ts_url"], "public_keys": [base64.b64encode(der).decode()],
           "key_ids": [hashlib.sha256(der).hexdigest()]}
    checked, _ = check(js_paths, b, {"witnesses": [row]})
    assert checked["receipts"][0]["status"] == "fail", checked


# ---------------------------------------------------------------------------
# COSE alg -19 (Ed25519, RFC 9864) beside -8 on receipts
# ---------------------------------------------------------------------------


def _alg_receipt(w, alg, *, sign_alg=None, signature=None, key=None, raw_key=None, encode_prot=None):
    """A receipt over the witness entry in a 7-leaf log, protected alg `alg`.

    `sign_alg` is what build_receipt signs under; when it differs from `alg`
    (or a `signature` is given) the protected header is rewritten and the
    receipt re-signed with `key`, so only the alg label differs.
    """
    key = key or Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    entries = [hashlib.sha256(bytes([i])).hexdigest() for i in range(7)]
    entries[4] = w["entry_hash"]
    receipt = build_receipt(leaf_entry_hex=w["entry_hash"], leaf_index=4, tree_entries_hex=entries,
                            alg=sign_alg or "Ed25519", log_private_key_pem=pem)
    tag = cbor2.loads(receipt)
    prot_bytes = tag.value[0]
    prot = cbor2.loads(prot_bytes)
    prot[1] = alg
    new_prot = encode_prot(prot) if encode_prot else cbor2.dumps(prot)
    pub_pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    root = bytes.fromhex(verify_receipt(receipt, leaf_entry_hex=w["entry_hash"], log_public_key_pem=pub_pem).root)
    parts = list(tag.value)
    parts[0] = new_prot
    parts[3] = signature if signature is not None else key.sign(cbor2.dumps(["Signature1", new_prot, b"", root]))
    return cbor2.dumps(cbor2.CBORTag(tag.tag, parts)), key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _check_alg(js_paths, alg, **kw):
    b = load("direct.json")
    w = b["checkpoint"]["witnesses"][0]
    receipt, raw = _alg_receipt(w, alg, **kw)
    raw = kw.get("raw_key") or raw
    w.update(receipt_b64=base64.b64encode(receipt).decode(), leaf_index=4, tree_size=7)
    lst = {"witnesses": [{"name": "w", "endpoint": w["ts_url"], "key_ids": [raw.hex()]}]}
    checked, _ = check(js_paths, b, lst)
    return checked["receipts"][0]["status"]


# ---------------------------------------------------------------------------
# Protected-header encoding: the receipt encoding rule (#192)
# ---------------------------------------------------------------------------


def _prot_float_alg(prot):
    """alg -8.0 as a float: cborg's Map decode would read it as the integer -8."""
    return cbor2.dumps({**prot, 1: -8.0})


def _prot_duplicate_alg(prot):
    """alg -8 written twice: a Map decode keeps the last value, -8."""
    body = cbor2.dumps({**prot, 1: -8})
    assert body[0] == 0xA0 + len(prot)
    return bytes([body[0] + 1]) + body[1:] + cbor2.dumps(1) + cbor2.dumps(-8)


def test_a_receipt_header_control_with_a_plain_alg_passes(js_paths):
    assert _check_alg(js_paths, -8, encode_prot=lambda prot: cbor2.dumps({**prot, 1: -8})) == "pass"


@pytest.mark.parametrize("encode_prot", [_prot_float_alg, _prot_duplicate_alg], ids=["float-alg", "duplicate-alg"])
def test_a_receipt_header_that_breaks_the_encoding_rule_fails(js_paths, encode_prot):
    # Validly signed over those exact header bytes, so only the header rule can fail it.
    assert _check_alg(js_paths, -8, encode_prot=encode_prot) == "fail"


def _resigned_checkpoint(b, encode_prot):
    """The direct fixture's checkpoint with its protected header re-encoded by
    `encode_prot` and re-signed under a fresh key that the header names (kid)."""
    raw = base64.urlsafe_b64decode(b["checkpoint"]["cose"] + "=" * (-len(b["checkpoint"]["cose"]) % 4))
    tag = cbor2.loads(raw)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    prot = {**cbor2.loads(tag.value[0]), 4: pub}
    new_prot = encode_prot(prot)
    parts = list(tag.value)
    parts[0] = new_prot
    parts[3] = key.sign(cbor2.dumps(["Signature1", new_prot, b"", parts[2]]))
    cose = base64.urlsafe_b64encode(cbor2.dumps(cbor2.CBORTag(18, parts))).decode().rstrip("=")
    b["checkpoint"].update(cose=cose, statement=cose, key_id=pub.hex())
    return b


def test_a_checkpoint_header_control_with_a_plain_alg_passes(js_paths):
    b = _resigned_checkpoint(load("direct.json"), lambda prot: cbor2.dumps(prot))
    checked, _ = check(js_paths, b, load("direct-witnesses.json"))
    assert checked["checkpoint"]["status"] == "pass", checked["checkpoint"]


@pytest.mark.parametrize("encode_prot", [_prot_float_alg, _prot_duplicate_alg], ids=["float-alg", "duplicate-alg"])
def test_a_checkpoint_header_that_breaks_the_encoding_rule_fails(js_paths, encode_prot):
    b = _resigned_checkpoint(load("direct.json"), encode_prot)
    checked, _ = check(js_paths, b, load("direct-witnesses.json"))
    assert checked["checkpoint"]["status"] == "fail"
    assert "signature" not in checked["checkpoint"]["reason"], checked["checkpoint"]



@pytest.mark.parametrize("alg", [-8, -19])
def test_alg_8_and_alg_19_receipts_pass(js_paths, alg):
    assert _check_alg(js_paths, alg) == "pass"


@pytest.mark.parametrize("alg", [-8, -19])
def test_a_malformed_signature_fails_under_alg_8_and_alg_19(js_paths, alg):
    assert _check_alg(js_paths, alg, signature=bytes([1]) * 64) == "fail"
    assert _check_alg(js_paths, alg, signature=bytes(63)) == "fail"


@pytest.mark.parametrize("alg", [-8, -19])
def test_a_small_order_forgery_fails_under_alg_8_and_alg_19(js_paths, alg):
    # Anyone can sign for the identity key (R = identity, S = 0); only a strict
    # verifier refuses it, so this fails if -19 skipped the strict check.
    identity = bytes([1]) + bytes(31)
    forged = bytes([1]) + bytes(63)
    assert _check_alg(js_paths, alg, signature=forged, raw_key=identity) == "fail"


@pytest.mark.parametrize("alg", [-7, -9, 8, -18])
def test_only_alg_8_and_alg_19_are_accepted(js_paths, alg):
    # Validly Ed25519-signed, so only the alg label can fail it.
    assert _check_alg(js_paths, alg) == "fail"


# ---------------------------------------------------------------------------
# Nothing to check
# ---------------------------------------------------------------------------


def test_no_signed_checkpoint(js_paths):
    checked, described = check(js_paths, {"records": []}, load("direct-witnesses.json"))
    assert checked["status"] == "absent"
    assert described["verdict"]["label"] == "No signed checkpoint"


def test_signed_only(js_paths):
    b = load("direct.json")
    del b["checkpoint"]["witnesses"]
    checked, described = check(js_paths, b, load("direct-witnesses.json"))
    assert checked["checkpoint"]["status"] == "pass"
    assert described["verdict"]["label"] == "Signed only"


# ---------------------------------------------------------------------------
# The checkpoint's CWT sub: the log id (#213)
# ---------------------------------------------------------------------------


def test_a_checkpoint_whose_sub_is_the_log_id_passes(js_paths):
    """sub-log-id.json: written by capsulectl v0.1.22, cut to its checkpoint."""
    checked, described = check(js_paths, load("sub-log-id.json"), None)
    assert checked["checkpoint"]["status"] == "pass", checked["checkpoint"]
    assert described["verdict"]["label"] == "Signed only"


def _checkpoint_with_identity(iss, sub):
    """The v0.1.22 checkpoint with its CWT iss and sub rewritten, re-signed."""
    b = load("sub-log-id.json")
    b = _resigned_checkpoint(b, lambda prot: cbor2.dumps({**prot, 15: {1: iss, 2: sub(iss)}}, canonical=True))
    b["checkpoint"]["log_id"] = iss
    return b


@pytest.mark.parametrize("sub", [lambda iss: iss, lambda iss: iss + "#1"], ids=["log-id", "pre-02"])
def test_either_subject_form_passes(js_paths, sub):
    checked, _ = check(js_paths, _checkpoint_with_identity("test-log", sub), None)
    assert checked["checkpoint"]["status"] == "pass", checked["checkpoint"]


@pytest.mark.parametrize(
    "sub",
    [lambda iss: iss + "#2", lambda iss: iss + "#", lambda iss: "another-log", lambda iss: ""],
    ids=["another-size", "no-size", "another-log", "empty"],
)
def test_a_subject_naming_another_log_or_size_fails(js_paths, sub):
    checked, _ = check(js_paths, _checkpoint_with_identity("test-log", sub), None)
    assert checked["checkpoint"]["status"] == "fail"
    assert "subject" in checked["checkpoint"]["reason"]


@pytest.mark.parametrize("iss", ["", "log#999", "a" * 192], ids=["empty", "hash", "too-long"])
def test_a_log_id_outside_the_identifier_rule_fails(js_paths, iss):
    checked, _ = check(js_paths, _checkpoint_with_identity(iss, lambda i: i), None)
    assert checked["checkpoint"]["status"] == "fail"
    assert "log id" in checked["checkpoint"]["reason"]


def test_the_bundles_copy_of_the_size_must_match_the_signed_one(js_paths):
    b = load("sub-log-id.json")
    b["checkpoint"]["mmr_size"] += 2
    checked, _ = check(js_paths, b, None)
    assert checked["checkpoint"]["status"] == "fail"
    assert "mmr_size" in checked["checkpoint"]["reason"]


CHECKPOINTS = json.loads((HERE / "fixtures" / "checkpoint-04-vectors.json").read_text())["cases"]


@pytest.mark.parametrize("case", CHECKPOINTS, ids=[c["name"] for c in CHECKPOINTS])
def test_a_checkpoint_in_either_commitment_form(js_paths, case):
    """CLL -04 concatenates the peaks; -01 wrote a CBOR array. Both are read."""
    checked, _ = check(js_paths, {"checkpoint": {"cose": case["cose"]}})
    result = checked["checkpoint"]
    if case["expect"] == "pass":
        assert result["status"] == "pass", result
    else:
        assert (result["status"], result["reason"]) == ("fail", case["expect"]), result
