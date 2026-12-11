# SPDX-License-Identifier: Apache-2.0
"""Write ``entry-cases.json``: statements and receipts
signed honestly, and ones forged under the identity public key, which OpenSSL
accepts and a strict verifier refuses. The Python, Rust and Go tests read it."""
import hashlib
import json
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from scitt_cose import build_receipt, sign_sign1

OUT = Path(__file__).resolve().parent / "entry-cases.json"
L = 2**252 + 27742317777372353535851937790883648493
LEAF = "aa" * 32


def pem(public_key):
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def forged_signature():
    """R = rB, S = r: valid over any message when A is the identity."""
    seed = bytes([9]) * 32
    point = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    return point + (int.from_bytes(h, "little") % L).to_bytes(32, "little")


def with_signature(message, signature):
    tag = cbor2.loads(message)
    parts = list(tag.value)
    parts[3] = signature
    return cbor2.dumps(cbor2.CBORTag(tag.tag, parts))


def main():
    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    identity = bytes([1]) + bytes(31)
    statements = []
    for alg in ("EdDSA", "Ed25519"):
        honest = sign_sign1(b"payload", alg=alg, private_key_pem=private)
        statements.append({
            "alg": alg,
            "honest_hex": honest.hex(),
            "forged_hex": with_signature(honest, forged_signature()).hex(),
        })
    receipt = build_receipt(
        leaf_entry_hex=LEAF, leaf_index=0, tree_entries_hex=[LEAF],
        alg="EdDSA", log_private_key_pem=private,
    )
    OUT.write_text(json.dumps({
        "honest_key_pem": pem(key.public_key()),
        "identity_key_hex": identity.hex(),
        "identity_key_pem": pem(ed25519.Ed25519PublicKey.from_public_bytes(identity)),
        "leaf_entry_hex": LEAF,
        "receipt_honest_hex": receipt.hex(),
        "receipt_forged_hex": with_signature(receipt, forged_signature()).hex(),
        "statements": statements,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
