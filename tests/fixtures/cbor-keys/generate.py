# SPDX-License-Identifier: Apache-2.0
"""Write ``cases.json``: signed statements and receipts whose only defect is a
header label or CWT claim key CBOR and Python read differently. The Python,
Rust and Go tests read it. CBOR is assembled by hand, since an encoder cannot
write two keys Python finds equal."""
import hashlib
import json
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

OUT = Path(__file__).resolve().parent / "cases.json"
KEY = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
LEAF = bytes([0xAA]) * 32

TRUE, FALSE, ONE_FLOAT = b"\xf5", b"\xf4", b"\xf9\x3c\x00"
ALG = (b"\x01", b"\x27")  # 1: -8
VDS = (cbor2.dumps(395), b"\x01")  # the receipt's verifiable data structure
CLAIMS = b"\x0f"  # 15


def cmap(*pairs):
    assert len(pairs) < 24
    return bytes([0xA0 + len(pairs)]) + b"".join(k + v for k, v in pairs)


def text(s):
    return cbor2.dumps(s)


#: name -> (extra protected pairs, unprotected pairs). Each is added to a sound header.
EXTRA = {
    "1 and true": ((TRUE, b"\x27"),),
    "0 and false": ((b"\x00", b"\x00"), (FALSE, b"\x00")),
    "1 and 1.0": ((ONE_FLOAT, b"\x27"),),
    "true label": ((TRUE, b"\x00"),),
    "false label": ((FALSE, b"\x00"),),
    "float label": ((b"\xf9\x40\x00", b"\x00"),),
    "bytes label": ((b"\x41\x00", b"\x00"),),
    "true claim key": ((CLAIMS, cmap((TRUE, text("evil")))),),
    "1 and true claim keys": ((CLAIMS, cmap((b"\x01", text("a")), (TRUE, text("b")))),),
    "float claim key": ((CLAIMS, cmap((ONE_FLOAT, text("evil")))),),
    "nested 1 and true": ((cbor2.dumps(99), b"\x81" + cmap((b"\x01", b"\x00"), (TRUE, b"\x00"))),),
}

#: A tag-1 time re-encodes 20 bytes longer, making up for the entry lost to
#: the 1/true collapse, so the whole map keeps its length (issue #102).
EPOCH_TRICK = cmap(
    (b"\x01", text("x" * 18)), (TRUE, b"\x27"), (cbor2.dumps(99), b"\xc1\x00")
)


def sign1(protected, unprotected, payload, signed_payload):
    signature = KEY.sign(cbor2.dumps(["Signature1", protected, b"", signed_payload]))
    return b"\xd2\x84" + cbor2.dumps(protected) + unprotected + cbor2.dumps(payload) + cbor2.dumps(signature)


def statement(protected, unprotected=b"\xa0"):
    return sign1(protected, unprotected, b"payload", b"payload").hex()


def receipt(protected, unprotected_extra=()):
    root = hashlib.sha256(b"\x00" + LEAF).digest()
    proof = (cbor2.dumps(396), cmap((b"\x20", b"\x81" + cbor2.dumps(cbor2.dumps([1, 0, []])))))
    return sign1(protected, cmap(proof, *unprotected_extra), None, root).hex()


def main():
    statements = [{"name": "sound", "valid": True, "hex": statement(cmap(ALG))}]
    receipts = [{"name": "sound", "valid": True, "hex": receipt(cmap(ALG, VDS))}]
    for name, pairs in EXTRA.items():
        for where in ("protected", "unprotected"):
            label = f"{name}, {where}"
            if where == "protected":
                s, r = statement(cmap(ALG, *pairs)), receipt(cmap(ALG, VDS, *pairs))
            else:
                # The unprotected header has no alg, so give it one to collide with.
                full = (ALG, *pairs) if name in ("1 and true", "1 and 1.0") else pairs
                s, r = statement(cmap(ALG), cmap(*full)), receipt(cmap(ALG, VDS), full)
            statements.append({"name": label, "valid": False, "hex": s})
            receipts.append({"name": label, "valid": False, "hex": r})
    lone_true = cmap((TRUE, b"\x27"))
    statements.append({"name": "alg given only as true", "valid": False, "hex": statement(lone_true)})
    receipts.append({"name": "alg given only as true", "valid": False, "hex": receipt(cmap((TRUE, b"\x27"), VDS))})
    statements.append({"name": "epoch tag length trick, protected", "valid": False, "hex": statement(EPOCH_TRICK)})
    statements.append({"name": "epoch tag length trick, unprotected", "valid": False, "hex": statement(cmap(ALG), EPOCH_TRICK)})
    receipts.append({"name": "epoch tag length trick, protected", "valid": False, "hex": receipt(EPOCH_TRICK)})
    public = KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    OUT.write_text(json.dumps({
        "public_key_pem": public.decode(),
        "leaf_entry_hex": LEAF.hex(),
        "statements": statements,
        "receipts": receipts,
    }, indent=1) + "\n")


if __name__ == "__main__":
    main()
