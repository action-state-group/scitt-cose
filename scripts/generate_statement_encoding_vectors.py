#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write test-vectors/statement-encoding/: validly signed Signed Statements that
differ only in how they are encoded.

Published vectors are append-only: add a case at the end of CASES and rerun.
Existing files come out byte for byte (the key and Ed25519 are deterministic).
Then add the new .cose files to test-vectors/SHA256SUMS; like manifest.json,
cases.json grows and is not pinned there.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

OUT = Path(__file__).resolve().parents[1] / "test-vectors" / "statement-encoding"

# A test-only key, derived from a public constant so the vectors can be rebuilt.
KEY = ed25519.Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)

# The protected header is {1: -8, 99: X}: BASE followed by the encoding of X.
BASE = "a20127" + "1863"

OK, NO = "accept", "reject"

# (name, protected header hex, python, go[, python under cbor2 5])
CASES = [
    # Accepted by both.
    ("plain", BASE + "00", OK, OK),
    ("unsorted-map", BASE + "a201000000", OK, OK),
    ("float16", BASE + "f93c00", OK, OK),
    ("float64-shortest", BASE + "fb3ff199999999999a", OK, OK),
    ("nan16-payload", BASE + "f97e01", OK, OK),
    ("nan16-keys-twice", BASE + "a2f97e0000f97e0001", OK, OK),
    ("undefined", BASE + "f7", OK, OK),
    ("simple-32", BASE + "f820", OK, OK),
    ("nested-16", BASE + "81" * 16 + "00", OK, OK),
    ("keys-simple-and-float", BASE + "a2e100f93c0000", OK, OK),
    # Refused by both for the encoding.
    ("long-uint", BASE + "1801", NO, NO),
    ("long-negative", BASE + "3801", NO, NO),
    ("long-alg-value", "a1013807", NO, NO),
    ("long-bstr-length", BASE + "5801ff", NO, NO),
    ("long-array-length", BASE + "980100", NO, NO),
    ("long-map-length", BASE + "b8010000", NO, NO),
    ("long-float32", BASE + "fa3f800000", NO, NO),
    ("long-float64", BASE + "fb3ff8000000000000", NO, NO),
    ("long-nan64", BASE + "fb7ff8000000000000", NO, NO),
    ("long-infinity32", BASE + "fa7f800000", NO, NO),
    ("tag-0", BASE + "c06161", NO, NO),
    ("tag-2", BASE + "c24101", NO, NO),
    ("tag-24", BASE + "d8184100", NO, NO),
    ("tag-on-alg", "a101c027", NO, NO),
    ("indefinite-array", BASE + "9f00ff", NO, NO),
    ("invalid-utf8", BASE + "61ff", NO, NO),
    ("trailing-octet", BASE + "0000", NO, NO),
    ("duplicate-key", BASE + "a201000100", NO, NO),
    ("keys-int-and-float", BASE + "a20100f93c0000", NO, NO),
    ("keys-int-and-true", BASE + "a20100f500", NO, NO),
    ("keys-zero-and-false", BASE + "a20000f400", NO, NO),
    ("keys-zero-floats", BASE + "a2f9000000f9800000", NO, NO),
    # Refused by Go only: limits of the COSE library's decoder. Two of
    # these, go-only-uint-over-int64 and go-only-nested-40, keep their names: the
    # statement limits now make Python refuse them too.
    ("go-only-array-key", BASE + "a1810100", OK, NO),
    ("go-only-map-key", BASE + "a1a000", OK, NO),
    ("go-only-uint-over-int64", BASE + "1bffffffffffffffff", NO, NO),
    ("go-only-null-and-undefined-keys", BASE + "a2f600f700", OK, NO),
    ("go-only-nested-40", BASE + "81" * 40 + "00", NO, NO),
    # cbor2 5 (the newest line for Python 3.9) decides these differently.
    ("keys-simple-and-int", BASE + "a2e1000100", NO, NO, OK),
    ("two-byte-simple-26", BASE + "f81a", NO, NO, OK),
    # The Signed Statement limits (docs/verification-trust-model.md): 32 levels of
    # arrays and maps, counted with the header map, and integers in -2^63..2^63-1.
    ("int-max", BASE + "1b7fffffffffffffff", OK, OK),
    ("int-min", BASE + "3b7fffffffffffffff", OK, OK),
    ("int-past-max", BASE + "1b8000000000000000", NO, NO),
    ("int-past-min", BASE + "3b8000000000000000", NO, NO),
    ("label-past-min", "a20127" "3b800000000000000000", NO, NO),
    ("nested-31", BASE + "81" * 31 + "00", OK, OK),
    ("nested-32", BASE + "81" * 32 + "00", NO, NO),
]


def _count_value(kind: str, size: int) -> str:
    """An array of ``size`` zeros, or a map of ``size`` pairs 0..size-1 -> 0, as hex."""
    if kind == "array":
        return (b"\x9a" + size.to_bytes(4, "big") + b"\x00" * size).hex()
    return (b"\xba" + size.to_bytes(4, "big")
            + b"".join(cbor2.dumps(i) + b"\x00" for i in range(size))).hex()


# The element-count limit: 131072 elements or pairs are accepted, one more is
# refused. The values are large, so cases.json pins a protected header by its
# sha256 ("protected_sha256") instead of spelling it out.
COUNT_CASES = [
    (f"{kind}-{size}-{where}", kind, size, where)
    for kind in ("array", "map")
    for size in (131072, 131073)
    for where in ("protected", "unprotected")
]

PAYLOAD = b"statement-encoding"

# Cases about the COSE_Sign1 around a plain protected header. The signature
# covers the protected and payload contents, so it stays valid however their
# lengths, or the unprotected header, are encoded.
# (name, python, go, the parts that differ from the shortest form)
OUTER_CASES = [
    ("outer-unsorted-unprotected", OK, OK, {"unprotected": "a2186400186300"}),
    ("outer-long-protected-length", NO, NO, {"protected_head": "5900"}),
    ("outer-long-payload-length", NO, NO, {"payload_head": "5900"}),
    ("outer-long-signature-length", NO, NO, {"signature_head": "5900"}),
    ("outer-long-unprotected-int", NO, NO, {"unprotected": "a118631801"}),
    ("outer-long-unprotected-label", NO, NO, {"unprotected": "a1190063" "00"}),
    ("outer-long-unprotected-map-length", NO, NO, {"unprotected": "b800"}),
    ("outer-long-unprotected-float", NO, NO, {"unprotected": "a11863fa3f800000"}),
    ("outer-unprotected-tag", NO, NO, {"unprotected": "a11863d8184100"}),
    ("outer-unprotected-indefinite", NO, NO, {"unprotected": "bfff"}),
    ("outer-unprotected-int-and-float-keys", NO, NO, {"unprotected": "a20100f93c0000"}),
    ("outer-trailing-octet", NO, NO, {"trailing": "00"}),
    ("outer-unprotected-nested-30", OK, OK, {"unprotected": "a11863" + "81" * 30 + "00"}),
    ("outer-unprotected-nested-31", NO, NO, {"unprotected": "a11863" + "81" * 31 + "00"}),
    ("outer-unprotected-int-past-max", NO, NO, {"unprotected": "a118631b8000000000000000"}),
]


def statement(protected: bytes, *, unprotected: str = "a0", protected_head: str = "",
              payload_head: str = "", signature_head: str = "", trailing: str = "") -> bytes:
    signature = KEY.sign(cbor2.dumps(["Signature1", protected, b"", PAYLOAD]))

    def bstr(value: bytes, head: str) -> bytes:
        # head "5900" spells the length in two octets, longer than it needs.
        if head:
            return bytes.fromhex(head) + bytes([len(value)]) + value
        return cbor2.dumps(value)

    # Tag 18, four items.
    return (b"\xd2\x84" + bstr(protected, protected_head) + bytes.fromhex(unprotected)
            + bstr(PAYLOAD, payload_head) + bstr(signature, signature_head)
            + bytes.fromhex(trailing))


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "issuer-key.pub").write_bytes(KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    cases = []
    for name, protected, python, go, *cbor2_5 in CASES:
        (OUT / f"{name}.cose").write_bytes(statement(bytes.fromhex(protected)))
        case = {"name": name, "protected": protected, "python": python, "go": go}
        if cbor2_5:
            case["python_cbor2_5"] = cbor2_5[0]
        cases.append(case)
    plain = BASE + "00"
    for name, python, go, parts in OUTER_CASES:
        (OUT / f"{name}.cose").write_bytes(statement(bytes.fromhex(plain), **parts))
        cases.append({"name": name, "protected": plain, "python": python, "go": go})
    for name, kind, size, where in COUNT_CASES:
        verdict = OK if size == 131072 else NO
        value = _count_value(kind, size)
        if where == "protected":
            protected = bytes.fromhex(BASE + value)
            (OUT / f"{name}.cose").write_bytes(statement(protected))
            cases.append({"name": name, "protected_sha256": hashlib.sha256(protected).hexdigest(),
                          "python": verdict, "go": verdict})
        else:
            (OUT / f"{name}.cose").write_bytes(statement(bytes.fromhex(plain), unprotected="a11863" + value))
            cases.append({"name": name, "protected": plain, "python": verdict, "go": verdict})
    (OUT / "cases.json").write_text(json.dumps(cases, indent=2) + "\n")


if __name__ == "__main__":
    main()
