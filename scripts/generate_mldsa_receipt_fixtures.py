#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the ML-DSA receipt and statement fixtures in tests/fixtures/mldsa/.

For ML-DSA-65 (COSE -49) and ML-DSA-87 (-50) this writes, with the Python
package's own ``build_receipt`` and ``build_signed_statement``:

* ``receipt_ml_dsa_<n>.cbor``: a detached Receipt with a real RFC 9162
  inclusion proof (4-entry tree, leaf 2);
* ``statement_ml_dsa_<n>.cbor``: a Signed Statement with an attached payload;
* ``key_ml_dsa_<n>.pem``: the signer's SPKI public key (RFC 9881);
* ``key_ml_dsa_<n>.akp.cbor``: the same public key as an AKP COSE_Key
  ``{1: 7, 3: alg, -1: pub}`` (RFC 9964 section 3);
* ``receipt_fixtures.json``: leaf entries, tree and file names.

Keys come from fixed seeds so the public keys are stable; ML-DSA signing is
hedged, so the signatures differ per run. The generated files are committed
and pinned by ``SHA256SUMS``; they are append-only like every other published
fixture, so the script refuses to overwrite them: a new fixture set takes new names.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from scitt_cose import build_receipt
from scitt_cose.statement import build_signed_statement

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "mldsa"
SETS = [
    ("ML-DSA-65", 65, -49, mldsa.MLDSA65PrivateKey),
    ("ML-DSA-87", 87, -50, mldsa.MLDSA87PrivateKey),
]
ENTRIES = [hashlib.sha256(f"mldsa fixture leaf {i}".encode()).hexdigest() for i in range(4)]
LEAF_INDEX = 2
STATEMENT_PAYLOAD = b"ml-dsa fixture statement payload"


def main() -> None:
    existing = sorted(p.name for p in OUT.glob("*ml_dsa_*")) + (
        ["receipt_fixtures.json"] if (OUT / "receipt_fixtures.json").exists() else []
    )
    if existing:
        raise SystemExit(
            f"refusing to overwrite published fixtures ({', '.join(existing)}): "
            "they are append-only; generate a new set under new names instead"
        )
    manifest = {"entries_hex": ENTRIES, "leaf_index": LEAF_INDEX, "sets": []}
    for name, n, code, cls in SETS:
        key = cls.from_seed_bytes(hashlib.sha256(f"scitt-cose mldsa fixture {n}".encode()).digest())
        priv_pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        pub = key.public_key()
        (OUT / f"key_ml_dsa_{n}.pem").write_bytes(
            pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        (OUT / f"key_ml_dsa_{n}.akp.cbor").write_bytes(
            cbor2.dumps({1: 7, 3: code, -1: pub.public_bytes_raw()})
        )
        receipt = build_receipt(
            leaf_entry_hex=ENTRIES[LEAF_INDEX],
            leaf_index=LEAF_INDEX,
            tree_entries_hex=ENTRIES,
            alg=name,
            log_private_key_pem=priv_pem,
        )
        (OUT / f"receipt_ml_dsa_{n}.cbor").write_bytes(receipt)
        stmt = build_signed_statement(
            STATEMENT_PAYLOAD,
            alg=name,
            private_key_pem=priv_pem,
            issuer="https://issuer.example",
            subject="fixture-subject",
            content_type="application/octet-stream",
        )
        (OUT / f"statement_ml_dsa_{n}.cbor").write_bytes(stmt)
        manifest["sets"].append({"alg": name, "code": code, "n": n})
    (OUT / "receipt_fixtures.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
