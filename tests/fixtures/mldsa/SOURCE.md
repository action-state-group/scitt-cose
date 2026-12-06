# ML-DSA signature vectors (proposal copy)

`cll03_signature_vectors.json` is a byte-for-byte copy of
`cll-03-signature-vectors/vectors.json` from the checkpointed-local-log
repository, pull request 189, commit
`bbf1c8f2e262164253737f140932fc9780f05d67` (SHA-256
`65df22c213ce91addd4182f5d5d71a82497412244c9186cc6932dc2d352fa3fd`, the line in
`SHA256SUMS`). The vectors are generated with the Go standard library
(`crypto/mldsa`, `crypto/ed25519`), independently of this repository.

`tests/test_cose_sign1_mldsa.py` asserts only the generic COSE cases (signature
valid, alg/key fit, signature length, tampered signature, non-empty context).
The profile cases (`kid` thumbprint, CNSA 2.0 algorithm set) need that
profile's own trust inputs and are skipped there with that reason.

This is a development copy of proposal vectors; it is replaced by the merged
vectors when they land.
