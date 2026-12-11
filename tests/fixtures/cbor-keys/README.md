# CBOR map keys Python reads differently (#102)

`cases.json`, written by `generate.py`: signed statements and receipts. Every
case but the two `sound` ones must be refused by the Python, Rust (receipts)
and Go verifiers.
