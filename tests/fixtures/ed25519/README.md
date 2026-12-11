# Ed25519 strictness cases

- `ed25519-vectors.json`: copied unchanged from
  action-state-group/checkpointed-local-log,
  `checkpoint-conformance-vectors/ed25519-vectors.json` at commit
  `c45422ac69e270586f2d3c67782ea3b20a3b0680`. Run by the Python, Rust and Go
  tests.
- `entry-cases.json`: statements and receipts for the public entry points,
  written by `generate_entry_cases.py`. Each forged one
  verifies under plain OpenSSL and must be refused.
