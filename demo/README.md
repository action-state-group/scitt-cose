# Northwind Demo Bank — Disputed Refund Chain

**ALL CONTENT SYNTHETIC. Fictional bank, fictional parties. Demonstration records only.**

Three-capsule chain demonstrating the Agent Action Capsule spec on the live SCITT
transparency surface. Scenario: an AI dispute agent queries a transaction, then a
second AI proposes a refund that a named human reviewer approves.

---

## Capsule chain

```
Capsule A  (fyi  — dispute query)
capsule_id: 6549127e35a6750b217520354929423a85f695acaa9decabace521bc8e7dcc8a
  └─ Capsule B  (decide — refund APPROVED)       [chain.relation=follows]
       capsule_id: fcdc47760e6c9b8f96b9b776e2003e2eb17bb659750b8f010b16a2b1375d63f8
  └─ Capsule C  (decide — refund DENIED)          [chain.relation=follows]
       capsule_id: 56bebce8ec982f7d8f5c1a4d62be58a33930994e96e384804c28bbdd9e1bc419
```

All three are registered against the live SCITT transparency service
(`ts.agentactioncapsule.org`). Real inclusion proofs are stored as base64 in `fixtures/anchor_results.json` (receipt_b64 per capsule; .cose binaries are gitignored).

**Permalink stubs.** These `/c/<capsule_id>` URLs were planned before the
hosted verifier shipped and do not resolve (HTTP 404, checked 2026-11-28). The
hosted verifier's viewer is `/v/<capsule_id>`, with the record carried in the
URL fragment; see
[docs/hosted-verifier-design.md](../docs/hosted-verifier-design.md).

| Capsule | Permalink stub |
|---------|---------------|
| A — query | `https://verify.agentactioncapsule.org/c/6549127e35a6750b217520354929423a85f695acaa9decabace521bc8e7dcc8a` |
| B — approved | `https://verify.agentactioncapsule.org/c/fcdc47760e6c9b8f96b9b776e2003e2eb17bb659750b8f010b16a2b1375d63f8` |
| C — denied | `https://verify.agentactioncapsule.org/c/56bebce8ec982f7d8f5c1a4d62be58a33930994e96e384804c28bbdd9e1bc419` |

**Reveal:** `fixtures/reveal_a.json` holds Capsule A's withheld output; its
JCS SHA-256 digest equals the committed `agent_output_digest`.

---

## Fixture files

| File | What |
|------|------|
| `fixtures/capsule_a.json` | Capsule A — sealed, agent_output_digest committed, PII withheld |
| `fixtures/capsule_b_approve.json` | Capsule B — approved, constraint evidence + effect response withheld |
| `fixtures/capsule_c_deny.json` | Capsule C — denied, no effect dispatched |
| `fixtures/withheld_a.json` | Withheld-artifacts manifest for A (reason: customer PII) |
| `fixtures/withheld_b.json` | Withheld-artifacts manifest for B (reason: internal policy + operational data) |
| `fixtures/reveal_a.json` | Disclosed PII for A — recomputes to committed digest (reveal demo) |
| `fixtures/tampered_b.json` | Capsule B with response_digest flipped — verify surface shows break |
| `fixtures/anchor_results.json` | capsule_ids, entry_hashes, receipt_b64 (base64), permalink stubs; `.cose` binaries are gitignored but re-creatable via `--no-anchor` + re-witness |

---

## Regenerating

The generator uses `emit()`, which agent-action-capsule removed in 0.10.0. The
committed fixtures were made with **agent-action-capsule 0.1.0**, and
regenerate byte for byte with it, so install that exact version (in its own
virtual environment):

```bash
pip install "agent-action-capsule==0.1.0"

# Offline (no witness — regenerates capsule_ids deterministically):
python3 demo/northwind_refund_chain.py --no-anchor

# Live (witness against ts.agentactioncapsule.org — overwrites receipts/):
python3 demo/northwind_refund_chain.py
```

The capsule_ids are deterministic given the synthetic timestamps and content,
so `--no-anchor` regenerates the same IDs. Re-witnessing creates new tree entries
but the capsule_ids are unchanged.
