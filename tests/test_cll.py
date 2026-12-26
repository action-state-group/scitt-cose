# SPDX-License-Identifier: Apache-2.0
"""CLL (Checkpointed Local Log) verification: MMR primitives cross-checked
against the committed ``test-vectors/mmr/`` set, the checkpoint digest
algorithm cross-checked against a live ``capsule_emit.checkpoint`` value,
mutant tests that must show the red (a verifier that can't reject anything
isn't a verifier), and an end-to-end offline chain: capsule + inclusion
proof + witnessed checkpoint receipt, no network, no live log.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from scitt_cose import cll
from scitt_cose.receipt import build_receipt

VECTORS = Path(__file__).parent.parent / "test-vectors" / "mmr"


@pytest.fixture(scope="module")
def kat39():
    return json.loads((VECTORS / "kat39.json").read_text())


@pytest.fixture(scope="module")
def proof_vectors():
    return json.loads((VECTORS / "proof-vectors.json").read_text())


@pytest.fixture(scope="module")
def range_vectors():
    return json.loads((VECTORS / "range-vectors.json").read_text())


# -- leaf formats -------------------------------------------------------------
# Three entries, sha256(bytes([i])), in a log of each format, built with
# checkpointed-local-log 0.21.0 (add_leaf, root_from_peaks, inclusion_proof,
# range_proof over seq 1 to 3, mmr_size 4).

LEAF_ENTRIES = [hashlib.sha256(bytes([i])).digest() for i in range(3)]
LEAF_VECTORS = {
    "cll-02": {
        "root": "3fc44aa768c9338723c6a97b2bd0274fba553d9a2ccd123727154889708eddc4",
        "inclusion": {
            "v": 1,
            "kind": "inclusion",
            "size": 4,
            "leaf_index": 1,
            "witness": [
                "d9de27625445003d8a9739a851e3ff8d41c0683630b4d63a88327a6aaa37c409"
            ],
            "peaks_left": [],
            "peaks_right": [
                "27d02c8f713c90ea0c37901129db86ac03186ee22a1f6f13da67e6b5bcee2044"
            ]
        },
        "range": {
            "v": 1,
            "kind": "range",
            "from_seq": 1,
            "to_seq": 3,
            "size": 4,
            "from_index": 0,
            "to_index": 2,
            "witness": []
        }
    },
    "mmr-profile-01": {
        "root": "c86a8330b2df340dc91c11cdb7b039bc8118c53d1cb268e8d4f02ab2a540256f",
        "inclusion": {
            "v": 1,
            "kind": "inclusion",
            "size": 4,
            "leaf_index": 1,
            "witness": [
                "108269e73a1018070b526c1f2aea284e8aba3b3506dacea7ed228ae1fff0ab56"
            ],
            "peaks_left": [],
            "peaks_right": [
                "6bcc5fd4a2b2625497f26777502fa2c14e51e58731a804200e5dc819a4871ad8"
            ]
        },
        "range": {
            "v": 1,
            "kind": "range",
            "from_seq": 1,
            "to_seq": 3,
            "size": 4,
            "from_index": 0,
            "to_index": 2,
            "witness": []
        }
    }
}


def _leaf_case(leaf_format):
    v = LEAF_VECTORS[leaf_format]
    return (
        bytes.fromhex(v["root"]),
        cll.InclusionProof.from_dict(v["inclusion"]),
        cll.RangeProof.from_dict(v["range"]),
    )


def _checkpoint_over(root):
    return cll.Checkpoint(
        v=1, kind="cll", log_id="log", mmr_size=4, root=root.hex(), prev_size=0, prev_root="",
        key_id="00", timestamp="2026-12-26T00:00:00Z",
    )


@pytest.mark.parametrize("written", sorted(LEAF_VECTORS))
@pytest.mark.parametrize("named", [None, "cll-02", "mmr-profile-01", "other"])
def test_only_the_named_leaf_format_verifies(written, named):
    root, inclusion, range_proof = _leaf_case(written)
    want = (named or "cll-02") == written
    assert cll.verify_inclusion(root, 4, 1, LEAF_ENTRIES[1], inclusion, leaf_format=named) is want
    assert cll.verify_range(root, 1, 3, LEAF_ENTRIES, range_proof, leaf_format=named) is want


@pytest.mark.parametrize(
    "named, says",
    [
        (None, "no leaf_format named"),
        ("cll-02", "checked the cll-02 leaf"),
        ("other", "unknown leaf format"),
    ],
)
def test_a_failed_proof_says_which_leaf_was_checked(named, says):
    root, inclusion, range_proof = _leaf_case("mmr-profile-01")
    cp = _checkpoint_over(root)
    one = cll.verify_leaf_against_checkpoint(
        body_digest=LEAF_ENTRIES[1], leaf_index=1, checkpoint=cp, proof=inclusion, leaf_format=named
    )
    many = cll.verify_range_against_checkpoint(
        from_seq=1, to_seq=3, body_digests=LEAF_ENTRIES, checkpoint=cp, proof=range_proof,
        leaf_format=named,
    )
    for result in (one, many):
        assert result.ok is False
        assert result.leaf_format == (named or "cll-02")
        assert says in result.errors[0]
    assert many.scope_note == ""


@pytest.mark.parametrize("written", sorted(LEAF_VECTORS))
def test_a_range_proof_of_another_size_than_the_checkpoint_fails(written):
    root, _, range_proof = _leaf_case(written)
    result = cll.verify_range_against_checkpoint(
        from_seq=1, to_seq=3, body_digests=LEAF_ENTRIES,
        checkpoint=dataclasses.replace(_checkpoint_over(root), mmr_size=3),
        proof=range_proof, leaf_format=written,
    )
    assert result.ok is False and result.scope_note == ""
    assert result.errors == ["range proof is for size 4, the checkpoint is at size 3"]


def test_the_results_record_the_leaf_that_verified():
    root, inclusion, range_proof = _leaf_case("mmr-profile-01")
    cp = _checkpoint_over(root)
    one = cll.verify_leaf_against_checkpoint(
        body_digest=LEAF_ENTRIES[1], leaf_index=1, checkpoint=cp, proof=inclusion,
        leaf_format="mmr-profile-01",
    )
    many = cll.verify_range_against_checkpoint(
        from_seq=1, to_seq=3, body_digests=LEAF_ENTRIES, checkpoint=cp, proof=range_proof,
        leaf_format="mmr-profile-01",
    )
    assert (one.ok, one.leaf_format, many.ok, many.leaf_format) == (True, "mmr-profile-01") * 2
    assert many.scope_note.startswith("records 1–3 are present")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not found on PATH")
@pytest.mark.parametrize("written", sorted(LEAF_VECTORS))
@pytest.mark.parametrize("named", [None, "cll-02", "mmr-profile-01", "other"])
def test_the_page_port_verifies_only_the_named_leaf_format(tmp_path, written, named):
    from hosted_profiles.hosted import MMR_JS

    module = tmp_path / "mmr.js"
    module.write_text(MMR_JS)
    v = LEAF_VECTORS[written]
    leaf = {} if named is None else {"leaf_format": named}
    hexes = [e.hex() for e in LEAF_ENTRIES]
    ops = [
        {"fn": "verifyInclusion", "size": 4, "leaf_index": 1, "body_digest": hexes[1], "proof": v["inclusion"]},
        {"fn": "verifyRange", "from_seq": 1, "to_seq": 3, "body_digests": hexes, "proof": v["range"]},
    ]
    for op in ops:
        done = subprocess.run(
            ["node", str(Path(__file__).parent / "js_harness_mmr.mjs"), str(module)],
            input=json.dumps({**op, **leaf, "root": v["root"]}),
            capture_output=True, text=True, timeout=30,
        )
        assert done.returncode == 0, done.stderr
        assert json.loads(done.stdout) is ((named or "cll-02") == written), op["fn"]


# -- KAT39: byte-identical hash/position primitives --------------------------
# Same vectors test_mmr_js_parity.py pins the JS port against; here they pin
# this module's Python primitives directly. Provenance: kat39.json's own
# `_provenance` field (datatrails/go-datatrails-merklelog, MIT licensed).


def test_interior_hash_matches_kat39_for_every_triple(kat39):
    triples = kat39["interior_triples"]
    assert len(triples) >= 18
    for t in triples:
        got = cll.interior_hash(bytes.fromhex(t["left"]), bytes.fromhex(t["right"]), t["position"])
        assert got.hex() == t["result"], f"interior_hash({t['left'][:8]}.., {t['right'][:8]}.., {t['position']})"


def test_peaks_matches_kat39_for_every_size(kat39):
    """`peak_indices` is keyed by mmr_index = size - 1 (kat39.json convention)."""
    for mmr_index_str, expected_peak_positions in kat39["peak_indices"].items():
        size = int(mmr_index_str) + 1
        assert cll.peaks(size) == expected_peak_positions


def test_root_from_peaks_matches_kat39_full_root(kat39):
    nodes = [bytes.fromhex(n) for n in kat39["nodes"]]
    size = len(nodes)
    pks = cll.peaks(size)
    root = cll.root_from_peaks([nodes[p] for p in pks])
    assert root.hex() == kat39["root_full"]
    assert cll.leaf_count(size) == 21


# -- proof-vectors.json: inclusion + consistency, positive and negative ------
# Self-generated (12 leaves, real leaf_hash), minted by the pre-port
# asg_ledger.mmr.core reference and confirmed to verify before export.


def test_inclusion_cases_verify(proof_vectors):
    for c in proof_vectors["inclusion_cases"]:
        proof = cll.InclusionProof.from_dict(c["proof"])
        ok = cll.verify_inclusion(
            bytes.fromhex(c["root"]), c["size"], c["leaf_index"], bytes.fromhex(c["body_digest"]), proof
        )
        assert ok == c["expect"], c


def test_negative_inclusion_cases_are_rejected(proof_vectors):
    for c in proof_vectors["negative_inclusion_cases"]:
        proof = cll.InclusionProof.from_dict(c["proof"])
        ok = cll.verify_inclusion(
            bytes.fromhex(c["root"]), c["size"], c["leaf_index"], bytes.fromhex(c["body_digest"]), proof
        )
        assert ok is False, f"{c['label']}: {c['description']} -- must be rejected, was accepted"


def test_consistency_case_verifies(proof_vectors):
    cc = proof_vectors["consistency_case"]
    proof = cll.ConsistencyProof.from_dict(cc["proof"])
    ok = cll.verify_consistency(
        bytes.fromhex(cc["root_a"]), cc["size_a"], bytes.fromhex(cc["root_b"]), cc["size_b"], proof
    )
    assert ok == cc["expect"], cc


def test_negative_consistency_cases_are_rejected(proof_vectors):
    for c in proof_vectors["negative_consistency_cases"]:
        proof = cll.ConsistencyProof.from_dict(c["proof"])
        ok = cll.verify_consistency(
            bytes.fromhex(c["root_a"]), c["size_a"], bytes.fromhex(c["root_b"]), c["size_b"], proof
        )
        assert ok is False, f"{c['label']}: {c['description']} -- must be rejected, was accepted"


# -- checkpoint digest: cross-checked against a live capsule_emit value ------
# Pinned by calling capsule_emit.checkpoint.emit.CheckpointRecord(**same
# fields).digest() directly -- the Option-C single-commitment shape
# (v, kind, log_id, mmr_size, root, prev_size, prev_root, key_id, timestamp;
# no peaks_digest). Confirms
# Checkpoint.signing_body()/digest() here are a byte-identical port, not
# just structurally similar.


def test_checkpoint_digest_matches_capsule_emit_reference():
    cp = cll.Checkpoint(
        v=1,
        kind="mmr_checkpoint",
        log_id="log-a",
        mmr_size=22,
        root="898639faeacaa93b2648c748db07ca54f1dd12ffee423f260b5dcee8b6e889e1",
        prev_size=11,
        prev_root="7252b657b3ce4b37e8472c04a3f75b9faba2fd8debe845dde0d49d2f8118690e",
        key_id="node-a",
        timestamp="2026-08-21T00:00:00Z",
        signature="",
    )
    assert cp.signing_body() == (
        '{"key_id":"node-a","kind":"mmr_checkpoint","log_id":"log-a","mmr_size":22,'
        '"prev_root":"7252b657b3ce4b37e8472c04a3f75b9faba2fd8debe845dde0d49d2f8118690e",'
        '"prev_size":11,"root":"898639faeacaa93b2648c748db07ca54f1dd12ffee423f260b5dcee8b6e889e1",'
        '"timestamp":"2026-08-21T00:00:00Z","v":1}'
    )
    assert cp.digest() == "a19825f207017fd4c91be22927ced3f07ac3392ac44a94b891429f280a2347b2"


# -- peaks_digest dropped: capsule-emit 0.4.0's Option-C single-commitment ---
# checkpoint (v, kind, log_id, mmr_size, root, prev_size, prev_root, key_id,
# timestamp, signature[, witnesses]) no longer emits peaks_digest. A real
# producer checkpoint dict -- exactly what capsule_emit.checkpoint.emit.
# CheckpointRecord.to_dict() now produces -- must from_dict() cleanly and
# verify. Before this fix, from_dict() KeyError'd on the missing key.


def test_from_dict_accepts_capsule_emit_shape_without_peaks_digest():
    producer_dict = {
        "v": 1,
        "kind": "mmr_checkpoint",
        "log_id": "log-a",
        "mmr_size": 22,
        "root": "898639faeacaa93b2648c748db07ca54f1dd12ffee423f260b5dcee8b6e889e1",
        "prev_size": 11,
        "prev_root": "7252b657b3ce4b37e8472c04a3f75b9faba2fd8debe845dde0d49d2f8118690e",
        "key_id": "node-a",
        "timestamp": "2026-08-21T00:00:00Z",
        "signature": "",
    }
    assert "peaks_digest" not in producer_dict

    cp = cll.Checkpoint.from_dict(producer_dict)

    assert cp.signing_body() == (
        '{"key_id":"node-a","kind":"mmr_checkpoint","log_id":"log-a","mmr_size":22,'
        '"prev_root":"7252b657b3ce4b37e8472c04a3f75b9faba2fd8debe845dde0d49d2f8118690e",'
        '"prev_size":11,"root":"898639faeacaa93b2648c748db07ca54f1dd12ffee423f260b5dcee8b6e889e1",'
        '"timestamp":"2026-08-21T00:00:00Z","v":1}'
    )
    assert cp.digest() == "a19825f207017fd4c91be22927ced3f07ac3392ac44a94b891429f280a2347b2"
    assert not hasattr(cp, "peaks_digest")


# -- mutant tests: must show the red ------------------------------------------


def test_mutant_tampered_leaf_fails_inclusion(proof_vectors):
    """Take a genuinely valid inclusion proof and tamper the claimed leaf
    content (a body_digest swapped for a different leaf's). This is the
    exact tamper the verifier exists to catch: a producer (or an attacker
    with proof material) claiming a capsule was included when a different
    one was. verify_inclusion must flip to False -- if it flips to True
    instead, this assertion goes red, which is the point."""
    genuine = proof_vectors["inclusion_cases"][0]
    assert genuine["expect"] is True
    proof = cll.InclusionProof.from_dict(genuine["proof"])
    root = bytes.fromhex(genuine["root"])

    tampered_digest = bytes.fromhex(proof_vectors["body_digests"][3])
    assert tampered_digest.hex() != genuine["body_digest"]

    ok = cll.verify_inclusion(root, genuine["size"], genuine["leaf_index"], tampered_digest, proof)
    assert ok is False, "tampered leaf must be rejected -- verifier accepted a swapped body_digest"

    # And the untampered original must still verify, so we know the proof
    # itself (not something else) is what's under test.
    original_digest = bytes.fromhex(genuine["body_digest"])
    assert cll.verify_inclusion(root, genuine["size"], genuine["leaf_index"], original_digest, proof)


def test_mutant_rolled_back_log_fails_consistency(proof_vectors):
    """Simulate a rollback-and-replay: an operator rewinds the log after
    size_a=11, appends *different* content, and ends up with a genuinely
    different root at size_b=22. They then try to reuse the ORIGINAL
    (size_a -> true size_b) consistency proof to vouch for the fork's root.

    The consistency proof is grounded in the true history -- its peaks
    re-bag to the true root_b, not the fork's -- so verify_consistency must
    reject the fork. This is the rollback detector the CLL verifier exists
    for: no live log, no operator cooperation required to catch it."""
    cc = proof_vectors["consistency_case"]
    assert cc["expect"] is True
    proof = cll.ConsistencyProof.from_dict(cc["proof"])
    root_a = bytes.fromhex(cc["root_a"])
    true_root_b = bytes.fromhex(cc["root_b"])

    # The fork's root: same size (22), different content after the rewind
    # point -- modeled here as the true root with one byte flipped, which is
    # indistinguishable in shape from a genuine alternate-history root (both
    # are "some other 32-byte value that isn't the true root_b").
    forked_root_b = bytes([true_root_b[0] ^ 0xFF]) + true_root_b[1:]
    assert forked_root_b != true_root_b

    ok = cll.verify_consistency(root_a, cc["size_a"], forked_root_b, cc["size_b"], proof)
    assert ok is False, (
        "rolled-back/forked log must fail consistency -- verifier accepted a replayed "
        "proof as evidence for a root it was never minted against"
    )

    # The genuine (non-rolled-back) extension must still verify.
    assert cll.verify_consistency(root_a, cc["size_a"], true_root_b, cc["size_b"], proof)


def test_verify_checkpoint_chain_rejects_the_rollback(proof_vectors):
    """Same rollback scenario, through the checkpoint-level orchestration
    (verify_checkpoint_chain) rather than the bare verify_consistency call
    -- confirms the honest ConsistencyVerification result actually surfaces
    the rejection, not just the pure function underneath it."""
    cc = proof_vectors["consistency_case"]
    proof = cll.ConsistencyProof.from_dict(cc["proof"])
    true_root_b = cc["root_b"]
    forked_root_b_bytes = bytes([bytes.fromhex(true_root_b)[0] ^ 0xFF]) + bytes.fromhex(true_root_b)[1:]

    older = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-x", mmr_size=cc["size_a"], root=cc["root_a"],
        prev_size=0, prev_root="", key_id="node-x", timestamp="2026-08-21T00:00:00Z",
    )
    forked_newer = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-x", mmr_size=cc["size_b"], root=forked_root_b_bytes.hex(),
        prev_size=cc["size_a"], prev_root=cc["root_a"], key_id="node-x",
        timestamp="2026-08-21T01:00:00Z",
    )
    result = cll.verify_checkpoint_chain(older, forked_newer, proof)
    assert result.ok is False
    assert result.errors, "rejection must be explained, not silent"

    genuine_newer = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-x", mmr_size=cc["size_b"], root=true_root_b,
        prev_size=cc["size_a"], prev_root=cc["root_a"], key_id="node-x",
        timestamp="2026-08-21T01:00:00Z",
    )
    result2 = cll.verify_checkpoint_chain(older, genuine_newer, proof)
    assert result2.ok is True, result2.errors
    assert "witnessed up to size 22" in result2.status


# -- range: honestly scoped, never a completeness claim -----------------------


def _range_proof_from_case(case: dict) -> cll.RangeProof:
    p = case["proof"]
    return cll.RangeProof(
        from_seq=case["from_seq"],
        to_seq=case["to_seq"],
        size=p["size"],
        from_index=p["from_index"],
        to_index=p["to_index"],
        witness=tuple(p["witness"]),
    )


def test_range_proof_verifies_and_states_its_scope_honestly(range_vectors):
    """"three-leaf" ([3, 5] of 7 leaves) is a *sub*-range (not starting at
    record 1, not reaching the end) so the honesty caveat has something real
    to say: this proves records 3-5 are present and unaltered, and says
    nothing about records 1-2 or anything beyond 5."""
    case = next(c for c in range_vectors["range_cases"] if c["name"] == "three-leaf")
    range_proof = _range_proof_from_case(case)
    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-range", mmr_size=case["size"], root=case["root"],
        prev_size=0, prev_root="", key_id="node-r", timestamp="2026-08-21T02:00:00Z",
    )

    result = cll.verify_range_against_checkpoint(
        from_seq=case["from_seq"],
        to_seq=case["to_seq"],
        body_digests=[bytes.fromhex(d) for d in case["body_digests"]],
        checkpoint=checkpoint,
        proof=range_proof,
    )
    assert result.ok is True, result.errors
    assert "records 3–5" in result.scope_note
    assert "does not show that no other records exist" in result.scope_note
    assert "range-intact != all-traffic" in result.scope_note
    assert f"witnessed up to size {case['size']}" in result.status


def test_range_proof_mutant_replaced_interior_record_fails(range_vectors):
    """The bug this proof shape closes: a record strictly between the two
    endpoints is swapped for a different digest. The old two-boundary proof
    never looked at this leaf and would have verified anyway."""
    negative = next(
        c for c in range_vectors["negative_range_cases"] if c["label"] == "replaced-interior-record"
    )
    range_proof = _range_proof_from_case(negative)
    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-range", mmr_size=negative["size"], root=negative["root"],
        prev_size=0, prev_root="", key_id="node-r", timestamp="2026-08-21T02:00:00Z",
    )

    result = cll.verify_range_against_checkpoint(
        from_seq=negative["from_seq"],
        to_seq=negative["to_seq"],
        body_digests=[bytes.fromhex(d) for d in negative["body_digests"]],
        checkpoint=checkpoint,
        proof=range_proof,
    )
    assert result.ok is False
    assert result.errors


def test_range_proof_mutant_deleted_interior_record_fails(range_vectors):
    negative = next(
        c for c in range_vectors["negative_range_cases"] if c["label"] == "deleted-interior-record"
    )
    range_proof = _range_proof_from_case(negative)
    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-range", mmr_size=negative["size"], root=negative["root"],
        prev_size=0, prev_root="", key_id="node-r", timestamp="2026-08-21T02:00:00Z",
    )

    result = cll.verify_range_against_checkpoint(
        from_seq=negative["from_seq"],
        to_seq=negative["to_seq"],
        body_digests=[bytes.fromhex(d) for d in negative["body_digests"]],
        checkpoint=checkpoint,
        proof=range_proof,
    )
    assert result.ok is False
    assert result.errors


def test_range_proof_mutant_sparse_selection_wrong_window_fails(range_vectors):
    """Right-shaped digest list (same count the range needs), wrong window
    of leaves -- the digests come from a different, non-overlapping range.
    A length check alone can't catch this; only rebuilding the root can."""
    negative = next(
        c for c in range_vectors["negative_range_cases"] if c["label"] == "sparse-selection-wrong-window"
    )
    range_proof = _range_proof_from_case(negative)
    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-range", mmr_size=negative["size"], root=negative["root"],
        prev_size=0, prev_root="", key_id="node-r", timestamp="2026-08-21T02:00:00Z",
    )

    result = cll.verify_range_against_checkpoint(
        from_seq=negative["from_seq"],
        to_seq=negative["to_seq"],
        body_digests=[bytes.fromhex(d) for d in negative["body_digests"]],
        checkpoint=checkpoint,
        proof=range_proof,
    )
    assert result.ok is False
    assert result.errors


def test_range_proof_mutant_mismatched_checkpoint_root_fails(range_vectors):
    negative = next(
        c for c in range_vectors["negative_range_cases"] if c["label"] == "mismatched-checkpoint-root"
    )
    range_proof = _range_proof_from_case(negative)
    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-range", mmr_size=negative["size"], root=negative["root"],
        prev_size=0, prev_root="", key_id="node-r", timestamp="2026-08-21T02:00:00Z",
    )

    result = cll.verify_range_against_checkpoint(
        from_seq=negative["from_seq"],
        to_seq=negative["to_seq"],
        body_digests=[bytes.fromhex(d) for d in negative["body_digests"]],
        checkpoint=checkpoint,
        proof=range_proof,
    )
    assert result.ok is False
    assert result.errors


@pytest.mark.parametrize("name", ["single-leaf", "first-leaf", "cross-peak"])
def test_range_proof_verifies_for_every_positive_case(range_vectors, name):
    """Round out the positive vector set beyond the "three-leaf" case above:
    a single-leaf range, the from_seq=1 (leaf index 0) edge case, and a
    range that crosses multiple MMR peaks."""
    case = next(c for c in range_vectors["range_cases"] if c["name"] == name)
    range_proof = _range_proof_from_case(case)
    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="log-range", mmr_size=case["size"], root=case["root"],
        prev_size=0, prev_root="", key_id="node-r", timestamp="2026-08-21T02:00:00Z",
    )

    result = cll.verify_range_against_checkpoint(
        from_seq=case["from_seq"],
        to_seq=case["to_seq"],
        body_digests=[bytes.fromhex(d) for d in case["body_digests"]],
        checkpoint=checkpoint,
        proof=range_proof,
    )
    assert result.ok is True, result.errors


# -- witness-lag honesty -------------------------------------------------


def test_witness_status_line_hides_nothing_when_lag_exists():
    line = cll.witness_status_line(22, "2026-08-21T02:00:00Z", current_size=25)
    assert line == (
        "witnessed up to size 22 at time 2026-08-21T02:00:00Z -- "
        "3 more entries appended since, not yet witnessed"
    )


def test_witness_status_line_is_plain_when_no_lag_is_known():
    line = cll.witness_status_line(22, "2026-08-21T02:00:00Z")
    assert line == "witnessed up to size 22 at time 2026-08-21T02:00:00Z"
    # And when the caller states current_size == mmr_size (fully caught up):
    line2 = cll.witness_status_line(22, "2026-08-21T02:00:00Z", current_size=22)
    assert "not yet witnessed" not in line2


# -- end-to-end offline: capsule + inclusion proof + witnessed checkpoint ----


def test_capsule_verifies_offline_end_to_end_via_witnessed_checkpoint(eddsa_keys):
    """The acceptance scenario: a capsule, its MMR inclusion proof, and a
    checkpoint witnessed by a Transparency-Service receipt verify together,
    offline, with no live log and no network call anywhere in this test.

    The TS receipt is minted here with scitt-cose's own build_receipt (an
    RFC 9162 tree of registered checkpoint digests -- exactly the shape a
    real TS, e.g. capsule-anchor, would produce) so this test needs nothing
    beyond what's already committed to this repo.
    """
    priv_pem, pub_pem = eddsa_keys
    pv = json.loads((VECTORS / "proof-vectors.json").read_text())

    leaf_case = next(c for c in pv["inclusion_cases"] if c["leaf_index"] == 0)
    inclusion_proof = cll.InclusionProof.from_dict(leaf_case["proof"])
    body_digest = bytes.fromhex(leaf_case["body_digest"])

    checkpoint = cll.Checkpoint(
        v=1,
        kind="mmr_checkpoint",
        log_id="demo-log",
        mmr_size=22,
        root=pv["full_root"],
        prev_size=0,
        prev_root="",
        key_id="node-demo",
        timestamp="2026-08-21T03:00:00Z",
        signature="unverified-by-this-layer",  # opaque to this module, see cll.py boundary note
    )

    # Mint a synthetic TS log of registered checkpoint digests (as
    # capsule-anchor's /v1/digest endpoint would), with our checkpoint's
    # entry_hash at leaf_index=2 of a 5-entry tree.
    other_digests = [hashlib.sha256(f"other-checkpoint-{i}".encode()).hexdigest() for i in range(4)]
    ts_entries = other_digests[:2] + [checkpoint.ts_entry_hash()] + other_digests[2:]
    receipt = build_receipt(
        leaf_entry_hex=checkpoint.ts_entry_hash(),
        leaf_index=2,
        tree_entries_hex=ts_entries,
        alg="EdDSA",
        log_private_key_pem=priv_pem,
    )

    result = cll.verify_leaf_against_checkpoint(
        body_digest=body_digest,
        leaf_index=leaf_case["leaf_index"],
        checkpoint=checkpoint,
        proof=inclusion_proof,
        receipt=receipt,
        ts_public_key_pem=pub_pem,
        current_size=25,
    )
    assert result.ok is True, result.errors
    assert result.receipt_result is not None and result.receipt_result.ok
    assert result.status == (
        "witnessed up to size 22 at time 2026-08-21T03:00:00Z -- "
        "3 more entries appended since, not yet witnessed"
    )


def test_end_to_end_fails_offline_if_receipt_is_for_a_different_checkpoint(eddsa_keys):
    """The receipt-binding mutant: a receipt that genuinely verifies, but
    over a digest that does not match *this* checkpoint's own recomputed
    ts_entry_hash, must not be accepted -- otherwise any valid receipt for
    any checkpoint could be waved at an unrelated one."""
    priv_pem, pub_pem = eddsa_keys
    pv = json.loads((VECTORS / "proof-vectors.json").read_text())
    leaf_case = next(c for c in pv["inclusion_cases"] if c["leaf_index"] == 0)

    checkpoint = cll.Checkpoint(
        v=1, kind="mmr_checkpoint", log_id="demo-log", mmr_size=22, root=pv["full_root"],
        prev_size=0, prev_root="", key_id="node-demo",
        timestamp="2026-08-21T03:00:00Z",
    )

    unrelated_entries = [hashlib.sha256(f"unrelated-{i}".encode()).hexdigest() for i in range(4)]
    receipt = build_receipt(
        leaf_entry_hex=unrelated_entries[1],
        leaf_index=1,
        tree_entries_hex=unrelated_entries,
        alg="EdDSA",
        log_private_key_pem=priv_pem,
    )

    result = cll.verify_leaf_against_checkpoint(
        body_digest=bytes.fromhex(leaf_case["body_digest"]),
        leaf_index=leaf_case["leaf_index"],
        checkpoint=checkpoint,
        proof=cll.InclusionProof.from_dict(leaf_case["proof"]),
        receipt=receipt,
        ts_public_key_pem=pub_pem,
    )
    assert result.ok is False
    assert any("checkpoint receipt" in e for e in result.errors)
