//! ML-DSA-65 (-49) and ML-DSA-87 (-50) through the crate's public receipt
//! entries, with receipts signed by the Python package's `build_receipt`
//! (`scripts/generate_mldsa_receipt_fixtures.py`, files pinned in
//! `tests/fixtures/mldsa/SHA256SUMS`): the receipt verifies under its SPKI PEM
//! and AKP COSE_Key, and a tampered signature, a wrong key and an
//! alg-mismatched key are each refused as a signature failure.

use ciborium::value::Value as CborValue;
use scitt_cose_receipt::{verify_receipt, verify_receipt_with_key, FailedAt, LogKey};
use std::path::{Path, PathBuf};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/mldsa")
}

struct Set {
    receipt: Vec<u8>,
    pem: String,
    akp: Vec<u8>,
    leaf: Vec<u8>,
}

fn load(n: u32) -> Set {
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir().join("receipt_fixtures.json")).unwrap(),
    )
    .unwrap();
    let leaf_hex = manifest["entries_hex"][manifest["leaf_index"].as_u64().unwrap() as usize]
        .as_str()
        .unwrap();
    Set {
        receipt: std::fs::read(dir().join(format!("receipt_ml_dsa_{n}.cbor"))).unwrap(),
        pem: std::fs::read_to_string(dir().join(format!("key_ml_dsa_{n}.pem"))).unwrap(),
        akp: std::fs::read(dir().join(format!("key_ml_dsa_{n}.akp.cbor"))).unwrap(),
        leaf: hex::decode(leaf_hex).unwrap(),
    }
}

fn cbor(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).unwrap();
    out
}

/// The set's AKP key with `edit` applied to its map.
fn akp_edited(set: &Set, edit: impl Fn(&mut Vec<(CborValue, CborValue)>)) -> Vec<u8> {
    let CborValue::Map(mut map) = ciborium::de::from_reader(set.akp.as_slice()).unwrap() else {
        panic!("AKP fixture is not a map");
    };
    edit(&mut map);
    cbor(&CborValue::Map(map))
}

fn assert_signature_failure(result: &scitt_cose_receipt::ReceiptResult, what: &str) {
    assert!(!result.ok, "{what}: must not verify");
    assert_eq!(
        result.failed_at,
        Some(FailedAt::Signature),
        "{what}: {:?}",
        result.errors
    );
    assert!(!result.errors.is_empty(), "{what}");
}

#[test]
fn receipts_verify_under_pem_and_akp_keys() {
    for n in [65, 87] {
        let s = load(n);
        let by_pem = verify_receipt(&s.receipt, &s.leaf, &s.pem);
        assert!(by_pem.ok, "ML-DSA-{n} PEM: {:?}", by_pem.errors);
        assert_eq!((by_pem.tree_size, by_pem.leaf_index), (Some(4), Some(2)));
        let by_akp = verify_receipt_with_key(&s.receipt, &s.leaf, LogKey::Akp(&s.akp), None);
        assert!(by_akp.ok, "ML-DSA-{n} AKP: {:?}", by_akp.errors);
        assert_eq!(by_akp.root, by_pem.root);
    }
}

#[test]
fn a_tampered_signature_is_refused() {
    for n in [65, 87] {
        let s = load(n);
        let mut receipt = s.receipt.clone();
        // The signature is the last item of the COSE_Sign1, so a byte near
        // the end of the message is inside it.
        let at = receipt.len() - 100;
        receipt[at] ^= 1;
        assert_signature_failure(&verify_receipt(&receipt, &s.leaf, &s.pem), "tampered, PEM");
        assert_signature_failure(
            &verify_receipt_with_key(&receipt, &s.leaf, LogKey::Akp(&s.akp), None),
            "tampered, AKP",
        );
    }
}

#[test]
fn a_wrong_leaf_does_not_verify() {
    let s = load(65);
    let result = verify_receipt(&s.receipt, &[0u8; 32], &s.pem);
    assert!(!result.ok);
}

#[test]
fn a_key_of_the_other_parameter_set_is_refused() {
    let (a, b) = (load(65), load(87));
    assert_signature_failure(
        &verify_receipt(&a.receipt, &a.leaf, &b.pem),
        "65 receipt, 87 PEM",
    );
    assert_signature_failure(
        &verify_receipt(&b.receipt, &b.leaf, &a.pem),
        "87 receipt, 65 PEM",
    );
    assert_signature_failure(
        &verify_receipt_with_key(&a.receipt, &a.leaf, LogKey::Akp(&b.akp), None),
        "65 receipt, 87 AKP",
    );
    assert_signature_failure(
        &verify_receipt_with_key(&b.receipt, &b.leaf, LogKey::Akp(&a.akp), None),
        "87 receipt, 65 AKP",
    );
}

#[test]
fn a_different_key_of_the_same_parameter_set_is_refused() {
    // The CLL -03 ML-DSA-65 vector key is a different ML-DSA-65 key.
    let vectors: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir().join("cll03_signature_vectors.json")).unwrap(),
    )
    .unwrap();
    for (n, id) in [(65, "ml-dsa-65-cp1"), (87, "ml-dsa-87-cp1")] {
        let s = load(n);
        let case = vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        let other = hex::decode(case["cose_key"].as_str().unwrap()).unwrap();
        assert_ne!(other, s.akp);
        assert_signature_failure(
            &verify_receipt_with_key(&s.receipt, &s.leaf, LogKey::Akp(&other), None),
            "same parameter set, other key",
        );
    }
}

#[test]
fn an_akp_key_whose_labels_do_not_fit_is_refused() {
    for n in [65, 87] {
        let s = load(n);
        let other_alg: i64 = if n == 65 { -50 } else { -49 };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "alg label of the other set",
                akp_edited(&s, |m| {
                    for (k, v) in m.iter_mut() {
                        if k.as_integer() == Some(3.into()) {
                            *v = other_alg.into();
                        }
                    }
                }),
            ),
            (
                "no alg label",
                akp_edited(&s, |m| m.retain(|(k, _)| k.as_integer() != Some(3.into()))),
            ),
            (
                "key_ops without verify",
                akp_edited(&s, |m| m.push((4.into(), CborValue::Array(vec![1.into()])))),
            ),
            (
                "key_ops with verify beside a value of no legal type",
                akp_edited(&s, |m| {
                    m.push((
                        4.into(),
                        CborValue::Array(vec![2.into(), CborValue::Bool(false)]),
                    ))
                }),
            ),
            (
                "private member present",
                akp_edited(&s, |m| m.push(((-2).into(), CborValue::Bytes(vec![0; 32])))),
            ),
            (
                "kty OKP",
                akp_edited(&s, |m| {
                    for (k, v) in m.iter_mut() {
                        if k.as_integer() == Some(1.into()) {
                            *v = 1.into();
                        }
                    }
                }),
            ),
            (
                "truncated pub",
                akp_edited(&s, |m| {
                    for (k, v) in m.iter_mut() {
                        if k.as_integer() == Some((-1).into()) {
                            *v = CborValue::Bytes(vec![0; 32]);
                        }
                    }
                }),
            ),
        ];
        for (what, key) in cases {
            assert_signature_failure(
                &verify_receipt_with_key(&s.receipt, &s.leaf, LogKey::Akp(&key), None),
                what,
            );
        }
        // key_ops that allows verify is accepted.
        let ok = akp_edited(&s, |m| m.push((4.into(), CborValue::Array(vec![2.into()]))));
        assert!(verify_receipt_with_key(&s.receipt, &s.leaf, LogKey::Akp(&ok), None).ok);
    }
}

#[test]
fn an_akp_key_is_refused_for_a_non_ml_dsa_receipt() {
    // CLL -03 has no EdDSA receipt; reuse the generic Ed25519 test shape: any
    // non-ML-DSA alg with an AKP key must fail as a signature failure. The
    // repository's EdDSA receipt vectors cover the alg dispatch.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/cll-receipt");
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("receipt-vectors.json")).unwrap())
            .unwrap();
    let accepted = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["accept"] == true)
        .unwrap();
    let receipt = <base64ct::Base64 as base64ct::Encoding>::decode_vec(
        accepted["receipt_b64"].as_str().unwrap(),
    )
    .unwrap();
    let entry = hex::decode(vectors["entry_hash_hex"].as_str().unwrap()).unwrap();
    let s = load(65);
    let result = verify_receipt_with_key(&receipt, &entry, LogKey::Akp(&s.akp), None);
    assert_signature_failure(&result, "EdDSA receipt, AKP key");
}
