//! The public receipt entry verifies Ed25519 strictly (#103).

use scitt_cose_receipt::verify_receipt;

#[test]
fn honest_receipt_verifies_and_forged_one_does_not() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/ed25519/entry-cases.json"
    );
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let text = |field: &str| cases[field].as_str().unwrap().to_string();
    let leaf = hex::decode(text("leaf_entry_hex")).unwrap();

    let honest = hex::decode(text("receipt_honest_hex")).unwrap();
    assert!(verify_receipt(&honest, &leaf, &text("honest_key_pem")).ok);

    let forged = hex::decode(text("receipt_forged_hex")).unwrap();
    let result = verify_receipt(&forged, &leaf, &text("identity_key_pem"));
    assert!(!result.ok, "a forged receipt verified");
}
