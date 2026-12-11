//! The receipt entry refuses map keys that other languages read differently
//! (#102), on the cases the Python and Go tests run.

use scitt_cose_receipt::verify_receipt;

#[test]
fn only_the_sound_receipt_verifies() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/cbor-keys/cases.json"
    );
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let key = cases["public_key_pem"].as_str().unwrap();
    let leaf = hex::decode(cases["leaf_entry_hex"].as_str().unwrap()).unwrap();
    for case in cases["receipts"].as_array().unwrap() {
        let receipt = hex::decode(case["hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            verify_receipt(&receipt, &leaf, key).ok,
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}
