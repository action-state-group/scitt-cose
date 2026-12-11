//! Strict Ed25519 verification, the same in the Python, Rust and Go verifiers
//! here (vectors: `tests/fixtures/ed25519/` at the repository root).
//!
//! dalek's `verify` accepts a signature by a small-order public key, which
//! anyone can make without a private key. `verify_strict` refuses a
//! small-order A or R and S >= L, and checks the cofactorless equation. It
//! does not check that the public key's encoding is canonical (y < p), so
//! that is checked here for A and R.

use ed25519_dalek::{Signature, VerifyingKey};

/// Whether a 32-byte point encoding has y < p (RFC 8032 §5.1.3).
fn canonical_point(encoded: &[u8]) -> bool {
    !(encoded[0] >= 0xed && encoded[1..31].iter().all(|&b| b == 0xff) && encoded[31] & 0x7f == 0x7f)
}

pub(crate) fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    canonical_point(key.as_bytes())
        && canonical_point(&signature[..32])
        && key
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::{canonical_point, verify};
    use ed25519_dalek::VerifyingKey;

    fn vectors() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/ed25519/ed25519-vectors.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn bytes(case: &serde_json::Value, field: &str) -> Vec<u8> {
        hex::decode(case[field].as_str().unwrap()).unwrap()
    }

    #[test]
    fn every_shared_case() {
        let vectors = vectors();
        let cases = vectors["ed25519_cases"].as_array().unwrap();
        assert_eq!(cases.len(), 54);
        for case in cases {
            let key: [u8; 32] = bytes(case, "public_key_hex").try_into().unwrap();
            let signature: [u8; 64] = bytes(case, "signature_hex").try_into().unwrap();
            let accepted = VerifyingKey::from_bytes(&key)
                .map(|key| verify(&key, &bytes(case, "message_hex"), &signature))
                .unwrap_or(false);
            assert_eq!(
                accepted,
                case["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    /// No signature can verify under a non-canonical key that is not also of
    /// small order, so the encoding check is tested on its own.
    #[test]
    fn y_not_below_p_is_not_canonical() {
        let mut p = [0xff; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        for above in 0..19 {
            let mut y = p;
            y[0] += above;
            assert!(!canonical_point(&y), "p + {above}");
            y[31] |= 0x80;
            assert!(!canonical_point(&y), "p + {above} with the sign bit");
        }
        let mut below = p;
        below[0] -= 1;
        assert!(canonical_point(&below));
    }
}
