//! Offline verifier for SCITT COSE Receipts that carry an RFC 9162 SHA-256
//! inclusion proof.
//!
//! [`verify_receipt`] checks a receipt's COSE_Sign1 signature under a pinned
//! log public key (EdDSA -8 or Ed25519 -19, ES256, ML-DSA-65 or ML-DSA-87), rebuilds the Merkle root from the
//! inclusion proof for a caller-supplied leaf entry, and reports the
//! protected `iat` and `grade` labels only when the signature covers them.
//! It makes no network calls and never issues receipts.
//!
//! ```no_run
//! let receipt = std::fs::read("receipt.cose").unwrap();
//! let log_key_pem = std::fs::read_to_string("log.pem").unwrap();
//! let result = scitt_cose_receipt::verify_receipt(&receipt, &[0x02], &log_key_pem);
//! if result.ok {
//!     println!("verified, tree size {:?}", result.tree_size);
//! }
//! ```

mod ed25519;
pub mod encoding;
pub mod merkle;
mod mldsa;
pub mod receipt;

pub use receipt::{
    verify_receipt, verify_receipt_with_key, verify_receipt_with_tree_head, FailedAt, LogKey,
    ReceiptError, ReceiptResult, TreeHead,
};
