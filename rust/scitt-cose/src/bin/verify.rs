//! Command scitt-cose-rust-verify: an INDEPENDENT, non-Python second opinion on
//! a generic SCITT/RFC 9162 COSE Receipt -- the Rust sibling of
//! `scitt-cose-go-verify`. Profile-opaque: it verifies the receipt's
//! cryptographic claims and treats everything else as opaque.
//!
//! Usage:
//!
//! ```text
//! scitt-cose-rust-verify --receipt <file> --log-pubkey <pem-file> \
//!     --leaf-entry-hex <hex>
//! scitt-cose-rust-verify --receipt <file> --log-akp-key <cbor-file> \
//!     --leaf-entry-hex <hex>
//! ```
//!
//! `--log-akp-key` takes an AKP public COSE_Key (RFC 9964) for an ML-DSA-65
//! or ML-DSA-87 receipt; `--log-pubkey` takes a PEM SubjectPublicKeyInfo
//! (EdDSA, ES256, or ML-DSA).
//!
//! Prints one JSON object to stdout and exits 0 iff the receipt verifies.

use std::process::ExitCode;

use serde::Serialize;

#[derive(Serialize)]
struct Output {
    ok: bool,
    root: Option<String>,
    tree_size: Option<u64>,
    leaf_index: Option<u64>,
    iat: Option<i64>,
    grade: Option<String>,
    witness_time_established: bool,
    grade_cryptographically_bound: bool,
    failed_at: Option<&'static str>,
    position_authenticated: bool,
    errors: Vec<String>,
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (receipt_path, leaf_entry_hex) = match (
        arg_value(&args, "--receipt"),
        arg_value(&args, "--leaf-entry-hex"),
    ) {
        (Some(r), Some(l)) => (r, l),
        _ => return usage(),
    };
    let (pem_path, akp_path) = (
        arg_value(&args, "--log-pubkey"),
        arg_value(&args, "--log-akp-key"),
    );
    if pem_path.is_some() == akp_path.is_some() {
        return usage();
    }

    let receipt = match std::fs::read(&receipt_path) {
        Ok(b) => b,
        Err(e) => return emit_error(format!("read receipt {receipt_path}: {e}")),
    };
    let key_bytes = match (&pem_path, &akp_path) {
        (Some(p), _) => std::fs::read(p).map_err(|e| format!("read log-pubkey {p}: {e}")),
        (_, Some(p)) => std::fs::read(p).map_err(|e| format!("read log-akp-key {p}: {e}")),
        _ => unreachable!("exactly one key flag"),
    };
    let key_bytes = match key_bytes {
        Ok(b) => b,
        Err(e) => return emit_error(e),
    };
    let pem_string;
    let log_key = if pem_path.is_some() {
        pem_string = match String::from_utf8(key_bytes) {
            Ok(s) => s,
            Err(_) => return emit_error("log-pubkey is not UTF-8 PEM text".into()),
        };
        scitt_cose_receipt::LogKey::Pem(&pem_string)
    } else {
        scitt_cose_receipt::LogKey::Akp(&key_bytes)
    };
    let leaf_entry = match hex::decode(&leaf_entry_hex) {
        Ok(b) => b,
        Err(e) => return emit_error(format!("--leaf-entry-hex is not valid hex: {e}")),
    };

    let result = scitt_cose_receipt::verify_receipt_with_key(&receipt, &leaf_entry, log_key, None);
    let out = Output {
        ok: result.ok,
        root: result.root.map(hex::encode),
        tree_size: result.tree_size,
        leaf_index: result.leaf_index,
        iat: result.iat,
        grade: result.grade,
        witness_time_established: result.witness_time_established,
        grade_cryptographically_bound: result.grade_cryptographically_bound,
        failed_at: result.failed_at.map(scitt_cose_receipt::FailedAt::as_str),
        position_authenticated: result.position_authenticated,
        errors: result.errors,
    };
    println!(
        "{}",
        serde_json::to_string(&out).expect("Output serializes")
    );
    if out.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: scitt-cose-rust-verify --receipt <file> (--log-pubkey <pem-file> | --log-akp-key <cbor-file>) --leaf-entry-hex <hex>"
    );
    ExitCode::FAILURE
}

fn emit_error(msg: String) -> ExitCode {
    let out = Output {
        ok: false,
        root: None,
        tree_size: None,
        leaf_index: None,
        iat: None,
        grade: None,
        witness_time_established: false,
        grade_cryptographically_bound: false,
        // Not a verify result: the inputs could not be read.
        failed_at: None,
        position_authenticated: false,
        errors: vec![msg],
    };
    println!(
        "{}",
        serde_json::to_string(&out).expect("Output serializes")
    );
    ExitCode::FAILURE
}
