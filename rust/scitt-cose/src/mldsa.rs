//! ML-DSA-65 (COSE -49) and ML-DSA-87 (-50) signature verification
//! (RFC 9964): pure ML-DSA with the empty context (FIPS 204), through the
//! RustCrypto `ml-dsa` crate. Verify only; this crate never signs.
//!
//! The public key comes either as a PEM SubjectPublicKeyInfo (RFC 9881, whose
//! algorithm OID names the parameter set) or as an AKP public COSE_Key
//! `{1: 7, 3: alg, -1: pub}` (RFC 9964 section 3). Either way the key must
//! be of the parameter set the message's `alg` names.

use ciborium::value::Value as CborValue;
use ml_dsa::pkcs8::DecodePublicKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};

use crate::receipt::LogKey;

/// COSE algorithm code points (RFC 9964).
pub(crate) const ALG_ML_DSA_65: i64 = -49;
pub(crate) const ALG_ML_DSA_87: i64 = -50;

/// COSE_Key labels (RFC 9052 section 7.1, RFC 9964 section 3) and the
/// `verify` key operation (RFC 9052 table 5).
const KEY_KTY: i64 = 1;
const KEY_ALG: i64 = 3;
const KEY_OPS: i64 = 4;
const AKP_PUB: i64 = -1;
const AKP_PRIV: i64 = -2;
const KTY_AKP: i64 = 7;
const KEY_OP_VERIFY: i64 = 2;

pub(crate) fn name(alg: i64) -> &'static str {
    if alg == ALG_ML_DSA_65 {
        "ML-DSA-65"
    } else {
        "ML-DSA-87"
    }
}

/// Verify `signature` over `tbs` (the COSE Sig_structure) for ML-DSA `alg`
/// (-49 or -50). Errors are plain reasons; the caller wraps them.
pub(crate) fn verify(
    alg: i64,
    key: &LogKey<'_>,
    tbs: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match alg {
        ALG_ML_DSA_65 => verify_with::<MlDsa65>(alg, key, tbs, signature),
        ALG_ML_DSA_87 => verify_with::<MlDsa87>(alg, key, tbs, signature),
        _ => Err(format!("alg {alg} is not ML-DSA-65 or ML-DSA-87")),
    }
}

fn verify_with<P: MlDsaParams>(
    alg: i64,
    key: &LogKey<'_>,
    tbs: &[u8],
    signature: &[u8],
) -> Result<(), String>
where
    VerifyingKey<P>: DecodePublicKey,
{
    let vk: VerifyingKey<P> = match key {
        LogKey::Pem(pem) => VerifyingKey::<P>::from_public_key_pem(pem).map_err(|e| {
            format!(
                "could not load {} public key (an ML-DSA SPKI of that parameter set is required): {e}",
                name(alg)
            )
        })?,
        LogKey::Akp(cbor) => {
            let raw = akp_public_bytes(cbor, alg)?;
            let enc = EncodedVerifyingKey::<P>::try_from(raw.as_slice()).map_err(|_| {
                format!("alg is {} but the AKP pub is not a {}-byte public key", name(alg), {
                    // Size of the parameter set's encoded key, for the message only.
                    EncodedVerifyingKey::<P>::default().len()
                })
            })?;
            VerifyingKey::<P>::decode(&enc)
        }
    };
    let sig = Signature::<P>::try_from(signature).map_err(|_| {
        format!(
            "{} COSE signature is not a well-formed {} signature ({} bytes)",
            name(alg),
            name(alg),
            signature.len()
        )
    })?;
    if vk.verify_with_context(tbs, &[], &sig) {
        Ok(())
    } else {
        Err("signature verification FAILED".into())
    }
}

/// The raw public key of an AKP COSE_Key for message alg `alg`, after the
/// RFC 9964 section 3 checks: kty AKP, a required `alg` label equal to the
/// message alg, `key_ops` (if present) allowing verify, no private member.
fn akp_public_bytes(cbor: &[u8], alg: i64) -> Result<Vec<u8>, String> {
    let mut reader = cbor;
    let value: CborValue = ciborium::from_reader(&mut reader)
        .map_err(|e| format!("AKP COSE_Key is not valid CBOR: {e}"))?;
    if !reader.is_empty() {
        return Err("AKP COSE_Key has trailing bytes".into());
    }
    let CborValue::Map(map) = value else {
        return Err("AKP COSE_Key is not a CBOR map".into());
    };
    let get = |label: i64| {
        let mut found = map
            .iter()
            .filter(|(k, _)| k.as_integer() == Some(label.into()));
        (found.next().map(|(_, v)| v), found.next().is_some())
    };
    for label in [KEY_KTY, KEY_ALG, KEY_OPS, AKP_PUB, AKP_PRIV] {
        if get(label).1 {
            return Err(format!("AKP COSE_Key repeats label {label}"));
        }
    }
    let int = |v: Option<&CborValue>| {
        v.and_then(|v| v.as_integer())
            .and_then(|i| i64::try_from(i).ok())
    };
    if int(get(KEY_KTY).0) != Some(KTY_AKP) {
        return Err("COSE_Key kty is not AKP (7)".into());
    }
    match get(KEY_ALG).0 {
        None => return Err("AKP key has no alg label (3)".into()),
        Some(v) => {
            let key_alg = int(Some(v)).ok_or("AKP key alg label (3) must be an integer")?;
            if key_alg != alg {
                return Err(format!(
                    "alg is {} ({alg}) but the AKP key alg label is {key_alg}",
                    name(alg)
                ));
            }
        }
    }
    if let Some(ops) = get(KEY_OPS).0 {
        let CborValue::Array(ops) = ops else {
            return Err("AKP key key_ops (label 4) must be an array".into());
        };
        // RFC 9052 section 7.1: every operation is an integer or a text string.
        if ops
            .iter()
            .any(|o| !matches!(o, CborValue::Integer(_) | CborValue::Text(_)))
        {
            return Err("AKP key key_ops (label 4) must hold integers or text strings".into());
        }
        if !ops.iter().any(|o| int(Some(o)) == Some(KEY_OP_VERIFY)) {
            return Err("AKP key key_ops does not allow verify (2)".into());
        }
    }
    if get(AKP_PRIV).0.is_some() {
        return Err("a public AKP key must not carry the private member (label -2)".into());
    }
    match get(AKP_PUB).0 {
        Some(CborValue::Bytes(b)) => Ok(b.clone()),
        _ => Err("AKP key has no public key bytes (label -1)".into()),
    }
}
