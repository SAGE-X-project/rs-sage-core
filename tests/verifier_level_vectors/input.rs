//! Turns the members of a vector into arguments.

use sage_crypto_core::crypto::{KeyPair, KeyType};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// A reason why a vector cannot be given to the crate.
pub struct Unusable(pub String);

pub fn unusable(reason: impl Into<String>) -> Unusable {
    Unusable(reason.into())
}

pub fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Unusable> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| unusable(format!("no string member {key}")))
}

pub fn bytes(v: &Value, key: &str) -> Result<Vec<u8>, Unusable> {
    hex::decode(text(v, key)?).map_err(|e| unusable(format!("{key}: {e}")))
}

pub fn list<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>, Unusable> {
    v.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| unusable(format!("no list member {key}")))
}

pub fn time(v: &Value, key: &str) -> Result<i64, Unusable> {
    v.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| unusable(format!("no integer member {key}")))
}

pub fn key_type(alg: &str) -> Result<KeyType, Unusable> {
    match alg {
        "ed25519" => Ok(KeyType::Ed25519),
        "es256k" => Ok(KeyType::Secp256k1),
        "ecdsa-p256-sha256" => Ok(KeyType::P256),
        other => Err(unusable(format!("unknown alg {other}"))),
    }
}

/// The key pair of a label: `seed = SHA-256(label)`, and the label names the
/// kind of the key (`vectors/README.md`).
pub fn key_pair(label: &str) -> Result<KeyPair, Unusable> {
    let kind = match label
        .trim_start_matches("sage-spec/vectors/")
        .split('/')
        .next()
    {
        Some("ed25519") => KeyType::Ed25519,
        Some("secp256k1") => KeyType::Secp256k1,
        Some("p256") => KeyType::P256,
        _ => return Err(unusable(format!("key label {label}"))),
    };
    KeyPair::from_private_key_bytes(kind, &Sha256::digest(label.as_bytes()))
        .map_err(|e| unusable(format!("key label {label}: {e}")))
}
