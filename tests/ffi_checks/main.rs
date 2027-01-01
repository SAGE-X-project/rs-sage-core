//! The C functions that check what a peer sent, called with the arguments that a
//! C program passes: once for every published vector of the suites `rfc9421` and
//! `did` of SAGE 0.9.0-draft.1.1, and with faults of the host.
//! `tests/verifier_level_vectors` says where the files come
//! from; it runs the same vectors through the Rust API.
#![cfg(feature = "ffi")]

mod c;
mod did;
mod errors;
mod faults;
mod http;
mod peers;

use sage_crypto_core::crypto::{KeyPair, KeyType};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// What a C function returned: the word before the colon of `sage_last_error`.
type Verdict = Result<(), String>;

fn vectors(suite: &str) -> Vec<Value> {
    let dir = match std::env::var("SAGE_SPEC_V1_VECTORS") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => [".sage-spec/v1/vectors", "../sage-spec/v1/vectors"]
            .iter()
            .map(PathBuf::from)
            .find(|dir| dir.join("jcs.json").exists())
            .expect("vectors not found: set SAGE_SPEC_V1_VECTORS to sage-spec/v1/vectors"),
    };
    let text = std::fs::read(dir.join(format!("{suite}.json"))).unwrap();
    let mut file: Value = serde_json::from_slice(&text).unwrap();
    assert_eq!(file["spec_version"], "0.9.0-draft.1.1");
    match file["vectors"].take() {
        Value::Array(vectors) => vectors,
        _ => panic!("{suite} has no vectors"),
    }
}

fn text<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member]
        .as_str()
        .unwrap_or_else(|| panic!("no string {member}"))
}

fn bytes(value: &Value, member: &str) -> Vec<u8> {
    hex::decode(text(value, member)).unwrap()
}

/// The key of a label: its seed is the SHA-256 of the label.
fn key(label: &str) -> KeyPair {
    let kind = if label.contains("/ed25519/") {
        KeyType::Ed25519
    } else if label.contains("/p256/") {
        KeyType::P256
    } else {
        KeyType::Secp256k1
    };
    KeyPair::from_private_key_bytes(kind, &Sha256::digest(label)).unwrap()
}

/// The JSON record of an agent with one signing key, as a host makes it.
fn record_of(did: &str, key: &KeyPair) -> Value {
    complete(&json!({
        "did": did,
        "is_active": true,
        "keys": [{
            "type": if key.key_type() == KeyType::Ed25519 { 1 } else { 0 },
            "key_data": hex::encode(key.public_key_bytes()),
            "signature": hex::encode(c::prove(did, key)),
            "verified": false,
        }],
    }))
}

/// `record` with the members that the vectors leave out.
fn complete(record: &Value) -> Value {
    let mut whole = json!({
        "name": "", "description": "", "endpoint": "", "capabilities": "", "owner": "",
        "public_kem_key": "", "created_at": 0, "updated_at": 0,
    });
    for (member, value) in record.as_object().unwrap() {
        whole[member] = value.clone();
    }
    for key in whole["keys"].as_array_mut().unwrap() {
        key["created_at"] = 0.into();
    }
    whole
}

/// Run every vector of `suite` and fail unless every one passes.
fn run(suite: &str, count: usize, check: impl Fn(&Value) -> Result<(), String>) {
    let vectors = vectors(suite);
    let failed: Vec<String> = vectors
        .iter()
        .filter_map(|v| check(v).err().map(|e| format!("{}: {e}", text(v, "name"))))
        .collect();
    println!("{suite} in C: {} pass", vectors.len() - failed.len());
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert_eq!(vectors.len(), count);
}

/// Compare what happened with the output of the vector.
fn expect(v: &Value, verdict: Verdict) -> Result<(), String> {
    match (v["mode"] == "reject", verdict) {
        (false, verdict) => verdict.map_err(|code| format!("refused with {code}")),
        (true, Ok(())) => Err("accepted".into()),
        (true, Err(code)) if code == text(&v["output"], "code") => Ok(()),
        (true, Err(code)) => Err(format!("refused with {code}")),
    }
}

#[test]
fn rfc9421_vectors() {
    run("rfc9421", 39, http::check);
}

#[test]
fn did_vectors() {
    run("did", 44, did::check);
}
