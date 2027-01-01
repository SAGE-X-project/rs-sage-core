//! The suites `crypto` and `jcs`.

use crate::input::{bytes, key_pair, key_type, text, unusable, Unusable};
use crate::{differ, note, refused, reproduced, Outcome, Vector, Verdict};
use sage_crypto_core::crypto::{KeyType, PublicKey, Signature, Signer, Verifier};
use sage_crypto_core::jcs::{canonicalize, SignedObject};
use sage_crypto_core::rfc9421::SignatureAlgorithm;
use sha2::{Digest, Sha256};

pub fn crypto(v: &Vector) -> Result<Outcome, Unusable> {
    if v.is_reject() {
        return crypto_reject(v).map(refused);
    }
    let mut out = Vec::new();
    let mut same = |what: &str, got: String, want: &str| differ(&mut out, what, &got, want);
    match v.name.as_str() {
        "ed25519-sign" | "secp256k1-keccak-sign" | "p256-sha256-sign" => {
            let label = text(&v.input, "seed_label").or_else(|_| text(&v.input, "scalar_label"))?;
            let key = key_pair(label)?;
            let public = key.public_key();
            let message = bytes(&v.input, "message")?;
            same(
                "public_key",
                hex::encode(public.to_bytes()),
                text(&v.output, "public_key")?,
            );
            let private = text(&v.output, "seed").or_else(|_| text(&v.output, "private_scalar"))?;
            same("private key", hex::encode(key.private_key_bytes()), private);
            if let Ok(want) = text(&v.output, "key_id") {
                same("key_id", public.key_id(), want);
            }
            if let Ok(want) = text(&v.output, "ethereum_address") {
                same(
                    "address",
                    public.ethereum_address().unwrap_or_default(),
                    want,
                );
            }
            if let Ok(want) = text(&v.output, "public_key_compressed") {
                same(
                    "compressed",
                    hex::encode(public.to_compressed_bytes()),
                    want,
                );
            }
            let signature = text(&v.output, "signature")?;
            if v.mode == "deterministic" {
                let made = key.sign(&message).map_err(|e| unusable(e.to_string()))?;
                same("signature", hex::encode(made.to_bytes()), signature);
            }
            let verdict = verify_bytes(
                key.key_type(),
                &bytes(&v.output, "public_key")?,
                &message,
                &bytes(&v.output, "signature")?,
            );
            note(&mut out, "verify", verdict);
        }
        "key-id" => {
            let key = PublicKey::from_bytes(KeyType::Ed25519, &bytes(&v.input, "public_key")?)
                .map_err(|e| unusable(e.to_string()))?;
            same("key_id", key.key_id(), text(&v.output, "key_id")?);
        }
        "key-id-secp256k1-from-compressed" => {
            let compressed = bytes(&v.input, "public_key_compressed")?;
            match PublicKey::from_bytes(KeyType::Secp256k1, &compressed) {
                Ok(key) => {
                    same(
                        "public_key",
                        hex::encode(key.to_bytes()),
                        text(&v.output, "public_key")?,
                    );
                    same("key_id", key.key_id(), text(&v.output, "key_id")?);
                }
                Err(e) => out.push(e.to_string()),
            }
        }
        _ => return Err(unusable("unknown vector")),
    }
    Ok(reproduced(out))
}

fn verify_bytes(kind: KeyType, key: &[u8], message: &[u8], signature: &[u8]) -> Verdict {
    let key = PublicKey::from_bytes(kind, key).map_err(|e| format!("key: {e}"))?;
    let signature = Signature::from_bytes(kind, signature).map_err(|e| format!("encoding: {e}"))?;
    key.verify(message, &signature).map_err(|e| e.to_string())
}

fn crypto_reject(v: &Vector) -> Result<Verdict, Unusable> {
    let alg = text(&v.input, "alg")?;
    if SignatureAlgorithm::parse(alg).is_none() {
        return Ok(Err(format!("alg {alg}")));
    }
    Ok(verify_bytes(
        key_type(alg)?,
        &bytes(&v.input, "public_key")?,
        &bytes(&v.input, "message")?,
        &bytes(&v.input, "signature")?,
    ))
}

/// Reject vectors are texts of received signed objects, accept vectors show the
/// canonical form of any JSON.
pub fn jcs(v: &Vector) -> Result<Outcome, Unusable> {
    let input = match text(&v.input, "json") {
        Ok(json) => json.as_bytes().to_vec(),
        Err(_) => bytes(&v.input, "json_hex")?,
    };
    if v.is_reject() {
        let read = SignedObject::parse(&input);
        return Ok(refused(read.map(|_| ()).map_err(|e| e.to_string())));
    }
    let mut out = Vec::new();
    // The accept vectors contain numbers, which signed objects may not.
    match canonicalize(&input) {
        Ok(got) => {
            differ(
                &mut out,
                "canonical_hex",
                &hex::encode(&got),
                text(&v.output, "canonical_hex")?,
            );
            differ(
                &mut out,
                "sha256",
                &hex::encode(Sha256::digest(&got)),
                text(&v.output, "sha256")?,
            );
        }
        Err(e) => out.push(e.to_string()),
    }
    Ok(reproduced(out))
}
