//! Ed25519 signature implementation

use crate::error::{Error, Result};
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    Scalar,
};
use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, Verifier, VerifyingKey};
use rand::{rngs::SysRng, TryRng};

/// Generate a new Ed25519 signing key
pub fn generate_signing_key() -> SigningKey {
    let mut rng = SysRng;
    let mut bytes = [0u8; 32];
    rng.try_fill_bytes(&mut bytes)
        .expect("OS randomness unavailable");
    SigningKey::from_bytes(&bytes)
}

/// Create signing key from bytes
pub fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey> {
    if bytes.len() != 32 {
        return Err(Error::InvalidKeyFormat(
            "Ed25519 private key must be 32 bytes".to_string(),
        ));
    }

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(bytes);
    Ok(SigningKey::from_bytes(&key_bytes))
}

/// Create verifying key from bytes: the canonical encoding of a point that is
/// not of small order (sage-spec 01 §2).
pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey> {
    decode_key(bytes).map_err(|reason| Error::InvalidKeyFormat(reason.into()))
}

/// Create signature from bytes: `R || S` with a canonical `R` and `S < L`
/// (sage-spec 01 §2).
pub fn signature_from_bytes(bytes: &[u8]) -> Result<Ed25519Signature> {
    decode_signature(bytes).map_err(|reason| Error::InvalidKeyFormat(reason.into()))
}

/// Reads the encoding of RFC 8032 §5.1.3. `decompress` alone also takes
/// `y >= p` and `x = 0` with the sign bit set.
fn decode_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let encoded = CompressedEdwardsY(*bytes);
    encoded
        .decompress()
        .filter(|point| point.compress() == encoded)
}

pub(crate) fn decode_key(bytes: &[u8]) -> std::result::Result<VerifyingKey, &'static str> {
    let bytes: &[u8; 32] = bytes
        .try_into()
        .map_err(|_| "Ed25519 public key must be 32 bytes")?;
    let point = decode_point(bytes).ok_or("Ed25519 public key is not a canonical point")?;
    if point.is_small_order() {
        return Err("Ed25519 public key is of small order");
    }
    Ok(VerifyingKey::from(point))
}

pub(crate) fn decode_signature(
    bytes: &[u8],
) -> std::result::Result<Ed25519Signature, &'static str> {
    let bytes: &[u8; 64] = bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes")?;
    let signature = Ed25519Signature::from_bytes(bytes);
    decode_point(signature.r_bytes()).ok_or("Ed25519 signature R is not a canonical point")?;
    if Scalar::from_canonical_bytes(*signature.s_bytes())
        .is_none()
        .into()
    {
        return Err("Ed25519 signature S is not reduced");
    }
    Ok(signature)
}

/// Checks `[S]B = R + [k]A`, the cofactorless equation. It computes `R` and
/// compares the encodings, so `R` must be canonical; `S` must be reduced.
pub(crate) fn verify(
    key: &[u8; 32],
    message: &[u8],
    signature: &Ed25519Signature,
) -> std::result::Result<(), &'static str> {
    decode_key(key)?
        .verify(message, signature)
        .map_err(|_| "Ed25519 signature verification failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn test_key_generation() {
        let signing_key = generate_signing_key();
        let verifying_key = signing_key.verifying_key();

        assert_eq!(signing_key.to_bytes().len(), 32);
        assert_eq!(verifying_key.to_bytes().len(), 32);
    }

    #[test]
    fn test_key_serialization() {
        let signing_key = generate_signing_key();
        let bytes = signing_key.to_bytes();

        let restored_key = signing_key_from_bytes(&bytes).unwrap();
        assert_eq!(signing_key.to_bytes(), restored_key.to_bytes());
    }

    #[test]
    fn test_signature_roundtrip() {
        let signing_key = generate_signing_key();
        let message = b"Test message";

        let signature = signing_key.sign(message);
        let sig_bytes = signature.to_bytes();

        let restored_sig = signature_from_bytes(&sig_bytes).unwrap();
        assert_eq!(signature.to_bytes(), restored_sig.to_bytes());
    }
}
