//! Secp256k1 (ECDSA) signature implementation

use crate::error::{Error, Result};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, SigningKey, VerifyingKey};
use k256::elliptic_curve::Generate;

/// Generate a new Secp256k1 signing key
pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate()
}

/// Create signing key from bytes
pub fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey> {
    if bytes.len() != 32 {
        return Err(Error::InvalidKeyFormat(
            "Secp256k1 private key must be 32 bytes".to_string(),
        ));
    }
    SigningKey::from_slice(bytes)
        .map_err(|e| Error::InvalidKeyFormat(format!("Invalid Secp256k1 private key: {e}")))
}

/// Create verifying key from 33-byte compressed SEC1, 64-byte `X || Y` or
/// 65-byte uncompressed SEC1 (sage-spec 01 §1)
pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey> {
    decode_key(bytes).map_err(|reason| Error::InvalidKeyFormat(reason.into()))
}

/// Create a signature from `r || s || v` (65 bytes) with low-S and `v` 0 or 1,
/// the only encoding of sage-spec 01 §2. The result holds `r` and `s`.
pub fn signature_from_bytes(bytes: &[u8]) -> Result<EcdsaSignature> {
    decode_signature(bytes)
        .map(|(signature, _)| signature)
        .map_err(|reason| Error::InvalidKeyFormat(reason.into()))
}

pub(crate) fn decode_key(bytes: &[u8]) -> std::result::Result<VerifyingKey, &'static str> {
    let invalid = |_| "Secp256k1 public key is not a point on the curve";
    match (bytes.len(), bytes.first()) {
        (33, Some(2 | 3)) | (65, Some(4)) => VerifyingKey::from_sec1_bytes(bytes).map_err(invalid),
        (64, _) => VerifyingKey::from_sec1_bytes(&[&[4], bytes].concat()).map_err(invalid),
        _ => Err("Secp256k1 public key must be 33-byte compressed SEC1, 64-byte X || Y or 65-byte uncompressed SEC1"),
    }
}

pub(crate) fn decode_signature(
    bytes: &[u8],
) -> std::result::Result<(EcdsaSignature, RecoveryId), &'static str> {
    let bytes: &[u8; 65] = bytes
        .try_into()
        .map_err(|_| "Secp256k1 signature must be 65 bytes")?;
    let signature = EcdsaSignature::from_slice(&bytes[..64])
        .map_err(|_| "Secp256k1 signature r or s is out of range")?;
    if signature.normalize_s() != signature {
        return Err("Secp256k1 signature s is not low");
    }
    let recovery_id = match bytes[64] {
        0 => RecoveryId::new(false, false),
        1 => RecoveryId::new(true, false),
        _ => return Err("Secp256k1 recovery id must be 0 or 1"),
    };
    Ok((signature, recovery_id))
}

/// Checks `r || s || v` over a 32-byte digest: the key recovered with `v` must
/// be `key` (uncompressed SEC1). That is the ECDSA equation, and `v` with it.
pub(crate) fn verify_digest(
    key: &[u8; 65],
    digest: &[u8; 32],
    signature: &[u8; 65],
) -> std::result::Result<(), &'static str> {
    let (signature, recovery_id) = decode_signature(signature)?;
    match VerifyingKey::recover_from_prehash(digest, &signature, recovery_id) {
        Ok(recovered) if recovered.to_sec1_point(false).as_bytes() == key => Ok(()),
        _ => Err("Secp256k1 signature verification failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::signature::Signer;

    #[test]
    fn test_key_generation() {
        let signing_key = generate_signing_key();
        let verifying_key = signing_key.verifying_key();

        assert_eq!(signing_key.to_bytes().len(), 32);
        // compressed SEC1 point
        assert_eq!(verifying_key.to_sec1_bytes().len(), 33);
        assert_eq!(verifying_key.to_sec1_point(false).as_bytes().len(), 65);
    }

    #[test]
    fn test_key_serialization() {
        let signing_key = generate_signing_key();
        let bytes = signing_key.to_bytes();

        let restored_key = signing_key_from_bytes(&bytes).unwrap();
        assert_eq!(signing_key.to_bytes(), restored_key.to_bytes());
    }

    #[test]
    fn test_verifying_key_from_bytes() {
        let signing_key = generate_signing_key();
        let verifying_key = signing_key.verifying_key();
        let bytes = verifying_key.to_sec1_bytes();

        let restored_key = verifying_key_from_bytes(&bytes).unwrap();
        assert_eq!(verifying_key.to_sec1_bytes(), restored_key.to_sec1_bytes());
    }

    #[test]
    fn test_signature_roundtrip() {
        let signing_key = generate_signing_key();
        let (signature, recovery_id) = signing_key.sign_prehash_recoverable(&[7; 32]);
        let mut bytes = signature.to_bytes().to_vec();
        assert!(signature_from_bytes(&bytes).is_err());
        bytes.push(recovery_id.to_byte());

        assert_eq!(signature_from_bytes(&bytes).unwrap(), signature);
    }

    #[test]
    fn test_invalid_private_key() {
        let invalid_bytes = [0u8; 16]; // Wrong length
        let result = signing_key_from_bytes(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_public_key() {
        let invalid_bytes = [0u8; 20]; // Wrong length
        let result = verifying_key_from_bytes(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_signature() {
        for length in [0, 10, 50, 64, 65, 66] {
            assert!(signature_from_bytes(&vec![0u8; length]).is_err());
        }
    }

    #[test]
    fn a_digest_is_verified_with_the_whole_key() {
        let key = signing_key_from_bytes(&[7; 32]).unwrap();
        let digest = [9; 32];
        let (signature, recovery_id) = key.sign_prehash_recoverable(&digest);
        let mut bytes = [0; 65];
        bytes[..64].copy_from_slice(&signature.to_bytes());
        bytes[64] = recovery_id.to_byte();

        let sec1 = |key: &SigningKey| -> [u8; 65] {
            let point = key.verifying_key().to_sec1_point(false);
            point.as_bytes().try_into().unwrap()
        };
        let (own, negated) = (sec1(&key), sec1(&negate(&key)));
        // The two keys differ in Y only.
        assert_eq!(own[..33], negated[..33]);
        assert_ne!(own[33..], negated[33..]);
        assert!(verify_digest(&own, &digest, &bytes).is_ok());
        assert!(verify_digest(&negated, &digest, &bytes).is_err());
        bytes[64] ^= 1;
        assert!(verify_digest(&own, &digest, &bytes).is_err());
        assert!(verify_digest(&negated, &digest, &bytes).is_err());
    }

    fn negate(key: &SigningKey) -> SigningKey {
        SigningKey::from(-*key.as_nonzero_scalar())
    }

    #[test]
    fn test_sign_and_verify() {
        use k256::ecdsa::signature::Verifier;

        let signing_key = generate_signing_key();
        let verifying_key = signing_key.verifying_key();
        let message = b"Test message";

        let signature: EcdsaSignature = signing_key.sign(message);
        assert!(verifying_key.verify(message, &signature).is_ok());
    }

    #[test]
    fn test_verify_fails_wrong_message() {
        use k256::ecdsa::signature::Verifier;

        let signing_key = generate_signing_key();
        let verifying_key = signing_key.verifying_key();
        let message = b"Test message";
        let wrong_message = b"Wrong message";

        let signature: EcdsaSignature = signing_key.sign(message);
        assert!(verifying_key.verify(wrong_message, &signature).is_err());
    }
}
