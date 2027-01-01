//! Signature types and traits
//!
//! Wire encodings (sage-spec `01-crypto.md`): Ed25519 64-byte `R || S`,
//! secp256k1 65-byte `r || s || v` (Keccak-256 digest, low-S), P-256 64-byte
//! `r || s` (SHA-256 digest, low-S). [`Signature::from_bytes`] accepts these
//! and no other.

use crate::crypto::{ed25519, p256, secp256k1, KeyType};
use crate::error::{Error, Result};
use base64::{engine::general_purpose, Engine as _};

/// Signature abstraction
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// Ed25519 signature
    Ed25519(ed25519_dalek::Signature),
    /// Secp256k1 signature: `r || s || v`
    Secp256k1([u8; 65]),
    /// P-256 signature: `r || s`
    P256([u8; 64]),
}

impl Signature {
    /// Encode signature to its wire bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Signature::Ed25519(sig) => sig.to_bytes().to_vec(),
            Signature::Secp256k1(sig) => sig.to_vec(),
            Signature::P256(sig) => sig.to_vec(),
        }
    }

    /// Encode signature to base64
    pub fn to_base64(&self) -> String {
        general_purpose::STANDARD.encode(self.to_bytes())
    }

    /// Get signature type name
    pub fn algorithm(&self) -> &'static str {
        match self {
            Signature::Ed25519(_) => "ed25519",
            Signature::Secp256k1(_) => "secp256k1",
            Signature::P256(_) => "p256",
        }
    }

    /// The `r || s` part of an ECDSA signature (64 bytes); the whole
    /// signature for Ed25519.
    pub fn rs_bytes(&self) -> Vec<u8> {
        match self {
            Signature::Secp256k1(sig) => sig[..64].to_vec(),
            other => other.to_bytes(),
        }
    }

    /// Parse a signature for the given key type. Each type has one encoding
    /// (sage-spec 01 §2), and no value is normalised:
    ///
    /// - Ed25519: 64 bytes `R || S`, `R` canonical and `S < L`;
    /// - secp256k1: 65 bytes `r || s || v`, `1 <= r, s < n`, `s <= n/2` and `v`
    ///   0 or 1;
    /// - P-256: 64 bytes `r || s`, `1 <= r, s < n` and `s <= n/2`.
    pub fn from_bytes(key_type: KeyType, bytes: &[u8]) -> Result<Self> {
        match key_type {
            KeyType::Ed25519 => ed25519::decode_signature(bytes).map(Signature::Ed25519),
            KeyType::Secp256k1 => secp256k1::decode_signature(bytes).map(|(rs, v)| {
                let mut out = [0u8; 65];
                out[..64].copy_from_slice(&rs.to_bytes());
                out[64] = v.to_byte();
                Signature::Secp256k1(out)
            }),
            KeyType::P256 => {
                p256::decode_signature(bytes).map(|rs| Signature::P256(rs.to_bytes().into()))
            }
        }
        .map_err(|reason| Error::InvalidInput(reason.into()))
    }
}

/// Trait for signing messages
pub trait Signer {
    /// Sign a message
    fn sign(&self, message: &[u8]) -> Result<Signature>;
}

/// Trait for verifying signatures
pub trait Verifier {
    /// Verify a signature
    fn verify(&self, message: &[u8], signature: &Signature) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeyPair, KeyType};

    #[test]
    fn test_ed25519_signature_to_bytes() {
        let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        let bytes = signature.to_bytes();
        assert_eq!(bytes.len(), 64); // Ed25519 signature is 64 bytes
    }

    #[test]
    fn test_secp256k1_signature_to_bytes() {
        let keypair = KeyPair::generate(KeyType::Secp256k1).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        let bytes = signature.to_bytes();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn test_p256_signature_to_bytes() {
        let keypair = KeyPair::generate(KeyType::P256).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        let bytes = signature.to_bytes();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn test_signature_to_base64() {
        let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        let base64 = signature.to_base64();
        assert!(!base64.is_empty());

        // Verify it's valid base64
        let decoded = general_purpose::STANDARD.decode(&base64).unwrap();
        assert_eq!(decoded, signature.to_bytes());
    }

    /// The group order minus `s`, for a 32-byte big-endian `s`.
    fn negate(order: &str, s: &[u8]) -> Vec<u8> {
        let order = hex::decode(order).unwrap();
        let mut borrow = 0i16;
        let mut out: Vec<u8> = (0..32)
            .rev()
            .map(|i| {
                let digit = i16::from(order[i]) - i16::from(s[i]) - borrow;
                borrow = i16::from(digit < 0);
                digit.rem_euclid(256) as u8
            })
            .collect();
        out.reverse();
        out
    }

    const SECP256K1_ORDER: &str =
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

    fn refused(key_type: KeyType, name: &str, bytes: &[u8]) {
        let parsed = Signature::from_bytes(key_type, bytes);
        assert!(
            matches!(parsed, Err(Error::InvalidInput(_))),
            "{key_type:?} {name}: {parsed:?}"
        );
    }

    #[test]
    fn from_bytes_accepts_one_secp256k1_encoding() {
        let key = KeyPair::from_private_key_bytes(KeyType::Secp256k1, &[7; 32]).unwrap();
        let bytes = key.sign(b"message").unwrap().to_bytes();
        let parsed = Signature::from_bytes(KeyType::Secp256k1, &bytes).unwrap();
        assert_eq!(parsed.to_bytes(), bytes);

        let (r, s, v) = (&bytes[..32], &bytes[32..64], bytes[64]);
        let order = hex::decode(SECP256K1_ORDER).unwrap();
        let high = negate(SECP256K1_ORDER, s);
        let der = ::k256::ecdsa::Signature::from_slice(&bytes[..64])
            .unwrap()
            .to_der();
        for (name, bytes) in [
            ("empty", vec![]),
            ("64 bytes", bytes[..64].to_vec()),
            ("66 bytes", [&bytes[..], &[0]].concat()),
            ("DER", der.as_bytes().to_vec()),
            ("high s", [r, &high, &[v ^ 1]].concat()),
            ("v = 2", [r, s, &[2]].concat()),
            ("v = 3", [r, s, &[3]].concat()),
            ("v = 27", [r, s, &[v + 27]].concat()),
            ("r = 0", [&[0; 32][..], s, &[v]].concat()),
            ("s = 0", [r, &[0; 32], &[v]].concat()),
            ("r = n", [&order[..], s, &[v]].concat()),
            ("s = n", [r, &order, &[v]].concat()),
        ] {
            refused(KeyType::Secp256k1, name, &bytes);
        }
    }

    #[test]
    fn from_bytes_accepts_one_p256_encoding() {
        let key = KeyPair::from_private_key_bytes(KeyType::P256, &[7; 32]).unwrap();
        let bytes = key.sign(b"message").unwrap().to_bytes();
        let parsed = Signature::from_bytes(KeyType::P256, &bytes).unwrap();
        assert_eq!(parsed.to_bytes(), bytes);

        let (r, s) = bytes.split_at(32);
        let order = hex::decode(P256_ORDER).unwrap();
        let der = ::p256::ecdsa::Signature::from_slice(&bytes)
            .unwrap()
            .to_der();
        for (name, bytes) in [
            ("empty", vec![]),
            ("63 bytes", bytes[..63].to_vec()),
            ("65 bytes", [&bytes[..], &[0]].concat()),
            ("DER", der.as_bytes().to_vec()),
            ("high s", [r, &negate(P256_ORDER, s)].concat()),
            ("r = 0", [&[0; 32], s].concat()),
            ("s = 0", [r, &[0; 32]].concat()),
            ("r = n", [&order, s].concat()),
            ("s = n", [r, &order].concat()),
        ] {
            refused(KeyType::P256, name, &bytes);
        }
    }

    #[test]
    fn from_bytes_accepts_one_ed25519_encoding() {
        let key = KeyPair::from_private_key_bytes(KeyType::Ed25519, &[7; 32]).unwrap();
        let bytes = key.sign(b"message").unwrap().to_bytes();
        let parsed = Signature::from_bytes(KeyType::Ed25519, &bytes).unwrap();
        assert_eq!(parsed.to_bytes(), bytes);

        let (r, s) = bytes.split_at(32);
        // L = 2^252 + 27742317777372353535851937790883648493, little-endian
        let order = hex::decode("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .unwrap();
        let mut carry = 0u16;
        let unreduced: Vec<u8> = s
            .iter()
            .zip(&order)
            .map(|(a, b)| {
                let sum = u16::from(*a) + u16::from(*b) + carry;
                carry = sum >> 8;
                sum as u8
            })
            .collect();
        // y = 1 written as p + 1, and y = 1 with the sign of x = 0 set
        let mut y_above_p = [0xff; 32];
        (y_above_p[0], y_above_p[31]) = (0xee, 0x7f);
        let mut negative_zero = [0; 32];
        (negative_zero[0], negative_zero[31]) = (1, 0x80);
        // y = 2 is not on the curve
        let mut off_curve = [0; 32];
        off_curve[0] = 2;
        for (name, bytes) in [
            ("empty", vec![]),
            ("63 bytes", bytes[..63].to_vec()),
            ("65 bytes", [&bytes[..], &[0]].concat()),
            ("S + L", [r, &unreduced].concat()),
            ("S = L", [r, &order].concat()),
            ("R with y >= p", [&y_above_p, s].concat()),
            ("R with x = -0", [&negative_zero, s].concat()),
            ("R off the curve", [&off_curve, s].concat()),
        ] {
            refused(KeyType::Ed25519, name, &bytes);
        }
    }

    #[test]
    fn test_ed25519_algorithm() {
        let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        assert_eq!(signature.algorithm(), "ed25519");
    }

    #[test]
    fn test_secp256k1_algorithm() {
        let keypair = KeyPair::generate(KeyType::Secp256k1).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        assert_eq!(signature.algorithm(), "secp256k1");
    }

    #[test]
    fn test_p256_algorithm() {
        let keypair = KeyPair::generate(KeyType::P256).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        assert_eq!(signature.algorithm(), "p256");
    }

    #[test]
    fn test_signature_clone() {
        let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        let cloned = signature.clone();
        assert_eq!(signature.to_bytes(), cloned.to_bytes());
        assert_eq!(signature.algorithm(), cloned.algorithm());
    }

    #[test]
    fn test_signature_debug() {
        let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
        let message = b"test message";
        let signature = keypair.sign(message).unwrap();

        let debug_str = format!("{signature:?}");
        assert!(debug_str.contains("Ed25519"));
    }
}
