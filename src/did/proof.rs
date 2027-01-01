//! Key proof of possession (`06-did-sage.md` §4):
//! `SHA-256("SAGE-PoP:" || DID || ":" || hex(key_data))` signed with the
//! key itself. Ed25519 signs the digest as its message; secp256k1 signs the
//! digest directly with RFC 6979 (low-S, `r || s || v`) and not the Keccak
//! convention used elsewhere.

use crate::crypto::{secp256k1, KeyPair, KeyType, PublicKey, Signature, Verifier as _};
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

/// The challenge string.
pub fn pop_challenge(did: &str, key_data: &[u8]) -> String {
    format!("SAGE-PoP:{did}:{}", hex::encode(key_data))
}

/// Sign the proof for `key_pair` (its public key bytes are `key_data`).
pub fn generate_key_pop(did: &str, key_pair: &KeyPair) -> Result<Vec<u8>> {
    let key_data = key_pair.public_key_bytes();
    let digest: [u8; 32] = Sha256::digest(pop_challenge(did, &key_data).as_bytes()).into();
    match key_pair.key_type() {
        KeyType::Ed25519 => {
            use ed25519_dalek::{Signer, SigningKey};
            let seed: [u8; 32] = key_pair.private_key_bytes().as_slice().try_into().unwrap();
            Ok(SigningKey::from_bytes(&seed)
                .sign(&digest)
                .to_bytes()
                .to_vec())
        }
        KeyType::Secp256k1 => {
            let sk = k256::ecdsa::SigningKey::from_slice(&key_pair.private_key_bytes())
                .map_err(|e| Error::CryptoError(format!("invalid secp256k1 key: {e}")))?;
            let (sig, recid) = sk.sign_prehash_recoverable(&digest);
            let low = sig.normalize_s();
            let recid = if low != sig {
                k256::ecdsa::RecoveryId::from_byte(recid.to_byte() ^ 1).unwrap()
            } else {
                recid
            };
            let sig = low;
            let mut out = sig.to_bytes().to_vec();
            out.push(recid.to_byte());
            Ok(out)
        }
        KeyType::P256 => Err(Error::Unsupported(
            "P-256 keys are not registered on chain".into(),
        )),
    }
}

/// Verify a proof of possession for `key_data` of `key_type` under `did`. Both
/// are taken exactly as stored in the registry. Key and proof have the
/// encodings of [`PublicKey::from_bytes`] and [`Signature::from_bytes`].
pub fn verify_key_pop(did: &str, key_type: KeyType, key_data: &[u8], proof: &[u8]) -> Result<()> {
    if key_type == KeyType::P256 {
        return Err(Error::Unsupported(
            "key type has no proof of possession".into(),
        ));
    }
    let public = PublicKey::from_bytes(key_type, key_data)?;
    let proof = Signature::from_bytes(key_type, proof)
        .map_err(|e| Error::Verification(format!("proof of possession: {e}")))?;
    let digest: [u8; 32] = Sha256::digest(pop_challenge(did, key_data).as_bytes()).into();
    let verified = match (&public, &proof) {
        // The digest is signed directly, without Keccak.
        (PublicKey::Secp256k1(key), Signature::Secp256k1(signature)) => {
            secp256k1::verify_digest(key, &digest, signature).is_ok()
        }
        _ => public.verify(&digest, &proof).is_ok(),
    };
    if verified {
        Ok(())
    } else {
        Err(Error::Verification("proof of possession failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Signer as _;

    #[test]
    fn rejects_unsupported_keys_and_malformed_proofs() {
        let did = "did:sage:ethereum:0xabc";
        let p256 = KeyPair::from_private_key_bytes(KeyType::P256, &[1u8; 32]).unwrap();
        assert!(matches!(
            generate_key_pop(did, &p256),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            verify_key_pop(did, KeyType::P256, &p256.public_key_bytes(), &[]),
            Err(Error::Unsupported(_))
        ));
        for kind in [KeyType::Ed25519, KeyType::Secp256k1] {
            let key = KeyPair::from_private_key_bytes(kind, &[1u8; 32]).unwrap();
            let public = key.public_key_bytes();
            for length in [0, 1, 63, 66] {
                assert!(verify_key_pop(did, kind, &public, &[0u8; 66][..length]).is_err());
            }
            assert!(verify_key_pop(did, kind, &public, &[0u8; 64]).is_err());
            assert!(verify_key_pop(did, kind, &[], &[0u8; 64]).is_err());
        }
    }

    #[test]
    fn a_proof_has_one_encoding() {
        let did = "did:sage:ethereum:0xabc";
        let key = KeyPair::from_private_key_bytes(KeyType::Secp256k1, &[1u8; 32]).unwrap();
        let proof = generate_key_pop(did, &key).unwrap();
        let public = key.public_key_bytes();
        let verify = |proof: &[u8]| verify_key_pop(did, KeyType::Secp256k1, &public, proof);
        verify(&proof).unwrap();

        let (r, s, v) = (&proof[..32], &proof[32..64], proof[64]);
        let high = -*k256::ecdsa::Signature::from_slice(&proof[..64])
            .unwrap()
            .s();
        for (name, proof) in [
            ("64 bytes", proof[..64].to_vec()),
            ("other v", [r, s, &[v ^ 1]].concat()),
            ("v + 27", [r, s, &[v + 27]].concat()),
            ("high s", [r, &high.to_bytes(), &[v ^ 1]].concat()),
        ] {
            assert!(
                matches!(verify(&proof), Err(Error::Verification(_))),
                "{name}"
            );
        }

        // A signature over the challenge is not a proof.
        let signature = key.sign(pop_challenge(did, &public).as_bytes()).unwrap();
        assert!(verify(&signature.to_bytes()).is_err());
    }

    #[test]
    fn the_challenge_covers_the_key_as_stored() {
        let did = "did:sage:ethereum:0xabc";
        let key = k256::ecdsa::SigningKey::from_slice(&[1u8; 32]).unwrap();
        let full = key.verifying_key().to_sec1_point(false);
        let compressed = key.verifying_key().to_sec1_point(true);
        let forms = [
            compressed.as_bytes(),
            &full.as_bytes()[1..],
            full.as_bytes(),
        ];
        for stored in forms {
            let digest = Sha256::digest(pop_challenge(did, stored));
            let (signature, v) = key.sign_prehash_recoverable(&digest);
            let proof = [&signature.to_bytes()[..], &[v.to_byte()]].concat();
            for key_data in forms {
                let verdict = verify_key_pop(did, KeyType::Secp256k1, key_data, &proof);
                assert_eq!(verdict.is_ok(), key_data == stored);
            }
        }
    }

    #[test]
    fn roundtrip_and_binding() {
        let did = "did:sage:ethereum:0xabc";
        for kt in [KeyType::Ed25519, KeyType::Secp256k1] {
            let kp = KeyPair::generate(kt).unwrap();
            let proof = generate_key_pop(did, &kp).unwrap();
            verify_key_pop(did, kt, &kp.public_key_bytes(), &proof).unwrap();
            assert!(verify_key_pop(
                "did:sage:ethereum:0xdef",
                kt,
                &kp.public_key_bytes(),
                &proof
            )
            .is_err());
            let other = KeyPair::generate(kt).unwrap();
            assert!(verify_key_pop(did, kt, &other.public_key_bytes(), &proof).is_err());
        }
        assert_eq!(pop_challenge("did:x", &[0xab]), "SAGE-PoP:did:x:ab");
    }
}
