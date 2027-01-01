//! The eligible keys of a registry record (sage-spec `06-did-sage.md` §3.1):
//! the ones that an agent card lists and that may sign it (`07-a2a.md` §1 and
//! §3).

use super::{verify_key_pop, KeyEntry, Record};
use crate::crypto::{KeyType, PublicKey};

/// A listed key that decodes and, for a signing key, has a valid proof of
/// possession.
pub(crate) struct EligibleKey {
    /// The place in the whole of `keys[]`, counted from 1. Registering and
    /// revoking keys moves it, so it is not a name of the key.
    pub position: usize,
    /// The registry's code of the type.
    pub code: u8,
    /// The key in the encoding of `01-cryptography.md` §1, which can differ
    /// from the stored one.
    pub bytes: Vec<u8>,
}

/// The eligible keys of `record`, in the order of the registry. The KEM key is
/// [`Agent::kem_key`](super::Agent::kem_key), not one from this list.
pub(crate) fn eligible_keys(record: &Record) -> Vec<EligibleKey> {
    let keys = record.keys.iter().enumerate();
    keys.filter_map(|(i, entry)| {
        let bytes = match signing_key(entry) {
            Some(key) if is_proven(record, entry, &key) => key.to_bytes(),
            None if entry.key_type == KeyEntry::X25519 && entry.key_data.len() == 32 => {
                entry.key_data.clone()
            }
            _ => return None,
        };
        Some(EligibleKey {
            position: i + 1,
            code: entry.key_type,
            bytes,
        })
    })
    .collect()
}

/// Whether `key` is an eligible signing key of `record`. Keys are compared
/// before a proof is checked: anyone can sign a card of any agent with a key of
/// their own, and that must cost little.
pub(crate) fn has_eligible_key(record: &Record, key: &PublicKey) -> bool {
    record
        .keys
        .iter()
        .any(|entry| signing_key(entry).as_ref() == Some(key) && is_proven(record, entry, key))
}

/// The key of an entry that can sign, if it decodes.
fn signing_key(entry: &KeyEntry) -> Option<PublicKey> {
    let key_type = match entry.key_type {
        KeyEntry::SECP256K1 => KeyType::Secp256k1,
        KeyEntry::ED25519 => KeyType::Ed25519,
        _ => return None,
    };
    PublicKey::from_bytes(key_type, &entry.key_data).ok()
}

fn is_proven(record: &Record, entry: &KeyEntry, key: &PublicKey) -> bool {
    verify_key_pop(
        &record.did,
        key.key_type(),
        &entry.key_data,
        &entry.signature,
    )
    .is_ok()
}
