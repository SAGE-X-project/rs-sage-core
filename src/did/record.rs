//! The registry record of an agent, and which of its keys may be used
//! (sage-spec `06-did-sage.md` §3, §3.1, §4).
//!
//! The crate reads no registry. The host implements [`RecordResolver`] and
//! gives the record as the registry returned it; [`evaluate`] decides what the
//! record can be used for.

use super::{verify_key_pop, Did};
use crate::clock::{self, Clock};
use crate::crypto::{KeyType, PublicKey};
use crate::error::Result;
use crate::rejection::{Reason, Rejection};
use serde::{de, Deserialize, Deserializer};
use std::time::Duration;

/// Longest `name`, in bytes.
const MAX_NAME: usize = 256;
/// Longest `description`, in bytes.
const MAX_DESCRIPTION: usize = 4 * 1024;
/// Longest `endpoint`, in bytes.
const MAX_ENDPOINT: usize = 2 * 1024;
/// Most entries of `keys`.
const MAX_KEYS: usize = 32;
/// Longest `capabilities`, in bytes of JSON.
const MAX_CAPABILITIES: usize = 16 * 1024;
/// Longest time that a record may be relied on after it was read.
pub(crate) const MAX_RESOLUTION_AGE: Duration = Duration::from_secs(300);

/// A registry record (`AgentMetadataV4`) as the registry returned it. Nothing
/// in it is verified.
///
/// As JSON it has exactly the members below, and none may be missing. The
/// byte strings are lower-case hex, and `key_type` has the name `type`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The DID exactly as stored: the proofs of possession are over this text.
    /// Do not put the DID here that was asked for.
    pub did: String,
    /// Name of the agent.
    pub name: String,
    /// Description of the agent.
    pub description: String,
    /// Where the agent receives messages.
    pub endpoint: String,
    /// The current keys, in the order of the registry.
    pub keys: Vec<KeyEntry>,
    /// Capabilities, a JSON object as text.
    pub capabilities: String,
    /// Chain address of the owner.
    pub owner: String,
    /// Whether the agent is active.
    pub is_active: bool,
    /// The dedicated field for the KEM key; empty when it is not set.
    #[serde(deserialize_with = "lower_hex")]
    pub public_kem_key: Vec<u8>,
    /// Creation time, in Unix seconds.
    pub created_at: i64,
    /// Time of the last change, in Unix seconds.
    pub updated_at: i64,
}

/// One entry of [`Record::keys`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    /// The registry's code of the type: [`KeyEntry::SECP256K1`],
    /// [`KeyEntry::ED25519`] or [`KeyEntry::X25519`]. An entry of another type
    /// is never used.
    #[serde(rename = "type")]
    pub key_type: u8,
    /// The public key exactly as stored.
    #[serde(deserialize_with = "lower_hex")]
    pub key_data: Vec<u8>,
    /// The proof of possession of a signing key.
    #[serde(deserialize_with = "lower_hex")]
    pub signature: Vec<u8>,
    /// A flag of the registry. It does not decide whether the key is used.
    pub verified: bool,
    /// Time of registration, in Unix seconds.
    pub created_at: i64,
}

// The C header has codes of its own.
/// cbindgen:ignore
impl KeyEntry {
    /// `key_type` of a secp256k1 key.
    pub const SECP256K1: u8 = 0;
    /// `key_type` of an Ed25519 key.
    pub const ED25519: u8 = 1;
    /// `key_type` of an X25519 key.
    pub const X25519: u8 = 2;
}

fn lower_hex<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error> {
    let text = String::deserialize(deserializer)?;
    hex::decode(&text)
        .ok()
        .filter(|bytes| hex::encode(bytes) == text)
        .ok_or_else(|| de::Error::custom("not lower-case hex"))
}

/// A record, and when it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRecord {
    /// The record.
    pub record: Record,
    /// When the registry was read, in Unix seconds, rounded down. A cache keeps
    /// the time of the read. It must come from the clock of the verifier.
    pub read_at: i64,
}

/// Reads the registry record of a DID. The host implements it.
///
/// An implementation looks up the canonical form ([`Did`] prints it) in the
/// one registry that is configured for the chain. It returns an error for an
/// unknown DID and when the registry cannot be read, never an older record
/// instead. It limits the time of a read itself.
///
/// With an error the message is refused with [`Reason::Resolution`]. The text of
/// the error is then part of [`Rejection::detail`], which is for the local log
/// and tells an unknown DID from a registry that is down. The peer sees neither.
pub trait RecordResolver: Send + Sync {
    /// Read the record of `did`.
    fn resolve(&self, did: &Did) -> Result<ResolvedRecord>;
}

/// An active agent and its keys. Only [`evaluate`] makes one.
#[derive(Debug, Clone)]
pub struct Agent {
    did: Did,
    signing_key: PublicKey,
    kem_key: Option<[u8; 32]>,
}

impl Agent {
    /// The DID of the agent.
    pub fn did(&self) -> &Did {
        &self.did
    }

    /// The one key that verifies signatures of this agent.
    pub fn signing_key(&self) -> &PublicKey {
        &self.signing_key
    }

    /// The X25519 key for HPKE. An agent without one can still sign.
    pub fn kem_key(&self) -> Option<&[u8; 32]> {
        self.kem_key.as_ref()
    }
}

/// Decide what the record that was resolved for `wanted` can be used for.
/// `read_at` is when the registry was read, in Unix seconds, and `now` the
/// current time since the Unix epoch, as a [`Clock`] gives it.
///
/// It refuses, in this order: a record of another DID, an inactive agent, a
/// record over the size limits, a record that was read more than 300 seconds
/// ago (fractions count) or in the future, and a record without a signing key.
///
/// The signing key is the first secp256k1 entry with a valid proof of
/// possession, else the first such Ed25519 entry. An entry without a valid
/// proof is skipped. If an entry that is examined does not decode, the whole
/// record is refused.
pub fn evaluate(
    wanted: &Did,
    record: &Record,
    read_at: i64,
    now: Duration,
) -> std::result::Result<Agent, Rejection> {
    evaluate_within(wanted, record, read_at, now, MAX_RESOLUTION_AGE)
}

/// [`evaluate`] with a lower limit on the age of the record.
pub(crate) fn evaluate_within(
    wanted: &Did,
    record: &Record,
    read_at: i64,
    now: Duration,
    max_age: Duration,
) -> std::result::Result<Agent, Rejection> {
    let did = Did::parse(&record.did)
        .ok()
        .filter(|did| did == wanted)
        .ok_or_else(|| Rejection::new(Reason::Resolution, "the record is not of this DID"))?;
    if !record.is_active {
        return Err(Rejection::new(Reason::Inactive, "the agent is not active"));
    }
    check_limits(record)?;
    // `None` is a record of the future, or one from before 1970.
    let age = u64::try_from(read_at)
        .ok()
        .and_then(|read_at| now.checked_sub(Duration::from_secs(read_at)));
    if age.is_none_or(|age| age > max_age) {
        return Err(Rejection::new(
            Reason::ResolutionStale,
            "the record was read too long ago or in the future",
        ));
    }
    Ok(Agent {
        did,
        signing_key: signing_key(record)?,
        kem_key: kem_key(record),
    })
}

/// Read the record of `did` and evaluate it. The time is read afterwards,
/// because the read takes time itself.
pub(crate) fn resolve_agent(
    resolver: &dyn RecordResolver,
    did: &Did,
    clock: &dyn Clock,
    max_age: Duration,
) -> std::result::Result<(Agent, Record), Rejection> {
    let ResolvedRecord { record, read_at } = resolver.resolve(did).map_err(|e| {
        let detail = format!("the resolver gave no record: {e}");
        Rejection::new(Reason::Resolution, detail)
    })?;
    let agent = evaluate_within(did, &record, read_at, clock::read(clock)?, max_age)?;
    Ok((agent, record))
}

fn check_limits(record: &Record) -> std::result::Result<(), Rejection> {
    let within = record.name.len() <= MAX_NAME
        && record.description.len() <= MAX_DESCRIPTION
        && record.endpoint.len() <= MAX_ENDPOINT
        && record.keys.len() <= MAX_KEYS
        && record.capabilities.len() <= MAX_CAPABILITIES;
    if within {
        Ok(())
    } else {
        Err(Rejection::new(
            Reason::Resolution,
            "a member of the record is over its limit",
        ))
    }
}

fn signing_key(record: &Record) -> std::result::Result<PublicKey, Rejection> {
    for (code, key_type) in [
        (KeyEntry::SECP256K1, KeyType::Secp256k1),
        (KeyEntry::ED25519, KeyType::Ed25519),
    ] {
        for entry in record.keys.iter().filter(|entry| entry.key_type == code) {
            let key = PublicKey::from_bytes(key_type, &entry.key_data).map_err(|_| {
                Rejection::new(Reason::Resolution, "a key of the record does not decode")
            })?;
            if verify_key_pop(&record.did, key_type, &entry.key_data, &entry.signature).is_ok() {
                return Ok(key);
            }
        }
    }
    Err(Rejection::new(
        Reason::KeyNotEligible,
        "no signing key has a valid proof of possession",
    ))
}

/// The dedicated field when `keys` lists it, and the first listed X25519 key
/// when the field is empty. A field that is not listed gives no key: the owner
/// may have revoked it.
fn kem_key(record: &Record) -> Option<[u8; 32]> {
    let field = &record.public_kem_key;
    record
        .keys
        .iter()
        .filter(|entry| entry.key_type == KeyEntry::X25519)
        .find(|entry| field.is_empty() || entry.key_data == *field)
        .and_then(|entry| entry.key_data.as_slice().try_into().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;
    use crate::did::generate_key_pop;

    const DID: &str = "did:sage:ethereum:0xabc";
    const NOW: i64 = 1_788_609_600;

    fn at(seconds: i64) -> Duration {
        Duration::from_secs(seconds.try_into().unwrap())
    }

    fn key(key_type: KeyType, seed: u8) -> KeyPair {
        KeyPair::from_private_key_bytes(key_type, &[seed; 32]).unwrap()
    }

    fn entry(key: &KeyPair) -> KeyEntry {
        KeyEntry {
            key_type: match key.key_type() {
                KeyType::Ed25519 => KeyEntry::ED25519,
                _ => KeyEntry::SECP256K1,
            },
            key_data: key.public_key_bytes(),
            signature: generate_key_pop(DID, key).unwrap(),
            ..KeyEntry::default()
        }
    }

    fn x25519(byte: u8, length: usize) -> KeyEntry {
        KeyEntry {
            key_type: KeyEntry::X25519,
            key_data: vec![byte; length],
            ..KeyEntry::default()
        }
    }

    fn record(keys: Vec<KeyEntry>) -> Record {
        Record {
            did: DID.into(),
            is_active: true,
            keys,
            ..Record::default()
        }
    }

    fn check(record: &Record) -> std::result::Result<Agent, Reason> {
        evaluate(&Did::parse(DID).unwrap(), record, NOW, at(NOW)).map_err(|e| e.reason())
    }

    #[test]
    fn the_first_proven_secp256k1_key_signs_and_else_an_ed25519_key() {
        let (ed, other_ed) = (key(KeyType::Ed25519, 1), key(KeyType::Ed25519, 2));
        let (k1, other_k1) = (key(KeyType::Secp256k1, 1), key(KeyType::Secp256k1, 2));
        let unproven = |key| KeyEntry {
            signature: vec![0; 65],
            verified: true,
            ..entry(key)
        };
        let unknown = KeyEntry {
            key_type: 3,
            ..entry(&other_k1)
        };
        for (keys, want) in [
            (vec![entry(&ed), entry(&k1), entry(&other_k1)], Ok(&k1)),
            (
                vec![unproven(&k1), entry(&ed), entry(&other_k1)],
                Ok(&other_k1),
            ),
            (vec![unproven(&k1), entry(&ed), entry(&other_ed)], Ok(&ed)),
            (vec![x25519(1, 32), unknown, entry(&ed)], Ok(&ed)),
            (
                vec![unproven(&k1), unproven(&ed)],
                Err(Reason::KeyNotEligible),
            ),
            (vec![x25519(1, 32)], Err(Reason::KeyNotEligible)),
            (vec![], Err(Reason::KeyNotEligible)),
        ] {
            let agent = check(&record(keys));
            assert_eq!(
                agent
                    .as_ref()
                    .map(Agent::signing_key)
                    .map_err(|reason| *reason),
                want.map(KeyPair::public_key)
            );
        }
    }

    #[test]
    fn a_key_that_does_not_decode_fails_the_record_when_it_is_reached() {
        let (ed, k1) = (key(KeyType::Ed25519, 1), key(KeyType::Secp256k1, 1));
        let broken = |key| KeyEntry {
            key_data: vec![4; 40],
            ..entry(key)
        };
        for keys in [
            vec![broken(&k1), entry(&k1)],
            vec![entry(&ed), broken(&k1)],
            vec![broken(&ed), entry(&ed)],
        ] {
            assert_eq!(check(&record(keys)).unwrap_err(), Reason::Resolution);
        }
        for keys in [
            vec![entry(&k1), broken(&k1)],
            vec![broken(&ed), entry(&k1)],
            vec![x25519(1, 31), entry(&k1)],
        ] {
            let agent = check(&record(keys)).unwrap();
            assert_eq!(agent.signing_key(), k1.public_key());
        }
    }

    #[test]
    fn a_secp256k1_key_may_be_stored_in_three_forms() {
        let signer = k256::ecdsa::SigningKey::from_slice(&[1; 32]).unwrap();
        let full = signer.verifying_key().to_sec1_point(false);
        let compressed = signer.verifying_key().to_sec1_point(true);
        for stored in [
            compressed.as_bytes(),
            &full.as_bytes()[1..],
            full.as_bytes(),
        ] {
            use sha2::{Digest, Sha256};
            let challenge = Sha256::digest(crate::did::pop_challenge(DID, stored));
            let (proof, v) = signer.sign_prehash_recoverable(&challenge);
            let agent = check(&record(vec![KeyEntry {
                key_data: stored.to_vec(),
                signature: [&proof.to_bytes()[..], &[v.to_byte()]].concat(),
                ..KeyEntry::default()
            }]))
            .unwrap();
            assert_eq!(agent.signing_key().to_bytes(), full.as_bytes());
        }
    }

    #[test]
    fn the_record_is_of_the_did_and_the_proof_is_over_its_text() {
        let k1 = key(KeyType::Secp256k1, 1);
        // Stored with an alias; the proof is over the stored text.
        let alias = "did:sage:eth:0xabc";
        let stored = Record {
            did: alias.into(),
            ..record(vec![KeyEntry {
                signature: generate_key_pop(alias, &k1).unwrap(),
                ..entry(&k1)
            }])
        };
        let agent = check(&stored).unwrap();
        assert_eq!(agent.did().to_string(), DID);
        let canonical = Record {
            did: DID.into(),
            ..stored.clone()
        };
        assert_eq!(check(&canonical).unwrap_err(), Reason::KeyNotEligible);

        for did in ["did:sage:ethereum:0xabd", "did:sage:solana:0xabc", "x", ""] {
            let other = Record {
                did: did.into(),
                ..stored.clone()
            };
            assert_eq!(check(&other).unwrap_err(), Reason::Resolution, "{did}");
        }
    }

    #[test]
    fn an_inactive_agent_has_no_keys() {
        let inactive = Record {
            is_active: false,
            ..record(vec![entry(&key(KeyType::Ed25519, 1))])
        };
        assert_eq!(check(&inactive).unwrap_err(), Reason::Inactive);
        // Also in a record that was read long ago.
        let old = evaluate(&Did::parse(DID).unwrap(), &inactive, 0, at(NOW));
        assert_eq!(old.unwrap_err().reason(), Reason::Inactive);
    }

    #[test]
    fn the_members_of_a_record_have_limits() {
        let base = record(vec![entry(&key(KeyType::Ed25519, 1))]);
        let text = |size| "a".repeat(size);
        let sized = |extra: usize| {
            [
                Record {
                    name: text(256 + extra),
                    ..base.clone()
                },
                Record {
                    description: text(4096 + extra),
                    ..base.clone()
                },
                Record {
                    endpoint: text(2048 + extra),
                    ..base.clone()
                },
                Record {
                    capabilities: text(16384 + extra),
                    ..base.clone()
                },
                Record {
                    keys: [&base.keys[..], &vec![x25519(1, 32); 31 + extra]].concat(),
                    ..base.clone()
                },
            ]
        };
        for (i, record) in sized(0).iter().enumerate() {
            assert!(check(record).is_ok(), "{i}");
        }
        for (i, record) in sized(1).iter().enumerate() {
            assert_eq!(check(record).unwrap_err(), Reason::Resolution, "{i}");
        }
    }

    #[test]
    fn a_record_is_relied_on_for_300_seconds() {
        let record = record(vec![entry(&key(KeyType::Ed25519, 1))]);
        let did = Did::parse(DID).unwrap();
        for (read_at, accepted) in [
            (NOW, true),
            (NOW - 300, true),
            (NOW - 301, false),
            (NOW + 1, false),
            (-1, false),
            (i64::MIN, false),
            (i64::MAX, false),
        ] {
            let result = evaluate(&did, &record, read_at, at(NOW)).map_err(|e| e.reason());
            assert_eq!(result.is_ok(), accepted, "{read_at}");
            assert!(accepted || result.unwrap_err() == Reason::ResolutionStale);
        }
        let nanosecond = Duration::from_nanos(1);
        assert!(evaluate(&did, &record, NOW - 300, at(NOW) + nanosecond).is_err());
        assert!(evaluate(&did, &record, -1, at(1)).is_err());
        let minute = |now| evaluate_within(&did, &record, NOW - 60, now, at(60));
        assert!(minute(at(NOW)).is_ok());
        assert!(minute(at(NOW) + nanosecond).is_err());
    }

    #[test]
    fn the_kem_key_is_the_listed_field_or_the_first_listed_key() {
        let signing = entry(&key(KeyType::Ed25519, 1));
        for (field, entries, want) in [
            (vec![], vec![], None),
            (vec![], vec![x25519(1, 32), x25519(2, 32)], Some([1; 32])),
            (
                vec![2; 32],
                vec![x25519(1, 32), x25519(2, 32)],
                Some([2; 32]),
            ),
            // Not listed any more: no key, and no other one instead.
            (vec![3; 32], vec![x25519(1, 32)], None),
            (vec![1; 32], vec![], None),
            (vec![], vec![x25519(1, 31), x25519(2, 32)], None),
            (vec![1; 31], vec![x25519(1, 31), x25519(1, 32)], None),
        ] {
            let agent = check(&Record {
                public_kem_key: field,
                ..record([&[signing.clone()][..], &entries].concat())
            })
            .unwrap();
            assert_eq!(agent.kem_key(), want.as_ref());
        }
    }
}
