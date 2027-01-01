//! Agent cards (sage-spec `07-a2a.md`): what a verifier refuses, when it asks
//! the registry, and which cards `sign_card` makes. The cases are the ones of
//! the Go core (`core/card`).

mod registry;
mod sign;
mod text;

use sage_crypto_core::crypto::{KeyPair, KeyType, Signer as _};
use sage_crypto_core::did::{
    generate_key_pop, pop_challenge, sign_card, CardVerifier, Did, KeyEntry, Record,
    RecordResolver, ResolvedRecord, VerifiedCard,
};
use sage_crypto_core::{jcs, Clock, Error, Reason, Result};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ALICE: &str = "did:sage:ethereum:0xabc";
/// Another spelling of [`ALICE`].
const ALICE_ALIAS: &str = "did:sage:eth:0xabc";
const BOB: &str = "did:sage:ethereum:0xb0b";
const ENDPOINT: &str = "https://agent-a.example/a2a";
const NOW: i64 = 1_788_609_600;

struct Fixed(i64);

impl Clock for Fixed {
    fn now(&self) -> Result<Duration> {
        u64::try_from(self.0)
            .map(Duration::from_secs)
            .map_err(|_| Error::Other("no clock".into()))
    }
}

/// A registry with one answer that counts how often it is asked.
struct Registry {
    answer: Option<ResolvedRecord>,
    asked: AtomicUsize,
    last: Mutex<Option<String>>,
}

impl RecordResolver for Registry {
    fn resolve(&self, did: &Did) -> Result<ResolvedRecord> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap() = Some(did.to_string());
        self.answer
            .clone()
            .ok_or_else(|| Error::Other("the registry is down".into()))
    }
}

struct Check {
    verifier: CardVerifier,
    registry: Arc<Registry>,
}

impl Check {
    fn against(record: &Record) -> Self {
        Self::with(Some(resolved(record)))
    }

    fn with(answer: Option<ResolvedRecord>) -> Self {
        let registry = Arc::new(Registry {
            answer,
            asked: AtomicUsize::new(0),
            last: Mutex::new(None),
        });
        Check {
            verifier: CardVerifier::new(registry.clone()).with_clock(Arc::new(Fixed(NOW))),
            registry,
        }
    }

    fn verify(&self, card: impl AsRef<[u8]>) -> std::result::Result<VerifiedCard, Reason> {
        let verdict = self.verifier.verify(card.as_ref(), None);
        verdict.map_err(|rejection| rejection.reason())
    }

    fn asked(&self) -> usize {
        self.registry.asked.load(Ordering::SeqCst)
    }

    /// The reason of a refusal that the registry was not asked for.
    fn refused_unasked(&self, card: impl AsRef<[u8]>) -> Reason {
        let reason = self.verify(card).unwrap_err();
        assert_eq!(self.asked(), 0, "the registry was asked");
        reason
    }
}

fn ed(seed: u8) -> KeyPair {
    KeyPair::from_private_key_bytes(KeyType::Ed25519, &[seed; 32]).unwrap()
}

fn k1(seed: u8) -> KeyPair {
    KeyPair::from_private_key_bytes(KeyType::Secp256k1, &[seed; 32]).unwrap()
}

/// The entry of `key` in a record of `did`, with its proof of possession.
fn listed(key: &KeyPair, did: &str) -> KeyEntry {
    KeyEntry {
        key_type: match key.key_type() {
            KeyType::Ed25519 => KeyEntry::ED25519,
            _ => KeyEntry::SECP256K1,
        },
        key_data: key.public_key_bytes(),
        signature: generate_key_pop(did, key).unwrap(),
        ..KeyEntry::default()
    }
}

fn x25519(byte: u8) -> KeyEntry {
    KeyEntry {
        key_type: KeyEntry::X25519,
        key_data: vec![byte; 32],
        ..KeyEntry::default()
    }
}

fn record(keys: Vec<KeyEntry>) -> Record {
    Record {
        did: ALICE.into(),
        name: "alice".into(),
        description: "an agent".into(),
        endpoint: ENDPOINT.into(),
        keys,
        is_active: true,
        created_at: NOW - 1000,
        updated_at: NOW - 500,
        ..Record::default()
    }
}

fn resolved(record: &Record) -> ResolvedRecord {
    ResolvedRecord {
        record: record.clone(),
        read_at: NOW,
    }
}

fn signed(key: &KeyPair, record: &Record) -> String {
    sign_card(&resolved(record), key, &Fixed(NOW)).unwrap()
}

/// The card of `record` as `change` leaves it, with a new signature of `key`
/// over the result.
fn edited(key: &KeyPair, record: &Record, change: impl FnOnce(&mut Value)) -> String {
    let mut card: Value = serde_json::from_str(&signed(key, record)).unwrap();
    change(&mut card);
    resign(key, card)
}

fn resign(key: &KeyPair, mut card: Value) -> String {
    let mut proof = card.as_object_mut().unwrap().remove("proof").unwrap();
    let input = jcs::canonicalize(card.to_string().as_bytes()).unwrap();
    proof["proofValue"] = base58(key.sign(&input).unwrap().to_bytes()).into();
    card["proof"] = proof;
    card.to_string()
}

fn base58(bytes: impl AsRef<[u8]>) -> String {
    bs58::encode(bytes).into_string()
}

/// Put `raw` in both encodings of a key of the card.
fn set_key(entry: &mut Value, raw: &[u8]) {
    entry["publicKeyBase58"] = base58(raw).into();
    entry["publicKeyHex"] = hex::encode(raw).into();
}

fn service(kind: &str, uri: &str) -> Value {
    json!({"type": kind, "uri": uri})
}
