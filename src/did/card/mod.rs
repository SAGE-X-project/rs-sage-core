//! The A2A agent card (sage-spec `07-a2a.md`): the registry record of an agent
//! as one JSON document, signed with a key of that agent.
//!
//! Anyone can write a card that names keys of their own and sign it, so the
//! signature alone says nothing about the agent. [`CardVerifier`] therefore
//! always resolves the DID of the card, and a [`VerifiedCard`] gives the keys
//! and the endpoint of the registry record, never those of the card. There is
//! no function that checks a card without a record.
//!
//! The proof is a JCS signature with a base58 value. It is not a W3C Data
//! Integrity proof.

mod parse;
mod sign;
mod verify;

pub use sign::sign_card;
pub use verify::{CardVerifier, VerifiedCard};

use crate::crypto::KeyType;

const CONTEXT: [&str; 3] = [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/suites/ed25519-2020/v1",
    "https://w3id.org/security/suites/secp256k1-2019/v1",
];
const TYPE: [&str; 2] = ["Agent", "AIAgent"];
const MESSAGE_SERVICE: &str = "MessageService";
const ASSERTION: &str = "assertionMethod";

/// An entry of the service list of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardService {
    /// The type, such as `MessageService`.
    pub service_type: String,
    /// The address.
    pub uri: String,
}

/// The names that `07-a2a.md` §1 and §2 give to a key type of the registry.
struct Suite {
    /// `type` in `publicKey`.
    key: &'static str,
    /// The type of the key and `type` in `proof`, for a key that can sign.
    signing: Option<(KeyType, &'static str)>,
}

/// In the order of the registry's codes 0, 1 and 2.
const SUITES: [Suite; 3] = [
    Suite {
        key: "EcdsaSecp256k1VerificationKey2019",
        signing: Some((KeyType::Secp256k1, "EcdsaSecp256k1Signature2019")),
    },
    Suite {
        key: "Ed25519VerificationKey2020",
        signing: Some((KeyType::Ed25519, "Ed25519Signature2020")),
    },
    Suite {
        key: "X25519KeyAgreementKey2019",
        signing: None,
    },
];
