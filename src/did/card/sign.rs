//! The card of an agent from its registry record (sage-spec `07-a2a.md` §1 and
//! §2).

use super::parse::Content;
use super::{CardService, ASSERTION, CONTEXT, MESSAGE_SERVICE, SUITES, TYPE};
use crate::clock::{self, Clock};
use crate::crypto::{KeyPair, Signer as _};
use crate::did::eligible::{eligible_keys, EligibleKey};
use crate::did::record::evaluate;
use crate::did::{Did, Record, ResolvedRecord};
use crate::error::{Error, Result};
use crate::jcs::{self, Value};
use crate::rejection::Rejection;
use crate::rfc3339;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use std::fmt;

/// What a card shows when the record has no capabilities.
const DEFAULT_CAPABILITIES: [&str; 2] = ["message-signing", "message-verification"];

/// Make the card of the agent that `resolved` describes and sign it with
/// `key`. Returns the JSON text to publish, in canonical form.
///
/// `resolved` is the record of the agent as the registry has it now, and `key`
/// an eligible signing key of it. The card lists every eligible key. `clock`
/// gives the time for `proof.created`, which is not signed.
///
/// The capability names come from the member `capabilities` of the free-form
/// object in the record, or from `functions` when that is empty, and the
/// services after the `MessageService` from `endpoints`. One of these members
/// in a form that a card cannot show is an error; every other member is
/// ignored. A card that a [`CardVerifier`](super::CardVerifier) would refuse
/// is not signed.
pub fn sign_card(resolved: &ResolvedRecord, key: &KeyPair, clock: &dyn Clock) -> Result<String> {
    let record = &resolved.record;
    let did = Did::parse(&record.did)?;
    let now = clock::read(clock)?;
    let created = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    evaluate(&did, record, resolved.read_at, now).map_err(invalid)?;
    let keys = eligible_keys(record);
    let public = key.public_key_bytes();
    let (signer, proof_type) = keys
        .iter()
        .filter(|entry| entry.bytes == public)
        .find_map(|entry| match SUITES[usize::from(entry.code)].signing {
            Some((key_type, proof)) if key_type == key.key_type() => Some((entry, proof)),
            _ => None,
        })
        .ok_or_else(|| refuse("the key is not an eligible key of the record"))?;
    let shown = shown(&did, &record.did);
    let card = project(record, &shown, &keys)?;
    let signed = |signature: &[u8]| -> Result<String> {
        let proof = object([
            ("type", text(proof_type)),
            ("created", text(timestamp(created)?)),
            ("verificationMethod", text(key_id(&shown, signer))),
            ("proofPurpose", text(ASSERTION)),
            ("proofValue", text(bs58::encode(signature).into_string())),
        ]);
        let members = card.iter().cloned().chain([("proof".to_owned(), proof)]);
        jcs::to_string(&Value::Object(members.collect()))
    };
    // With a proof as long as the longest, so that the limits hold for every
    // signature.
    let draft = Content::parse(signed(&[0xff; 65])?.as_bytes()).map_err(invalid)?;
    draft.check_endpoint(&record.endpoint).map_err(invalid)?;
    signed(&key.sign(&draft.input)?.to_bytes())
}

fn refuse(detail: &str) -> Error {
    Error::InvalidInput(format!("agent card: {detail}"))
}

/// The signer may see what is wrong with its own record.
fn invalid(rejection: Rejection) -> Error {
    refuse(rejection.detail())
}

/// The DID as the card has it: in canonical form, or as the record has it when
/// that form is longer than a DID may be.
fn shown(did: &Did, stored: &str) -> String {
    let canonical = did.to_string();
    if Did::parse(&canonical).is_ok() {
        canonical
    } else {
        stored.into()
    }
}

/// The members of the card without `proof`.
fn project(record: &Record, did: &str, keys: &[EligibleKey]) -> Result<Vec<(String, Value)>> {
    if record.created_at <= 0 || record.updated_at <= 0 {
        return Err(refuse("the record has no creation or update time"));
    }
    let (capabilities, endpoints) = read_capabilities(&record.capabilities)?;
    let message = CardService {
        service_type: MESSAGE_SERVICE.into(),
        uri: record.endpoint.clone(),
    };
    let services = [message].into_iter().chain(endpoints).map(|service| {
        object([
            ("type", text(service.service_type)),
            ("uri", text(service.uri)),
        ])
    });
    let keys = keys.iter().map(|key| {
        object([
            ("id", text(key_id(did, key))),
            ("type", text(SUITES[usize::from(key.code)].key)),
            ("controller", text(did)),
            (
                "publicKeyBase58",
                text(bs58::encode(&key.bytes).into_string()),
            ),
            ("publicKeyHex", text(hex::encode(&key.bytes))),
        ])
    });
    Ok([
        ("@context", texts(CONTEXT)),
        ("id", text(did)),
        ("type", texts(TYPE)),
        ("name", text(record.name.clone())),
        ("description", text(record.description.clone())),
        ("publicKey", Value::Array(keys.collect())),
        ("service", Value::Array(services.collect())),
        ("capabilities", texts(capabilities)),
        ("created", text(timestamp(record.created_at)?)),
        ("updated", text(timestamp(record.updated_at)?)),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .into())
}

fn key_id(did: &str, key: &EligibleKey) -> String {
    format!("{did}#key-{}", key.position)
}

fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

fn texts<T: Into<String>>(values: impl IntoIterator<Item = T>) -> Value {
    Value::Array(values.into_iter().map(text).collect())
}

fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::Object(members.map(|(name, value)| (name.into(), value)).into())
}

fn timestamp(seconds: i64) -> Result<String> {
    rfc3339::from_seconds(seconds).ok_or_else(|| refuse("a time of the record is out of range"))
}

// ----- the free-form object of the record -----

/// The names and the services that a card shows of `text`.
fn read_capabilities(text: &str) -> Result<(Vec<String>, Vec<CardService>)> {
    let members = if text.trim().is_empty() {
        Members::default()
    } else {
        serde_json::from_str::<Option<Members>>(text)
            .map_err(|_| refuse("the capabilities of the record are not a JSON object"))?
            .unwrap_or_default()
    };
    let names = match members.strings("capabilities")? {
        names if names.is_empty() => members.strings("functions")?,
        names => names,
    };
    let names = if names.is_empty() {
        DEFAULT_CAPABILITIES.map(Into::into).into()
    } else {
        names
    };
    let endpoints: Option<Vec<Members>> = members.read("endpoints")?;
    let services = endpoints
        .unwrap_or_default()
        .iter()
        .map(|endpoint| {
            Ok(CardService {
                service_type: endpoint.string("type")?,
                uri: endpoint.string("uri")?,
            })
        })
        .collect::<Result<_>>()?;
    Ok((names, services))
}

/// The members of a JSON object, unread and with every repetition.
#[derive(Default)]
struct Members(Vec<(String, Box<RawValue>)>);

impl Members {
    /// The member `name`, which may be missing or `null`.
    fn read<'a, T: Deserialize<'a>>(&'a self, name: &str) -> Result<Option<T>> {
        let mut found = self.0.iter().filter(|(member, _)| member == name);
        let (first, second) = (found.next(), found.next());
        if second.is_some() {
            return Err(refuse("a member of the capabilities is repeated"));
        }
        match first {
            None => Ok(None),
            Some((_, value)) => serde_json::from_str(value.get())
                .map_err(|_| refuse("a card cannot show the capabilities of the record")),
        }
    }

    fn strings(&self, name: &str) -> Result<Vec<String>> {
        Ok(self.read(name)?.unwrap_or_default())
    }

    fn string(&self, name: &str) -> Result<String> {
        self.read(name)?
            .filter(|value: &String| !value.is_empty())
            .ok_or_else(|| refuse("an endpoint of the capabilities has no type or no uri"))
    }
}

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Pairs;

        impl<'de> Visitor<'de> for Pairs {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Members, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }

        deserializer.deserialize_map(Pairs)
    }
}
