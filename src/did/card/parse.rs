//! Every check of a card that needs neither the registry nor the signature
//! (sage-spec `07-a2a.md` §1 and §3 steps 1 to 3).

use super::{CardService, ASSERTION, CONTEXT, MESSAGE_SERVICE, SUITES, TYPE};
use crate::crypto::{PublicKey, Signature, Verifier as _};
use crate::did::{Did, KeyRef};
use crate::jcs::{SignedObject, Value};
use crate::rejection::{Reason, Rejection};

/// Most entries of `publicKey` and of `service` (`02-jcs.md` §2).
const MAX_ENTRIES: usize = 32;
/// Longest base58 text that is decoded: 65 bytes, a secp256k1 key or
/// signature, have at most 89 digits.
const MAX_BASE58: usize = 89;

type Checked<T> = Result<T, Rejection>;

/// A card whose parts agree with each other. Nothing in it is verified.
///
/// The dates are checked but not kept: `proof.created` is not signed, and
/// nobody compares the others with the record.
pub(super) struct Content {
    pub id: Did,
    pub name: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub services: Vec<CardService>,
    /// The key that `verificationMethod` names.
    pub key: PublicKey,
    signature: Vec<u8>,
    /// The signed bytes: the canonical card without `proof`.
    pub input: Vec<u8>,
}

impl Content {
    /// The values and the signed bytes come from one parse of `text`.
    pub fn parse(text: &[u8]) -> Checked<Self> {
        let card = SignedObject::receive(text)?;
        let [id, name, description, created, updated, context, kind, keys, services, proof, capabilities] =
            read(
                card.members(),
                [
                    "id",
                    "name",
                    "description",
                    "created",
                    "updated",
                    "@context",
                    "type",
                    "publicKey",
                    "service",
                    "proof",
                    "capabilities",
                ],
            )?;
        // Before any entry is read.
        let (keys, services) = (list_of(keys)?, list_of(services)?);
        if keys.len() > MAX_ENTRIES || services.len() > MAX_ENTRIES {
            return Err(Rejection::new(
                Reason::TooLarge,
                "the card has more than 32 publicKey or service entries",
            ));
        }
        let id = Did::parse(text_of(id)?).map_err(|_| refuse_id("id is not a did:sage DID"))?;
        if texts_of(context)? != CONTEXT || texts_of(kind)? != TYPE {
            return Err(malformed("@context or type is not the one of a SAGE card"));
        }
        if !is_timestamp(text_of(created)?) || !is_timestamp(text_of(updated)?) {
            return Err(malformed("created or updated is not an RFC 3339 time"));
        }
        let has_capabilities = card
            .members()
            .iter()
            .any(|(name, _)| name == "capabilities");
        let capabilities = if has_capabilities {
            texts_of(capabilities)?
        } else {
            Vec::new()
        };
        let services = read_services(services)?;
        let (key, signature) = read_proof(proof, keys, &id)?;
        let input = card
            .canonical_without("proof")
            .map_err(|_| Rejection::new(Reason::Canonicalize, "the card has no canonical form"))?;
        Ok(Content {
            id,
            name: text_of(name)?.into(),
            description: text_of(description)?.into(),
            capabilities: capabilities.into_iter().map(Into::into).collect(),
            services,
            key,
            signature,
            input,
        })
    }

    /// Check the signature with the key that the card itself names. On its own
    /// this shows only that the card agrees with itself.
    pub fn check_proof(&self) -> Checked<()> {
        Signature::from_bytes(self.key.key_type(), &self.signature)
            .and_then(|signature| self.key.verify(&self.input, &signature))
            .map_err(|_| Rejection::new(Reason::Signature, "the proof does not verify"))
    }

    /// Every `MessageService` must be the endpoint of the record, so that no
    /// reader can pick one that the registry does not have.
    pub fn check_endpoint(&self, endpoint: &str) -> Checked<()> {
        let differs = |s: &CardService| s.service_type == MESSAGE_SERVICE && s.uri != endpoint;
        if self.services.iter().any(differs) {
            return Err(Rejection::new(
                Reason::PeerMismatch,
                "MessageService is not the endpoint of the record",
            ));
        }
        Ok(())
    }
}

fn malformed(detail: &'static str) -> Rejection {
    Rejection::new(Reason::Malformed, detail)
}

fn refuse_id(detail: &'static str) -> Rejection {
    Rejection::new(Reason::Identifier, detail)
}

/// The members `names` of an object that has no others. A missing one reads as
/// `null`, which no member of a card may be.
fn read<'a, const N: usize>(
    members: &'a [(String, Value)],
    names: [&str; N],
) -> Checked<[&'a Value; N]> {
    if members
        .iter()
        .any(|(name, _)| !names.contains(&name.as_str()))
    {
        return Err(Rejection::new(
            Reason::UnknownMember,
            "the card has a member that is not defined",
        ));
    }
    Ok(names.map(|name| {
        let found = members.iter().find(|(member, _)| member == name);
        found.map_or(&Value::Null, |(_, value)| value)
    }))
}

fn members_of(value: &Value) -> Checked<&[(String, Value)]> {
    match value {
        Value::Object(members) => Ok(members),
        _ => Err(malformed("a part of the card is missing or not an object")),
    }
}

fn list_of(value: &Value) -> Checked<&[Value]> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(malformed("a part of the card is missing or not a list")),
    }
}

fn text_of(value: &Value) -> Checked<&str> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(malformed("a part of the card is missing or not a string")),
    }
}

fn texts_of(value: &Value) -> Checked<Vec<&str>> {
    list_of(value)?.iter().map(text_of).collect()
}

/// The `MessageService` comes first (`07-a2a.md` §1).
fn read_services(entries: &[Value]) -> Checked<Vec<CardService>> {
    let services = entries
        .iter()
        .map(|entry| {
            let [kind, uri] = read(members_of(entry)?, ["type", "uri"])?;
            Ok(CardService {
                service_type: text_of(kind)?.into(),
                uri: text_of(uri)?.into(),
            })
        })
        .collect::<Checked<Vec<_>>>()?;
    match services.first() {
        Some(first) if first.service_type == MESSAGE_SERVICE => Ok(services),
        _ => Err(malformed("the first service is not a MessageService")),
    }
}

/// The key that the proof names, and the signature. `proof.created` must be a
/// time; nothing else may be done with it (`07-a2a.md` §2).
fn read_proof(proof: &Value, keys: &[Value], id: &Did) -> Checked<(PublicKey, Vec<u8>)> {
    let [kind, created, method, purpose, value] = read(
        members_of(proof)?,
        [
            "type",
            "created",
            "verificationMethod",
            "proofPurpose",
            "proofValue",
        ],
    )?;
    if !is_timestamp(text_of(created)?) {
        return Err(malformed("proof.created is not an RFC 3339 time"));
    }
    if text_of(purpose)? != ASSERTION {
        return Err(Rejection::new(
            Reason::Parameters,
            "proofPurpose is not assertionMethod",
        ));
    }
    let (kind, number) = (text_of(kind)?, key_number(text_of(method)?, id)?);
    let named = read_keys(keys, id)?
        .into_iter()
        .find(|entry| entry.number == number)
        .ok_or_else(|| refuse_id("verificationMethod names no key of the card"))?;
    match named.signing {
        Some((key, proof_type)) if proof_type == kind => Ok((key, base58(text_of(value)?)?)),
        _ => Err(Rejection::new(
            Reason::Algorithm,
            "the type of the proof is not the one of the key",
        )),
    }
}

struct CardKey {
    /// The `n` of `#key-<n>`.
    number: usize,
    /// The key and the type of its proofs, unless it is an X25519 key.
    signing: Option<(PublicKey, &'static str)>,
}

/// All entries are checked, not only the one of the proof: a card that shows
/// other keys to other readers is refused.
fn read_keys(entries: &[Value], id: &Did) -> Checked<Vec<CardKey>> {
    let mut keys: Vec<CardKey> = Vec::with_capacity(entries.len());
    for entry in entries {
        let [key_id, kind, controller, text, hex] = read(
            members_of(entry)?,
            [
                "id",
                "type",
                "controller",
                "publicKeyBase58",
                "publicKeyHex",
            ],
        )?;
        let number = key_number(text_of(key_id)?, id)?;
        if keys.iter().any(|key| key.number == number) {
            return Err(Rejection::new(
                Reason::Duplicate,
                "two publicKey entries have one id",
            ));
        }
        if !Did::parse(text_of(controller)?).is_ok_and(|did| did == *id) {
            return Err(refuse_id("controller is not the DID of the card"));
        }
        let bytes = base58(text_of(text)?)?;
        if hex::encode(&bytes) != text_of(hex)? {
            return Err(malformed(
                "publicKeyBase58 and publicKeyHex are not the same bytes",
            ));
        }
        let signing = read_key(text_of(kind)?, &bytes)?;
        keys.push(CardKey { number, signing });
    }
    Ok(keys)
}

fn read_key(kind: &str, bytes: &[u8]) -> Checked<Option<(PublicKey, &'static str)>> {
    let suite = SUITES.iter().find(|suite| suite.key == kind);
    let suite = suite.ok_or_else(|| {
        Rejection::new(Reason::Algorithm, "a key of the card has an unknown type")
    })?;
    let Some((key_type, proof)) = suite.signing else {
        return match bytes.len() {
            32 => Ok(None),
            _ => Err(malformed("an X25519 key of the card is not 32 bytes")),
        };
    };
    let key = PublicKey::from_bytes(key_type, bytes)
        .map_err(|_| malformed("a key of the card does not decode"))?;
    if key.to_bytes() != bytes {
        return Err(Rejection::new(
            Reason::NonCanonical,
            "a secp256k1 key of the card is not in the 65-byte form",
        ));
    }
    Ok(Some((key, proof)))
}

/// The `n` of `<DID>#key-<n>`: a position in `keys[]` of the record of `id`.
fn key_number(text: &str, id: &Did) -> Checked<usize> {
    let key = KeyRef::parse(text)
        .ok()
        .filter(|key| key.did() == id)
        .ok_or_else(|| refuse_id("a key id is not <DID>#key-<n> of the card"))?;
    key.fragment()
        .and_then(|fragment| fragment.strip_prefix("key-"))
        .and_then(|number| number.parse().ok())
        .filter(|number| (1..=MAX_ENTRIES).contains(number))
        .ok_or_else(|| refuse_id("a key id has no number from 1 to 32"))
}

/// Decoding takes time that grows with the square of the length, so a text
/// that is too long is not decoded.
fn base58(text: &str) -> Checked<Vec<u8>> {
    if text.len() > MAX_BASE58 {
        return Err(malformed("a base58 value is too long"));
    }
    bs58::decode(text)
        .into_vec()
        .map_err(|_| malformed("a value is not base58"))
}

/// Whether `text` is a time `YYYY-MM-DDThh:mm:ss`, with an optional fraction,
/// and `Z` or an offset `+hh:mm`. A leap second is refused, as in the Go core.
fn is_timestamp(text: &str) -> bool {
    let Some((time, rest)) = text.split_at_checked(19) else {
        return false;
    };
    let shaped = time.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    if !shaped {
        return false;
    }
    let number = |at: usize, length: usize| time[at..at + length].parse().unwrap_or(u32::MAX);
    let (year, month) = (number(0, 4), number(5, 2));
    let zone = match rest.strip_prefix('.') {
        Some(fraction) => fraction.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => rest,
    };
    (1..=12).contains(&month)
        && (1..=days_of(year, month)).contains(&number(8, 2))
        && number(11, 2) < 24
        && number(14, 2) < 60
        && number(17, 2) < 60
        && !rest.starts_with(".Z")
        && !rest.starts_with(".+")
        && !rest.starts_with(".-")
        && is_zone(zone)
}

fn is_zone(zone: &str) -> bool {
    let two = |text: &str, below: u32| {
        text.len() == 2
            && text.bytes().all(|b| b.is_ascii_digit())
            && text.parse::<u32>().is_ok_and(|number| number < below)
    };
    zone == "Z"
        || zone
            .strip_prefix(['+', '-'])
            .and_then(|offset| offset.split_once(':'))
            .is_some_and(|(hours, minutes)| two(hours, 24) && two(minutes, 60))
}

fn days_of(year: u32, month: u32) -> u32 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timestamp_is_an_rfc_3339_time() {
        for text in [
            "2026-09-01T12:00:00Z",
            "2026-09-12T03:12:02.671951Z",
            "2026-09-01T12:00:00.50+09:00",
            "2026-09-01T12:00:00-00:00",
            "2026-09-01T23:59:59+23:59",
            "2024-02-29T00:00:00Z",
            "2000-02-29T00:00:00Z",
        ] {
            assert!(is_timestamp(text), "{text}");
        }
        for text in [
            "",
            "2026-09-01",
            "2026-09-01T12:00:00",
            "2026-09-01 12:00:00Z",
            "2026-09-01T12:00:00z",
            "2026-09-01T1:00:00Z",
            "2026-09-01T12:00:00,5Z",
            "2026-09-01T12:00:00.Z",
            "2026-09-01T12:00:00.+09:00",
            "2026-09-01T12:00:00.-09:00",
            "2026-09-01T12:00:00+24:00",
            "2026-09-01T12:00:00+09:60",
            "2026-09-01T12:00:00+0900",
            "2026-09-01T12:00:00+9:00",
            "2026-09-01T12:00:00+0+:00",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-09-00T00:00:00Z",
            "2026-09-01T24:00:00Z",
            "2026-09-01T12:60:00Z",
            "2026-09-01T12:00:60Z",
            "10000-01-01T00:00:00Z",
            "2026-09-01T12:00:00Z ",
            "2026-09-01T12:00:0é",
            "1788609600",
        ] {
            assert!(!is_timestamp(text), "{text}");
        }
    }

    #[test]
    fn a_base58_text_is_bounded_before_it_is_decoded() {
        let longest = bs58::encode([0xff; 65]).into_string();
        assert_eq!(longest.len(), MAX_BASE58);
        assert_eq!(base58(&longest).unwrap(), [0xff; 65]);
        let refused = base58(&"2".repeat(MAX_BASE58 + 1)).unwrap_err();
        assert_eq!(refused.detail(), "a base58 value is too long");
        for text in ["0", "O", "I", "l", "a b", "é"] {
            assert_eq!(base58(text).unwrap_err().reason(), Reason::Malformed);
        }
    }
}
