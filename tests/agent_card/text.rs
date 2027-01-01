//! The checks that need no registry.

use crate::*;

/// The keys `#key-1` Ed25519, `#key-2` X25519 and `#key-3` secp256k1.
fn alice() -> (KeyPair, Record) {
    let key = ed(1);
    // An X25519 entry with the bytes of the signing key.
    let same_bytes = KeyEntry {
        key_data: key.public_key_bytes(),
        ..x25519(0)
    };
    let keys = vec![listed(&key, ALICE), same_bytes, listed(&k1(1), ALICE)];
    let record = record(keys);
    (key, record)
}

type Change = Box<dyn FnOnce(&mut Value)>;

fn change(f: impl FnOnce(&mut Value) + 'static) -> Change {
    Box::new(f)
}

/// Set the member that a JSON pointer names, which may be a new one.
fn set(at: &'static str, value: impl Into<Value>) -> Change {
    let value = value.into();
    change(move |card| {
        let (object, member) = at.rsplit_once('/').unwrap();
        let object = card.pointer_mut(object).unwrap();
        match object.as_array_mut() {
            Some(items) => items[member.parse::<usize>().unwrap()] = value,
            None => object[member] = value,
        }
    })
}

fn rename(at: &'static str, from: &'static str, to: &'static str) -> Change {
    change(move |card| {
        let object = card.pointer_mut(at).unwrap().as_object_mut().unwrap();
        let value = object.remove(from).unwrap();
        object.insert(to.into(), value);
    })
}

/// Each case is a card with a valid signature of its own key.
#[test]
fn a_card_whose_parts_do_not_agree_is_refused_before_the_registry_is_asked() {
    use Reason::*;
    let (key, record) = alice();
    let id = |fragment: &str| format!("{ALICE}{fragment}");
    let compressed = k1(1).public_key().to_compressed_bytes();
    let keys = |i: usize, raw: Vec<u8>| change(move |c| set_key(&mut c["publicKey"][i], &raw));
    let cases: Vec<(&str, Option<Reason>, Change)> = vec![
        ("unchanged", None, change(|_| ())),
        // The members of every object are exactly the defined ones.
        ("other member", Some(UnknownMember), set("/version", "1")),
        (
            "member of proof",
            Some(UnknownMember),
            set("/proof/cryptosuite", "eddsa-jcs-2022"),
        ),
        (
            "member of a key",
            Some(UnknownMember),
            set("/publicKey/1/publicKeyMultibase", "z6Mk"),
        ),
        (
            "member of a service",
            Some(UnknownMember),
            set("/service/0/id", "a"),
        ),
        ("Id for id", Some(UnknownMember), rename("", "id", "Id")),
        ("name is null", Some(Malformed), set("/name", Value::Null)),
        (
            "name is a list",
            Some(Malformed),
            set("/name", json!(["alice"])),
        ),
        (
            "publicKey is an object",
            Some(Malformed),
            set("/publicKey", json!({})),
        ),
        (
            "a key is a string",
            Some(Malformed),
            set("/publicKey/1", "a"),
        ),
        (
            "service is a string",
            Some(Malformed),
            set("/service", ENDPOINT),
        ),
        (
            "capabilities is null",
            Some(Malformed),
            set("/capabilities", Value::Null),
        ),
        (
            "a capability is an object",
            Some(Malformed),
            set("/capabilities", json!([{}])),
        ),
        (
            "no capabilities",
            None,
            change(|card| {
                card.as_object_mut().unwrap().remove("capabilities");
            }),
        ),
        // 07 §1.
        (
            "id is a DID URL",
            Some(Identifier),
            set("/id", id("#key-1")),
        ),
        (
            "id of another method",
            Some(Identifier),
            set("/id", "did:web:a.example"),
        ),
        (
            "other context",
            Some(Malformed),
            set("/@context", json!(["https://www.w3.org/ns/did/v1"])),
        ),
        (
            "context is a string",
            Some(Malformed),
            set("/@context", "https://www.w3.org/ns/did/v1"),
        ),
        (
            "other type",
            Some(Malformed),
            set("/type", json!(["AIAgent", "Agent"])),
        ),
        (
            "created is a date",
            Some(Malformed),
            set("/created", "2026-09-01"),
        ),
        (
            "updated is no time",
            Some(Malformed),
            set("/updated", "now"),
        ),
        (
            "updated has an offset",
            None,
            set("/updated", "2026-09-01T12:00:00.5+09:00"),
        ),
        ("no service", Some(Malformed), set("/service", json!([]))),
        (
            "MessageService is second",
            Some(Malformed),
            set(
                "/service",
                json!([service("X", "u"), service("MessageService", ENDPOINT)]),
            ),
        ),
        (
            "unknown key type",
            Some(Algorithm),
            set("/publicKey/1/type", "JsonWebKey2020"),
        ),
        (
            "P-256 key",
            Some(Algorithm),
            set("/publicKey/1/type", "EcdsaSecp256r1VerificationKey2019"),
        ),
        (
            "compressed secp256k1 key",
            Some(NonCanonical),
            keys(2, compressed),
        ),
        (
            "64-byte secp256k1 key",
            Some(NonCanonical),
            keys(2, k1(1).public_key_bytes()[1..].to_vec()),
        ),
        (
            "secp256k1 key off the curve",
            Some(Malformed),
            keys(2, [&[4][..], &[0; 64]].concat()),
        ),
        ("31-byte X25519 key", Some(Malformed), keys(1, vec![0; 31])),
        (
            "small-order Ed25519 key",
            Some(Malformed),
            change(|card| {
                card["publicKey"][1]["type"] = "Ed25519VerificationKey2020".into();
                set_key(&mut card["publicKey"][1], &[&[1][..], &[0; 31]].concat());
            }),
        ),
        (
            "key id of another DID",
            Some(Identifier),
            set("/publicKey/1/id", format!("{BOB}#key-2")),
        ),
        (
            "key id is the DID",
            Some(Identifier),
            set("/publicKey/1/id", ALICE),
        ),
        (
            "key id 0",
            Some(Identifier),
            set("/publicKey/1/id", id("#key-0")),
        ),
        (
            "key id 33",
            Some(Identifier),
            set("/publicKey/1/id", id("#key-33")),
        ),
        ("key id 32", None, set("/publicKey/1/id", id("#key-32"))),
        (
            "key id over the integers",
            Some(Identifier),
            set("/publicKey/1/id", id("#key-18446744073709551617")),
        ),
        (
            "controller is another DID",
            Some(Identifier),
            set("/publicKey/0/controller", BOB),
        ),
        (
            "controller of another key",
            Some(Identifier),
            set("/publicKey/1/controller", BOB),
        ),
        (
            "controller is empty",
            Some(Identifier),
            set("/publicKey/0/controller", ""),
        ),
        (
            "one agent in two spellings",
            None,
            change(|card| {
                card["proof"]["verificationMethod"] = format!("{ALICE_ALIAS}#key-1").into();
                card["publicKey"][0]["controller"] = ALICE_ALIAS.into();
            }),
        ),
        (
            "hex is another key",
            Some(Malformed),
            set("/publicKey/0/publicKeyHex", "0".repeat(64)),
        ),
        (
            "hex of another entry",
            Some(Malformed),
            set("/publicKey/1/publicKeyHex", "0".repeat(64)),
        ),
        (
            "hex in upper case",
            Some(Malformed),
            change(|card| {
                let hex = card["publicKey"][0]["publicKeyHex"]
                    .as_str()
                    .unwrap()
                    .to_uppercase();
                card["publicKey"][0]["publicKeyHex"] = hex.into();
            }),
        ),
        (
            "hex with 0x",
            Some(Malformed),
            change(|card| {
                let hex = format!(
                    "0x{}",
                    card["publicKey"][0]["publicKeyHex"].as_str().unwrap()
                );
                card["publicKey"][0]["publicKeyHex"] = hex.into();
            }),
        ),
        ("both encodings empty", Some(Malformed), keys(0, vec![])),
        (
            "not base58",
            Some(Malformed),
            set("/publicKey/0/publicKeyBase58", "0OIl"),
        ),
        ("66-byte key", Some(Malformed), keys(2, vec![0xff; 66])),
        // 07 §3 steps 2 and 3.
        (
            "method of another DID",
            Some(Identifier),
            set("/proof/verificationMethod", format!("{BOB}#key-1")),
        ),
        (
            "method and entry of another DID",
            Some(Identifier),
            change(|card| {
                card["publicKey"][0]["id"] = format!("{BOB}#key-1").into();
                card["proof"]["verificationMethod"] = format!("{BOB}#key-1").into();
            }),
        ),
        (
            "method is key-1x",
            Some(Identifier),
            set("/proof/verificationMethod", id("#key-1x")),
        ),
        (
            "method is key-01",
            Some(Identifier),
            set("/proof/verificationMethod", id("#key-01")),
        ),
        (
            "method is the DID",
            Some(Identifier),
            set("/proof/verificationMethod", ALICE),
        ),
        (
            "method names no entry",
            Some(Identifier),
            set("/proof/verificationMethod", id("#key-4")),
        ),
        (
            "two entries with one id",
            Some(Duplicate),
            set("/publicKey/2/id", id("#key-1")),
        ),
        (
            "one id in two spellings",
            Some(Duplicate),
            set("/publicKey/2/id", format!("{ALICE_ALIAS}#key-1")),
        ),
        (
            "proof type of secp256k1",
            Some(Algorithm),
            set("/proof/type", "EcdsaSecp256k1Signature2019"),
        ),
        (
            "Data Integrity proof",
            Some(Algorithm),
            set("/proof/type", "DataIntegrityProof"),
        ),
        (
            "X25519 key signs",
            Some(Algorithm),
            set("/proof/verificationMethod", id("#key-2")),
        ),
        (
            "X25519 key without a type",
            Some(Algorithm),
            change(move |card| {
                card["proof"]["verificationMethod"] = format!("{ALICE}#key-2").into();
                card["proof"]["type"] = "".into();
            }),
        ),
        (
            "other purpose",
            Some(Parameters),
            set("/proof/proofPurpose", "authentication"),
        ),
        (
            "proof.created is no time",
            Some(Malformed),
            set("/proof/created", "yesterday"),
        ),
    ];
    for (name, want, change) in cases {
        let card = edited(&key, &record, change);
        let check = Check::against(&record);
        match want {
            Some(reason) => assert_eq!(check.refused_unasked(card), reason, "{name}"),
            None => assert!(check.verify(card).is_ok(), "{name}"),
        }
    }
}

#[test]
fn every_member_but_capabilities_is_required() {
    let (key, record) = alice();
    let good: Value = serde_json::from_str(&signed(&key, &record)).unwrap();
    let mut count = 0;
    for part in ["", "/proof", "/publicKey/0", "/service/0"] {
        for name in good.pointer(part).unwrap().as_object().unwrap().keys() {
            if name == "capabilities" {
                continue;
            }
            let mut card = good.clone();
            let object = card.pointer_mut(part).unwrap().as_object_mut().unwrap();
            object.remove(name);
            if name != "proof" && part != "/proof" {
                card = serde_json::from_str(&resign(&key, card)).unwrap();
            }
            let reason = Check::against(&record).refused_unasked(card.to_string());
            assert_eq!(reason, Reason::Malformed, "{part}/{name}");
            count += 1;
        }
    }
    assert_eq!(count, 10 + 5 + 5 + 2);
}

#[test]
fn the_text_is_strict_json_within_the_limits() {
    use Reason::*;
    let (key, record) = alice();
    let good = signed(&key, &record);
    let size = 64 * 1024;
    let padded = |size: usize| good.clone() + &" ".repeat(size - good.len());
    for card in [
        good.clone(),
        format!(" \n{good}\n"),
        padded(size),
        good.replacen("\"alice\"", "\"\\u0061lice\"", 1),
    ] {
        Check::against(&record).verify(card).unwrap();
    }
    let rest = &good[1..];
    let open = &good[..good.len() - 1];
    for (name, card, want) in [
        ("64 KiB and a byte", padded(size + 1), TooLarge),
        ("empty", String::new(), Malformed),
        ("an array", format!("[{good}]"), Malformed),
        ("null", "null".into(), Malformed),
        ("text after it", format!("{good}{{}}"), Malformed),
        ("byte order mark", format!("\u{feff}{good}"), Malformed),
        ("number", good.replacen("\"alice\"", "1", 1), Malformed),
        (
            "lone surrogate",
            good.replacen("\"alice\"", "\"\\ud800\"", 1),
            Malformed,
        ),
        (
            "deep nesting",
            format!("{{\"a\":{}", "[".repeat(1000)),
            TooLarge,
        ),
        ("Id first", format!("{{\"Id\":\"{BOB}\",{rest}"), Duplicate),
        ("Id last", format!("{open},\"Id\":\"{BOB}\"}}"), Duplicate),
        ("Proof", format!("{open},\"Proof\":{{}}}}"), Duplicate),
        (
            "name twice",
            format!("{{\"name\":\"alice\",{rest}"),
            Duplicate,
        ),
        (
            "controller twice",
            good.replacen("\"controller\":", "\"controller\":\"a\",\"controller\":", 1),
            Duplicate,
        ),
    ] {
        assert_eq!(
            Check::against(&record).refused_unasked(card),
            want,
            "{name}"
        );
    }
    let invalid = [&good.as_bytes()[..40], b"\xff", &good.as_bytes()[40..]].concat();
    assert_eq!(Check::against(&record).refused_unasked(invalid), Malformed);
}

#[test]
fn a_card_has_at_most_32_keys_and_32_services() {
    let (key, record) = alice();
    let keys = |count: usize| {
        edited(&key, &record, move |card| {
            let keys = card["publicKey"].as_array_mut().unwrap();
            for n in keys.len() + 1..=count {
                let mut entry = json!({"id": format!("{ALICE}#key-{n}"),
                    "type": "X25519KeyAgreementKey2019", "controller": ALICE});
                set_key(&mut entry, &[1; 32]);
                keys.push(entry);
            }
        })
    };
    let services = |count: usize| {
        edited(&key, &record, move |card| {
            let services = card["service"].as_array_mut().unwrap();
            services.resize(count, service("X", "https://x.example"));
        })
    };
    for card in [keys(32), services(32)] {
        Check::against(&record).verify(card).unwrap();
    }
    for card in [keys(33), services(33)] {
        assert_eq!(
            Check::against(&record).refused_unasked(card),
            Reason::TooLarge
        );
    }
    // The entries are counted before one is read.
    for member in ["publicKey", "service"] {
        let mut card: Value = serde_json::from_str(&signed(&key, &record)).unwrap();
        card[member] = vec![Value::Null; 33].into();
        let reason = Check::against(&record).refused_unasked(card.to_string());
        assert_eq!(reason, Reason::TooLarge, "{member}");
    }
}

#[test]
fn nothing_outside_the_proof_can_change_after_signing() {
    let (key, record) = alice();
    let good: Value = serde_json::from_str(&signed(&key, &record)).unwrap();
    for (at, value) in [
        ("/name", json!("mallory")),
        ("/description", json!("")),
        ("/created", json!("2026-01-01T00:00:00Z")),
        ("/updated", json!("2026-01-01T00:00:00Z")),
        ("/capabilities", json!(["admin"])),
        ("/service/0/uri", json!("https://mallory.example")),
        ("/publicKey/1/id", json!(format!("{ALICE}#key-9"))),
        ("/id", json!(ALICE_ALIAS)),
    ] {
        let mut card = good.clone();
        *card.pointer_mut(at).unwrap() = value;
        let reason = Check::against(&record).refused_unasked(card.to_string());
        assert_eq!(reason, Reason::Signature, "{at}");
    }
    let mut card = good.clone();
    card["publicKey"].as_array_mut().unwrap().pop();
    let reason = Check::against(&record).refused_unasked(card.to_string());
    assert_eq!(reason, Reason::Signature);
}

#[test]
fn the_proof_is_over_the_canonical_card_in_one_encoding() {
    for key in [ed(1), k1(1)] {
        let record = record(vec![listed(&key, ALICE)]);
        let good: Value = serde_json::from_str(&signed(&key, &record)).unwrap();
        let with = |value: String| {
            let mut card = good.clone();
            card["proof"]["proofValue"] = value.into();
            Check::against(&record).refused_unasked(card.to_string())
        };
        let value = good["proof"]["proofValue"].as_str().unwrap();
        let signature = bs58::decode(value).into_vec().unwrap();
        let over = |input: &[u8]| key.sign(input).unwrap().to_bytes();
        let mut without = good.clone();
        without.as_object_mut().unwrap().remove("proof");
        let canonical = jcs::canonicalize(without.to_string().as_bytes()).unwrap();
        let mut flipped = signature.clone();
        *flipped.last_mut().unwrap() ^= 1;
        let mut forms = vec![
            signature[..signature.len() - 1].to_vec(),
            Vec::new(),
            flipped,
            over(&jcs::canonicalize(good.to_string().as_bytes()).unwrap()),
            over(&[&canonical[..], b"\n"].concat()),
        ];
        if signature.len() == 65 {
            let mut v27 = signature.clone();
            v27[64] += 27;
            forms.push(v27);
        } else {
            forms.push([&signature[..], &[0]].concat());
        }
        for form in forms {
            assert_eq!(with(base58(&form)), Reason::Signature, "{form:?}");
        }
        for text in [format!("{value} "), hex::encode(&signature), "0OIl".into()] {
            assert_eq!(with(text.clone()), Reason::Malformed, "{text}");
        }
    }
}
