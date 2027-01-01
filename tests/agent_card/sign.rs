//! The cards that `sign_card` makes.

use crate::*;
use sha2::{Digest, Sha256};

fn capable(key: &KeyPair, capabilities: &str) -> Record {
    Record {
        capabilities: capabilities.into(),
        ..record(vec![listed(key, ALICE)])
    }
}

fn try_sign(key: &KeyPair, record: &Record) -> Result<String> {
    sign_card(&resolved(record), key, &Fixed(NOW))
}

#[test]
fn a_card_lists_the_eligible_keys_at_their_places_in_the_record() {
    for signer in [ed(1), k1(1)] {
        let compressed = KeyEntry {
            key_data: k1(1).public_key().to_compressed_bytes(),
            ..listed(&k1(1), ALICE)
        };
        let unknown = KeyEntry {
            key_type: 3,
            ..x25519(1)
        };
        let short = KeyEntry {
            key_data: vec![1; 31],
            ..x25519(1)
        };
        let keys = vec![
            listed(&k1(1), ALICE),
            listed(&ed(2), BOB),
            x25519(7),
            unknown,
            short,
            compressed,
            listed(&ed(1), ALICE),
        ];
        let record = record(keys);
        let text = try_sign(&signer, &record).unwrap();
        let card: Value = serde_json::from_str(&text).unwrap();
        // The compressed entry has no proof over its own bytes.
        let want = json!([
            {"id": format!("{ALICE}#key-1"), "type": "EcdsaSecp256k1VerificationKey2019"},
            {"id": format!("{ALICE}#key-3"), "type": "X25519KeyAgreementKey2019"},
            {"id": format!("{ALICE}#key-7"), "type": "Ed25519VerificationKey2020"},
        ]);
        let keys = card["publicKey"].as_array().unwrap();
        let got: Vec<Value> = keys
            .iter()
            .map(|key| json!({"id": key["id"], "type": key["type"]}))
            .collect();
        assert_eq!(json!(got), want);
        assert_eq!(text.as_bytes(), jcs::canonicalize(text.as_bytes()).unwrap());
        assert_eq!(card["created"], "2026-09-05T11:43:20Z");
        assert_eq!(card["updated"], "2026-09-05T11:51:40Z");
        assert_eq!(card["proof"]["created"], "2026-09-05T12:00:00Z");
        Check::against(&record).verify(text).unwrap();
    }
}

/// A DID has at most 256 bytes as it is stored. Its canonical form, which a card
/// shows when it can, may have more.
#[test]
fn an_agent_with_a_long_alias_has_a_card() {
    let key = ed(1);
    for (chain, size, shows_canonical) in [
        ("ethereum", 256, true),
        ("eth", 251, true),
        ("eth", 252, false),
        ("eth", 256, false),
        ("sol", 253, true),
        ("sol", 256, false),
    ] {
        let start = format!("did:sage:{chain}:");
        let stored = format!("{start}{}", "a".repeat(size - start.len()));
        let did = Did::parse(&stored).unwrap();
        let record = Record {
            did: stored.clone(),
            ..record(vec![listed(&key, &stored)])
        };
        let text = try_sign(&key, &record).unwrap();
        let card: Value = serde_json::from_str(&text).unwrap();
        let shown = if shows_canonical {
            did.to_string()
        } else {
            stored
        };
        assert_eq!(card["id"], shown, "{chain} {size}");
        assert_eq!(card["publicKey"][0]["controller"], shown);
        assert_eq!(
            card["proof"]["verificationMethod"],
            format!("{shown}#key-1")
        );
        let verified = Check::against(&record).verify(text).unwrap();
        assert_eq!(verified.agent().did(), &did);
    }
}

/// The registry may store a secp256k1 key in another encoding, and the proof
/// of possession is over the stored bytes. The card shows one encoding.
#[test]
fn a_card_shows_the_uncompressed_form_of_a_stored_key() {
    let key = k1(1);
    let compressed = key.public_key().to_compressed_bytes();
    // `generate_key_pop` takes the uncompressed form.
    let digest = Sha256::digest(pop_challenge(ALICE, &compressed));
    let (proof, v) = k256::ecdsa::SigningKey::from_slice(&key.private_key_bytes())
        .unwrap()
        .sign_prehash_recoverable(&digest);
    let record = record(vec![KeyEntry {
        signature: [&proof.to_bytes()[..], &[v.to_byte()]].concat(),
        key_data: compressed,
        ..listed(&key, ALICE)
    }]);
    let text = signed(&key, &record);
    let card: Value = serde_json::from_str(&text).unwrap();
    let shown = key.public_key_bytes();
    assert_eq!(card["publicKey"][0]["publicKeyHex"], hex::encode(&shown));
    assert_eq!(card["publicKey"][0]["publicKeyBase58"], base58(&shown));
    Check::against(&record).verify(text).unwrap();
}

#[test]
fn a_record_that_a_card_cannot_show_gets_no_card() {
    let key = ed(1);
    let base = record(vec![listed(&key, ALICE)]);
    let endpoints = |count: usize| {
        let one = service("X", "https://x.example");
        json!({"endpoints": vec![one; count]}).to_string()
    };
    assert!(try_sign(&key, &capable(&key, &endpoints(31))).is_ok());
    let no_endpoint = Record {
        endpoint: String::new(),
        ..base.clone()
    };
    let card = try_sign(&key, &no_endpoint).unwrap();
    assert!(Check::against(&no_endpoint).verify(card).is_ok());

    let with = |keys: Vec<KeyEntry>| Record {
        keys,
        ..base.clone()
    };
    for (name, record) in [
        ("32 more services", capable(&key, &endpoints(32))),
        ("another key", with(vec![listed(&ed(2), ALICE)])),
        (
            "no proof of possession",
            with(vec![listed(&ed(2), ALICE), listed(&key, BOB)]),
        ),
        (
            "the bytes of an X25519 key",
            with(vec![
                listed(&ed(2), ALICE),
                KeyEntry {
                    key_data: key.public_key_bytes(),
                    ..x25519(0)
                },
            ]),
        ),
        (
            "inactive",
            Record {
                is_active: false,
                ..base.clone()
            },
        ),
        (
            "no creation time",
            Record {
                created_at: 0,
                ..base.clone()
            },
        ),
        (
            "no update time",
            Record {
                updated_at: 0,
                ..base.clone()
            },
        ),
        (
            "year 10000",
            Record {
                updated_at: 253_402_300_800,
                ..base.clone()
            },
        ),
    ] {
        assert!(try_sign(&key, &record).is_err(), "{name}");
    }
    let old = ResolvedRecord {
        read_at: NOW - 301,
        ..resolved(&base)
    };
    assert!(sign_card(&old, &key, &Fixed(NOW)).is_err());
    let p256 = KeyPair::from_private_key_bytes(KeyType::P256, &[1; 32]).unwrap();
    assert!(try_sign(&p256, &base).is_err());
}

#[test]
fn the_capabilities_of_the_record_give_the_names_and_services() {
    let key = ed(1);
    let defaults = ["message-signing", "message-verification"];
    let deep = format!(
        r#"{{"meta":{}{},"functions":["f"]}}"#,
        "[".repeat(8000),
        "]".repeat(8000)
    );
    let long = format!(
        r#"{{"tags":[{}"a"],"capabilities":["a"]}}"#,
        "\"a\",".repeat(3000)
    );
    for (text, want) in [
        ("", &defaults[..]),
        (" \n", &defaults),
        ("null", &defaults),
        ("{}", &defaults),
        (r#"{"capabilities":null,"endpoints":null}"#, &defaults),
        (r#"{"version":1.5,"x":null}"#, &defaults),
        (r#"{"capabilities":[]}"#, &defaults),
        (r#"{"capabilities":["a","<b>"]}"#, &["a", "<b>"]),
        (r#"{"functions":["f"]}"#, &["f"]),
        (r#"{"capabilities":["a"],"functions":[1]}"#, &["a"]),
        (r#"{"capabilities":[],"functions":["f"]}"#, &["f"]),
        // Members that a card does not show may have any form.
        (r#"{"Skills":"x","skills":"y","skills":"z"}"#, &defaults),
        (r#"{"Capabilities":["b"],"capabilities":["a"]}"#, &["a"]),
        (&long, &["a"]),
        (&deep, &["f"]),
    ] {
        let record = capable(&key, text);
        let card = try_sign(&key, &record).unwrap();
        let card = Check::against(&record).verify(card).unwrap();
        assert_eq!(card.capabilities(), want, "{text:.60}");
    }
    let record = capable(
        &key,
        &format!(
            r#"{{"endpoints":[{{"type":"grpc","uri":"https://g.example","note":1}},
                {{"type":"MessageService","uri":"{ENDPOINT}"}}]}}"#
        ),
    );
    let card = Check::against(&record)
        .verify(try_sign(&key, &record).unwrap())
        .unwrap();
    let services: Vec<(&str, &str)> = card
        .services()
        .iter()
        .map(|s| (&*s.service_type, &*s.uri))
        .collect();
    assert_eq!(
        services,
        [
            ("MessageService", ENDPOINT),
            ("grpc", "https://g.example"),
            ("MessageService", ENDPOINT)
        ]
    );
}

#[test]
fn capabilities_in_another_form_are_an_error() {
    let key = ed(1);
    for text in [
        "x",
        r#"{"a":1"#,
        "{}{}",
        "[]",
        r#""a""#,
        r#"{"capabilities":["a",1]}"#,
        r#"{"capabilities":["a",null]}"#,
        r#"{"capabilities":{"chat":true}}"#,
        r#"{"functions":"a"}"#,
        r#"{"capabilities":["\ud800"]}"#,
        r#"{"capabilities":["a"],"capabilities":["a"]}"#,
        r#"{"endpoints":[],"x":1,"endpoints":[]}"#,
        r#"{"endpoints":{}}"#,
        r#"{"endpoints":["a"]}"#,
        r#"{"endpoints":[null]}"#,
        r#"{"endpoints":[{"type":"X"}]}"#,
        r#"{"endpoints":[{"uri":"X"}]}"#,
        r#"{"endpoints":[{"type":"","uri":"X"}]}"#,
        r#"{"endpoints":[{"type":"X","uri":""}]}"#,
        r#"{"endpoints":[{"type":1,"uri":"X"}]}"#,
        r#"{"endpoints":[{"type":"X","uri":"a","uri":"b"}]}"#,
        r#"{"endpoints":[{"type":"MessageService","uri":"https://b.example"}]}"#,
    ] {
        assert!(try_sign(&key, &capable(&key, text)).is_err(), "{text}");
    }
}

/// The largest record has a card; one whose text would be over 64 KiB, with
/// the longest signature, has none.
#[test]
fn a_card_over_64_kib_is_not_signed() {
    let key = ed(1);
    let keys = (1..32).map(|seed| listed(&k1(seed), ALICE));
    let base = Record {
        name: "n".repeat(256),
        description: "d".repeat(4096),
        endpoint: format!("https://{}", "e".repeat(2040)),
        capabilities: format!(r#"{{"capabilities":["{}"]}}"#, "c".repeat(16384 - 21)),
        ..record([listed(&key, ALICE)].into_iter().chain(keys).collect())
    };
    let card = try_sign(&key, &base).unwrap();
    Check::against(&base).verify(&card).unwrap();
    // A control character takes six bytes in the card.
    let wide = |filler: usize| Record {
        endpoint: "\u{1}".repeat(2048),
        description: format!("{}{}", "\u{1}".repeat(filler / 6), "d".repeat(filler % 6)),
        ..base.clone()
    };
    let room = 64 * 1024 - try_sign(&key, &wide(0)).unwrap().len();
    assert!((100..6 * 4096).contains(&room), "{room}");
    // A base58 text of 64 bytes has 86 to 88 digits; 89 are kept free.
    let largest = wide(room - 4);
    let card = try_sign(&key, &largest).unwrap();
    assert!(card.len() > 64 * 1024 - 8);
    Check::against(&largest).verify(card).unwrap();
    assert!(try_sign(&key, &wide(room + 3)).is_err());
}
