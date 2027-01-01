//! The checks against the registry record.

use crate::*;

#[test]
fn the_keys_and_the_endpoint_are_those_of_the_record() {
    let (signer, preferred) = (ed(1), k1(1));
    // The card was made before the secp256k1 key was registered.
    let old = record(vec![listed(&signer, ALICE)]);
    let now = Record {
        keys: vec![listed(&signer, ALICE), x25519(7), listed(&preferred, ALICE)],
        name: "renamed".into(),
        ..old.clone()
    };
    let check = Check::against(&now);
    let card = check.verify(signed(&signer, &old)).unwrap();
    assert_eq!(card.agent().did().to_string(), ALICE);
    assert_eq!(card.agent().signing_key(), preferred.public_key());
    assert_eq!(card.agent().kem_key(), Some(&[7; 32]));
    assert_eq!(card.endpoint(), ENDPOINT);
    assert_eq!((card.name(), card.description()), ("alice", "an agent"));
    assert_eq!(
        card.capabilities(),
        ["message-signing", "message-verification"]
    );
    assert_eq!(card.services().len(), 1);
    assert_eq!(check.asked(), 1);
    assert_eq!(check.registry.last.lock().unwrap().as_deref(), Some(ALICE));
    // Nothing that the agent wrote is printed.
    assert!(!format!("{card:?}").contains("alice"));
}

/// The card is the same and its signature is valid in every case.
#[test]
fn the_registry_decides_about_a_card_with_a_valid_proof() {
    let (key, other) = (ed(1), ed(2));
    let base = record(vec![listed(&key, ALICE)]);
    let card = signed(&key, &base);
    let with = |keys: Vec<KeyEntry>| Record {
        keys,
        ..base.clone()
    };
    let as_x25519 = KeyEntry {
        key_data: key.public_key_bytes(),
        ..x25519(0)
    };
    let unproven = KeyEntry {
        signature: Vec::new(),
        verified: true,
        ..listed(&key, ALICE)
    };
    for (name, record, want) in [
        ("as signed", base.clone(), None),
        (
            "moved",
            with(vec![listed(&other, ALICE), listed(&key, ALICE)]),
            None,
        ),
        (
            "inactive",
            Record {
                is_active: false,
                ..base.clone()
            },
            Some(Reason::Inactive),
        ),
        (
            "not registered",
            with(vec![listed(&other, ALICE)]),
            Some(Reason::KeyNotEligible),
        ),
        (
            "proof of possession of another DID",
            with(vec![listed(&other, ALICE), listed(&key, BOB)]),
            Some(Reason::KeyNotEligible),
        ),
        (
            "only the flag of the registry",
            with(vec![listed(&other, ALICE), unproven]),
            Some(Reason::KeyNotEligible),
        ),
        (
            "listed as an X25519 key",
            with(vec![listed(&other, ALICE), as_x25519]),
            Some(Reason::KeyNotEligible),
        ),
        (
            "another endpoint",
            Record {
                endpoint: format!("{ENDPOINT}/"),
                ..base.clone()
            },
            Some(Reason::PeerMismatch),
        ),
        (
            "no endpoint",
            Record {
                endpoint: String::new(),
                ..base.clone()
            },
            Some(Reason::PeerMismatch),
        ),
        (
            "record of another DID",
            Record {
                did: BOB.into(),
                ..with(vec![listed(&key, BOB)])
            },
            Some(Reason::Resolution),
        ),
        (
            "record over its limits",
            Record {
                name: "a".repeat(257),
                ..base.clone()
            },
            Some(Reason::Resolution),
        ),
    ] {
        let verdict = Check::against(&record).verify(&card);
        assert_eq!(verdict.err(), want, "{name}");
    }
    let down = Check::with(None).verify(&card);
    assert_eq!(down.unwrap_err(), Reason::Resolution);
}

#[test]
fn every_message_service_is_the_endpoint_of_the_record() {
    let key = ed(1);
    let record = record(vec![listed(&key, ALICE)]);
    let with = |entry: Value| {
        edited(&key, &record, move |card| {
            card["service"].as_array_mut().unwrap().push(entry);
        })
    };
    let other = with(service("MessageService", "https://mallory.example"));
    assert_eq!(
        Check::against(&record).verify(other).unwrap_err(),
        Reason::PeerMismatch
    );
    for entry in [
        service("MessageService", ENDPOINT),
        service("X", "https://x.example"),
    ] {
        let card = Check::against(&record).verify(with(entry.clone())).unwrap();
        assert_eq!(card.services().len(), 2);
        assert_eq!(card.services()[1].uri, entry["uri"]);
        assert_eq!(card.endpoint(), ENDPOINT);
    }
}

#[test]
fn a_record_is_used_for_the_configured_time() {
    let key = ed(1);
    let record = record(vec![listed(&key, ALICE)]);
    let card = signed(&key, &record);
    let verdict = |read_at: i64, age: Option<u64>| {
        let check = Check::with(Some(ResolvedRecord {
            read_at,
            ..resolved(&record)
        }));
        let verifier = match age {
            Some(age) => check
                .verifier
                .with_max_resolution_age(Duration::from_secs(age))
                .unwrap(),
            None => check.verifier,
        };
        verifier
            .verify(card.as_bytes(), None)
            .err()
            .map(|rejection| rejection.reason())
    };
    assert_eq!(verdict(NOW - 60, None), None);
    assert_eq!(verdict(NOW - 61, None), Some(Reason::ResolutionStale));
    assert_eq!(verdict(NOW + 1, None), Some(Reason::ResolutionStale));
    assert_eq!(verdict(NOW - 300, Some(300)), None);
    assert_eq!(verdict(NOW - 2, Some(1)), Some(Reason::ResolutionStale));
    for age in [0, 301] {
        let verifier = Check::against(&record).verifier;
        assert!(verifier
            .with_max_resolution_age(Duration::from_secs(age))
            .is_err());
    }
}

#[test]
fn a_clock_that_fails_refuses_the_card() {
    let key = ed(1);
    let record = record(vec![listed(&key, ALICE)]);
    let card = signed(&key, &record);
    for time in [-1, 0] {
        let verifier = Check::against(&record)
            .verifier
            .with_clock(Arc::new(Fixed(time)));
        let refused = verifier.verify(card.as_bytes(), None).unwrap_err();
        assert_eq!(refused.reason(), Reason::Clock);
        assert!(sign_card(&resolved(&record), &key, &Fixed(time)).is_err());
    }
}

#[test]
fn a_card_of_another_agent_than_the_wanted_one_is_refused_unasked() {
    let key = ed(1);
    let record = record(vec![listed(&key, ALICE)]);
    let card = signed(&key, &record);
    let wanted = |did: &str| {
        let check = Check::against(&record);
        let verdict = check
            .verifier
            .verify(card.as_bytes(), Some(&Did::parse(did).unwrap()));
        (verdict.err().map(|e| e.reason()), check.asked())
    };
    assert_eq!(wanted(ALICE), (None, 1));
    assert_eq!(wanted(ALICE_ALIAS), (None, 1));
    assert_eq!(wanted(BOB), (Some(Reason::PeerMismatch), 0));
}

/// Anyone can write a card that agrees with itself.
#[test]
fn a_card_signed_with_a_key_of_its_own_is_refused() {
    let (key, mallory) = (ed(1), ed(9));
    let genuine = record(vec![listed(&key, ALICE)]);
    let forged = Record {
        keys: vec![listed(&mallory, ALICE)],
        ..genuine.clone()
    };
    let card = signed(&mallory, &forged);
    assert!(Check::against(&forged).verify(&card).is_ok());
    assert_eq!(
        Check::against(&genuine).verify(&card).unwrap_err(),
        Reason::KeyNotEligible
    );
}
