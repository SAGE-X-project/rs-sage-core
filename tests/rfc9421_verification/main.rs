//! Verification of HTTP message signatures as a caller sees it: every step of
//! sage-spec `03-rfc9421.md` §5, and their order.

mod host;

use host::*;
use http::HeaderValue;
use sage_crypto_core::crypto::Signer as _;
use sage_crypto_core::did::{Did, KeyRef, ResolvedRecord};
use sage_crypto_core::rfc9421::{
    Expect, HttpSigner, HttpVerifier, MemoryReplayGuard, ReceivedSignature, ReplayError,
    ReplayGuard, Reservation, SignatureComponent, SignatureParams, VerifierSettings,
};
use sage_crypto_core::{Clock, Error, KeyPair, KeyType, Reason, Result};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn a_signed_request_and_its_response_are_verified() {
    for kind in [KeyType::Ed25519, KeyType::Secp256k1] {
        let host = Host::new(kind);
        let asked = host.signed(1);
        let answer = host.answered(&asked, &params(1));
        for verified in [host.check(&asked), host.check_answer(&answer, &asked)] {
            let verified = verified.unwrap();
            assert_eq!(verified.signer().to_string(), SIGNER);
            assert_eq!(verified.key_id().fragment(), Some("key-1"));
            assert_eq!(verified.key(), host.key.public_key());
            assert_eq!(verified.signature().label(), "sig1");
            assert_eq!(verified.signature().params().created, Some(NOW));
        }
        // A response reserves no nonce, so it can be verified again.
        host.check_answer(&answer, &asked).unwrap();
        let expect = Expect::default();
        let other = host.signed(2);
        let refused = host
            .verifier
            .verify_response(&answer, BODY, &other, &responder(), &expect);
        assert_eq!(reason(refused).unwrap_err(), Reason::Signature);
    }
}

#[test]
fn the_system_clock_is_the_default() {
    let key = KeyPair::generate(KeyType::Ed25519).unwrap();
    let signer = HttpSigner::new(key.clone()).with_key_id(SIGNER);
    let signed = signer.sign_request(request(), Some(BODY)).unwrap();
    let created = ReceivedSignature::parse(signed.headers(), None)
        .unwrap()
        .params()
        .created
        .unwrap();
    let mut entry = record(&key);
    entry.read_at = created;
    let registry = Registry {
        records: Mutex::new(vec![(Did::parse(SIGNER).unwrap(), entry)]),
        reads: AtomicUsize::new(0),
    };
    /// A guard that only records what it was asked.
    struct Asked(Mutex<Vec<(String, String, i64, Duration)>>);
    impl ReplayGuard for Asked {
        fn reserve(&self, r: &Reservation<'_>) -> std::result::Result<(), ReplayError> {
            let asked = (
                r.signer.to_string(),
                r.nonce.into(),
                r.created,
                r.max_clock_skew,
            );
            self.0.lock().unwrap().push(asked);
            Ok(())
        }
    }
    let guard = Arc::new(Asked(Mutex::default()));
    let settings = VerifierSettings::default();
    let verifier =
        HttpVerifier::with_replay_guard(Arc::new(registry), guard.clone(), settings).unwrap();
    let verified = verifier
        .verify_request(&signed, BODY, &Expect::default())
        .unwrap();
    let nonce = verified.signature().params().nonce.clone().unwrap();
    let skew = Duration::from_secs(60);
    let want = (SIGNER.to_string(), nonce, created, skew);
    assert_eq!(*guard.0.lock().unwrap(), [want]);
}

#[test]
fn a_signature_is_accepted_inside_its_window() {
    let host = Host::new(KeyType::Ed25519);
    for (nonce, (millis, expires, want)) in (0..).zip([
        (0, None, None),
        (300_000, None, None),
        (300_001, None, Some(Reason::Stale)),
        (-60_000, None, None),
        (-60_001, None, Some(Reason::Future)),
        (9_999, Some(10), None),
        (10_000, Some(10), Some(Reason::Expired)),
        (-10_000, Some(0), Some(Reason::Expired)),
        (-10_000, Some(-5), Some(Reason::Expired)),
        (300_001, Some(900), Some(Reason::Stale)),
    ]) {
        host.clock.set_millis(NOW * 1000 + millis);
        host.change_record(|record| record.read_at = NOW + millis.div_euclid(1000));
        let params = SignatureParams {
            expires: expires.map(|seconds: i64| NOW + seconds),
            ..params(nonce)
        };
        let signed = sign_by_hand(&host.key, request(), &params);
        assert_eq!(host.check(&signed).err(), want, "{millis} {expires:?}");
    }
}

#[test]
fn a_response_is_accepted_inside_its_window() {
    let host = Host::new(KeyType::Ed25519);
    let asked = host.signed(1);
    let params = SignatureParams {
        expires: Some(NOW + 200),
        ..params(1)
    };
    let (answer, short) = (
        host.answered(&asked, &self::params(1)),
        host.answered(&asked, &params),
    );
    for (seconds, want, want_short) in [
        (199, None, None),
        (200, None, Some(Reason::Expired)),
        (301, Some(Reason::Stale), Some(Reason::Stale)),
        (-61, Some(Reason::Future), Some(Reason::Future)),
    ] {
        host.clock.set(NOW + seconds);
        host.change_record(|record| record.read_at = NOW + seconds);
        assert_eq!(host.check_answer(&answer, &asked).err(), want, "{seconds}");
        assert_eq!(
            host.check_answer(&short, &asked).err(),
            want_short,
            "{seconds}"
        );
    }
}

#[test]
fn a_host_can_narrow_the_windows() {
    let host = Host::with(KeyType::Ed25519, |settings| {
        settings.max_age = Duration::from_secs(10);
        settings.max_clock_skew = Duration::ZERO;
        settings.max_resolution_age = Duration::from_secs(5);
    });
    for (now, read_at, want) in [
        (10, 5, None),
        (10, 4, Some(Reason::ResolutionStale)),
        (11, 11, Some(Reason::Stale)),
        (-1, -1, Some(Reason::Future)),
        (0, 1, Some(Reason::ResolutionStale)),
    ] {
        host.clock.set(NOW + now);
        host.change_record(|record| record.read_at = NOW + read_at);
        assert_eq!(host.check(&host.signed(1)).err(), want, "{now} {read_at}");
    }
}

#[test]
fn a_record_is_used_for_60_seconds_by_default() {
    let host = Host::new(KeyType::Ed25519);
    for (nonce, (millis, want)) in (1..).zip([
        (60_000, None),
        (60_001, Some(Reason::ResolutionStale)),
        (60_790, Some(Reason::ResolutionStale)),
        (61_000, Some(Reason::ResolutionStale)),
    ]) {
        host.clock.set_millis(NOW * 1000 + millis);
        assert_eq!(host.check(&host.signed(nonce)).err(), want, "{millis}");
    }
}

#[test]
fn a_record_is_used_for_300_seconds_at_most() {
    let host = Host::with(KeyType::Ed25519, |settings| {
        settings.max_resolution_age = Duration::from_secs(300);
    });
    for (nonce, (millis, want)) in (1..).zip([
        (300_000, None),
        (300_001, Some(Reason::ResolutionStale)),
        (300_999, Some(Reason::ResolutionStale)),
    ]) {
        host.clock.set_millis(NOW * 1000 + millis);
        let params = SignatureParams {
            created: Some(NOW + 300),
            ..params(nonce)
        };
        let refused = host.check(&host.signed_with(&params)).err();
        assert_eq!(refused, want, "{millis}");
    }
}

#[test]
fn the_age_of_a_record_has_fractions_of_a_second() {
    let host = Host::with(KeyType::Ed25519, |settings| {
        settings.max_resolution_age = Duration::from_millis(1_500);
    });
    for (nonce, (millis, want)) in
        (1..).zip([(1_500, None), (1_501, Some(Reason::ResolutionStale))])
    {
        host.clock.set_millis(NOW * 1000 + millis);
        assert_eq!(host.check(&host.signed(nonce)).err(), want, "{millis}");
    }
}

#[test]
fn a_response_is_of_the_responder() {
    let host = Host::new(KeyType::Ed25519);
    let asked = host.signed(1);
    let answer = host.answered(&asked, &params(1));
    let (none, other) = (Expect::default(), Did::parse(OTHER).unwrap());
    let check = |responder: &Did, expect: &Expect| {
        let verifier = &host.verifier;
        reason(verifier.verify_response(&answer, BODY, &asked, responder, expect)).err()
    };
    assert_eq!(check(&responder(), &none), None);
    let reads = host.registry.reads.load(Ordering::SeqCst);
    assert_eq!(check(&other, &none), Some(Reason::PeerMismatch));
    // `expect` cannot name another agent.
    let expect = Expect::from_signer(responder());
    assert_eq!(check(&other, &expect), Some(Reason::PeerMismatch));
    let expect = Expect::from_signer(other);
    assert_eq!(check(&responder(), &expect), Some(Reason::PeerMismatch));
    assert_eq!(host.registry.reads.load(Ordering::SeqCst), reads);
}

/// The error of the registry is for the local log only.
#[test]
fn the_error_of_the_resolver_is_in_the_detail() {
    let host = Host::new(KeyType::Ed25519);
    host.registry.records.lock().unwrap().clear();
    let refused = host
        .verifier
        .verify_request(&host.signed(1), BODY, &Expect::default())
        .unwrap_err();
    assert_eq!(refused.reason(), Reason::Resolution);
    let detail = "the resolver gave no record: unknown DID";
    assert_eq!(refused.detail(), detail);
    assert_eq!(refused.to_string(), "authentication failed");
    assert!(std::error::Error::source(&refused).is_none());
    let error = Error::from(refused);
    assert_eq!(error.to_string(), "authentication failed");
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
fn settings_stay_in_their_ranges() {
    let make = |change: &dyn Fn(&mut VerifierSettings)| {
        let mut settings = VerifierSettings::default();
        change(&mut settings);
        let registry = Registry {
            records: Mutex::default(),
            reads: AtomicUsize::new(0),
        };
        HttpVerifier::new(Arc::new(registry), settings).is_ok()
    };
    let seconds = Duration::from_secs;
    let over = seconds(300) + Duration::from_nanos(1);
    for (age, valid) in [
        (Duration::ZERO, false),
        (seconds(1), true),
        (seconds(300), true),
        (over, false),
    ] {
        assert_eq!(make(&|s| s.max_age = age), valid, "{age:?}");
        assert_eq!(make(&|s| s.max_resolution_age = age), valid, "{age:?}");
    }
    for (skew, valid) in [(Duration::ZERO, true), (seconds(300), true), (over, false)] {
        assert_eq!(make(&|s| s.max_clock_skew = skew), valid, "{skew:?}");
    }
    for (authority, valid) in [
        ("agent-b.example", true),
        ("agent-b.example:8443", true),
        ("agent-b.example:80", true),
        ("[::1]:8443", true),
        ("", false),
        ("Agent-b.example", false),
        ("agent-b.example/", false),
        ("agent-b.example:", false),
        ("https://agent-b.example", false),
        ("a@agent-b.example", false),
    ] {
        let authorities = vec!["ok.example".to_string(), authority.to_string()];
        assert_eq!(
            make(&|s| s.authorities = authorities.clone()),
            valid,
            "{authority}"
        );
    }
}

#[test]
fn a_request_goes_to_an_expected_authority() {
    for (authorities, want) in [
        (vec![], None),
        (vec!["a.example", "agent-b.example"], None),
        (vec!["a.example"], Some(Reason::PeerMismatch)),
        (vec!["agent-b.example:8443"], Some(Reason::PeerMismatch)),
    ] {
        let host = Host::with(KeyType::Ed25519, |settings| {
            settings.authorities = authorities.iter().map(|a| a.to_string()).collect();
        });
        let asked = host.signed(1);
        assert_eq!(host.check(&asked).err(), want, "{authorities:?}");
        // The authorities are the ones of this host, not of the peer.
        let answer = host.answered(&asked, &params(1));
        host.check_answer(&answer, &asked).unwrap();
    }
}

#[test]
fn a_caller_names_the_signer_it_expects() {
    let host = Host::new(KeyType::Ed25519);
    let did = |text: &str| Some(Did::parse(text).unwrap());
    let key_id = |text: &str| Some(KeyRef::parse(text).unwrap());
    let none = Expect::default;
    let asked = host.signed(0);
    for (nonce, (expect, want)) in (1..).zip([
        (
            Expect {
                did: did(SIGNER),
                ..none()
            },
            None,
        ),
        (Expect::from_signer(Did::parse(SIGNER).unwrap()), None),
        (
            Expect {
                did: did(&SIGNER.replace("ethereum", "eth")),
                ..none()
            },
            None,
        ),
        (
            Expect {
                did: did(OTHER),
                ..none()
            },
            Some(Reason::PeerMismatch),
        ),
        (
            Expect::from_signer(Did::parse(OTHER).unwrap()),
            Some(Reason::PeerMismatch),
        ),
        (
            Expect {
                key_id: key_id(&format!("{SIGNER}#key-1")),
                ..none()
            },
            None,
        ),
        (
            Expect {
                key_id: key_id(SIGNER),
                ..none()
            },
            Some(Reason::PeerMismatch),
        ),
        (
            Expect {
                key_id: key_id(&format!("{SIGNER}#key-2")),
                ..none()
            },
            Some(Reason::PeerMismatch),
        ),
        (
            Expect {
                key_id: key_id(&format!("{OTHER}#key-1")),
                ..none()
            },
            Some(Reason::PeerMismatch),
        ),
        (
            Expect {
                label: Some("sig1".into()),
                ..none()
            },
            None,
        ),
        (
            Expect {
                label: Some("sig2".into()),
                ..none()
            },
            Some(Reason::Malformed),
        ),
    ]) {
        let refused = host.check_with(&host.signed(nonce), BODY, &expect).err();
        assert_eq!(refused, want, "{expect:?}");
        let answer = host.answered(&asked, &params(nonce));
        let verified = host
            .verifier
            .verify_response(&answer, BODY, &asked, &responder(), &expect);
        assert_eq!(reason(verified).err(), want, "{expect:?}");
    }
}

#[test]
fn another_label_is_ignored_only_when_the_caller_names_one() {
    let host = Host::new(KeyType::Ed25519);
    let mut signed = host.signed(1);
    for name in ["signature-input", "signature"] {
        let first = signed.headers()[name].to_str().unwrap().to_string();
        let second = first.replace("sig1=", "sig2=").replace("nonce-", "other-");
        set(signed.headers_mut(), name, &format!("{second}, {first}"));
    }
    assert_eq!(host.check(&signed).unwrap_err(), Reason::Duplicate);
    for (label, want) in [("sig2", Some(Reason::Signature)), ("sig1", None)] {
        let expect = Expect {
            label: Some(label.into()),
            ..Expect::default()
        };
        assert_eq!(
            host.check_with(&signed, BODY, &expect).err(),
            want,
            "{label}"
        );
    }
}

#[test]
fn the_registry_decides_which_key_verifies() {
    let host = Host::new(KeyType::Ed25519);
    let signed = host.signed(1);
    let record = host.registry.records.lock().unwrap()[0].1.clone();
    let other = KeyPair::generate(KeyType::Ed25519).unwrap();
    type Change<'a> = &'a dyn Fn(&mut ResolvedRecord);
    let changes: [(Change<'_>, Option<Reason>); 7] = [
        (&|r| r.record.is_active = false, Some(Reason::Inactive)),
        (&|r| r.record.did = OTHER.into(), Some(Reason::Resolution)),
        (&|r| r.record.keys.clear(), Some(Reason::KeyNotEligible)),
        (
            &|r| r.record.keys[0].signature.clear(),
            Some(Reason::KeyNotEligible),
        ),
        (&|r| *r = self::record(&other), Some(Reason::Signature)),
        (&|r| r.read_at = NOW + 1, Some(Reason::ResolutionStale)),
        (&|_| {}, None),
    ];
    for (i, (change, want)) in changes.iter().enumerate() {
        host.change_record(|r| {
            *r = record.clone();
            change(r);
        });
        assert_eq!(host.check(&signed).err(), *want, "{i}");
    }
    let unknown = HttpSigner::new(host.key.clone()).with_key_id(OTHER);
    let unknown = unknown.sign_request(request(), Some(BODY)).unwrap();
    assert_eq!(host.check(&unknown).unwrap_err(), Reason::Resolution);
}

#[test]
fn alg_and_the_signature_belong_to_the_key() {
    let host = Host::new(KeyType::Secp256k1);
    let alg = |nonce, alg: &str| SignatureParams {
        alg: Some(alg.into()),
        ..params(nonce)
    };
    let signed = sign_by_hand(&host.key, request(), &alg(1, "es256k"));
    host.check(&signed).unwrap();
    for name in ["ed25519", "ecdsa-p256-sha256"] {
        let signed = sign_by_hand(&host.key, request(), &alg(2, name));
        assert_eq!(
            host.check(&signed).unwrap_err(),
            Reason::Algorithm,
            "{name}"
        );
    }
    let signed = host.signed(3);
    let bytes = ReceivedSignature::parse(signed.headers(), None).unwrap();
    let bytes = bytes.signature().to_vec();
    let flipped: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ u8::from(i == 9))
        .collect();
    for bytes in [&bytes[..64], &flipped, &[]] {
        let mut signed = signed.clone();
        put_signature(signed.headers_mut(), &params(3), bytes);
        assert_eq!(host.check(&signed).unwrap_err(), Reason::Signature);
    }
    host.check(&signed).unwrap();
}

#[test]
fn a_known_key_replaces_the_registry_and_nothing_else() {
    for kind in [KeyType::P256, KeyType::Ed25519] {
        let host = Host::new(kind);
        let (did, other) = (Did::parse(SIGNER).unwrap(), Did::parse(OTHER).unwrap());
        let key = host.key.public_key();
        let expect = Expect::default();
        let check = |request: &Asked, body: &[u8], signer: &Did| {
            let verifier = &host.verifier;
            reason(verifier.verify_request_with_known_key(request, body, &expect, signer, key))
                .err()
        };
        let asked = host.signed(1);
        assert_eq!(check(&asked, BODY, &other), Some(Reason::KeyNotEligible));
        assert_eq!(check(&asked, b"", &did), Some(Reason::Digest));
        host.clock.set(NOW + 301);
        assert_eq!(check(&asked, BODY, &did), Some(Reason::Stale));
        host.clock.set(NOW);
        assert_eq!(check(&asked, BODY, &did), None);
        assert_eq!(check(&asked, BODY, &did), Some(Reason::Replay));
        let answer = host.answered(&asked, &params(1));
        for (signer, want) in [(&did, None), (&other, Some(Reason::KeyNotEligible))] {
            let verified = host
                .verifier
                .verify_response_with_known_key(&answer, BODY, &asked, &expect, signer, key);
            assert_eq!(reason(verified).err(), want);
        }
        assert_eq!(host.registry.reads.load(Ordering::SeqCst), 0);
        if kind == KeyType::P256 {
            assert_eq!(
                host.check(&host.signed(2)).unwrap_err(),
                Reason::KeyNotEligible
            );
        }
    }
}

#[test]
fn a_body_matches_its_digest() {
    let host = Host::new(KeyType::Ed25519);
    let signed = host.signed(1);
    for body in [&b""[..], b"{\"amount\":2}"] {
        let refused = host.check_with(&signed, body, &Expect::default());
        assert_eq!(refused.unwrap_err(), Reason::Digest);
    }
    let empty = host.signer().sign_request(request(), None).unwrap();
    assert_eq!(host.check(&empty).unwrap_err(), Reason::Coverage);
    let large = vec![0; 16 * 1024 * 1024 + 1];
    let refused = host.check_with(&signed, &large, &Expect::default());
    assert_eq!(refused.unwrap_err(), Reason::TooLarge);

    let answer = host.answered(&signed, &params(1));
    let expect = Expect::default();
    // The size comes before everything else.
    for (body, want) in [(BODY, Reason::Malformed), (&large, Reason::TooLarge)] {
        let refused = host.check_with(&request(), body, &expect);
        assert_eq!(refused.unwrap_err(), want);
        let unsigned = response();
        let refused =
            host.verifier
                .verify_response(&unsigned, body, &signed, &responder(), &expect);
        assert_eq!(reason(refused).unwrap_err(), want);
    }
    for (body, want) in [(&b"{}"[..], Reason::Digest), (&large, Reason::TooLarge)] {
        let refused = host
            .verifier
            .verify_response(&answer, body, &signed, &responder(), &expect);
        assert_eq!(reason(refused).unwrap_err(), want);
    }
}

/// Nothing binds a response to a body that the request had without a digest.
#[test]
fn a_response_to_a_request_with_a_body_needs_the_digest_of_the_request() {
    let host = Host::new(KeyType::Ed25519);
    let signer = host.signer();
    let digest = SignatureComponent::Header("content-digest".into()).req();
    let mut covered = covered_answer();
    covered.retain(|component| *component != digest);
    let answer = |asked: &Asked| {
        let params = params(1);
        signer.sign_response_with(response(), asked, Some(BODY), &covered, &params)
    };
    // It is signed as a request without a body.
    let mut asked = signer.sign_request(request(), None).unwrap();
    *asked.body_mut() = b"";
    let signed = answer(&asked).unwrap();
    assert!(host.check_answer(&signed, &asked).is_ok());
    *asked.body_mut() = BODY;
    let refused = host.check_answer(&signed, &asked);
    assert_eq!(refused.unwrap_err(), Reason::Coverage);
    assert!(answer(&asked).is_err());
}

/// Two faults in one message: the earlier step answers.
#[test]
fn the_steps_have_one_order() {
    type Change<'a> = &'a dyn Fn(&Host, &mut Asked);
    let steps: [(Reason, Change<'_>); 9] = [
        (Reason::Malformed, &|_, r| {
            set(r.headers_mut(), "signature", "sig1")
        }),
        (Reason::Coverage, &|_, r| {
            *r.uri_mut() = "https://AGENT-B.example/mcp".parse().unwrap();
        }),
        (Reason::HeaderMismatch, &|_, r| {
            set(r.headers_mut(), "x-sage-did", OTHER)
        }),
        (Reason::PeerMismatch, &|_, r| {
            *r.uri_mut() = "https://agent-c.example/mcp".parse().unwrap();
        }),
        (Reason::Inactive, &|host, _| {
            host.change_record(|record| record.record.is_active = false);
        }),
        (Reason::Stale, &|host, _| {
            host.clock.set(NOW + 301);
            host.change_record(|record| record.read_at = NOW + 301);
        }),
        (Reason::Signature, &|_, r| {
            *r.method_mut() = http::Method::PUT;
        }),
        (Reason::Digest, &|_, r| {
            set(r.headers_mut(), "content-digest", "sha-256=:AAAA:");
        }),
        (Reason::Replay, &|host, _| {
            host.check(&host.signed(1)).unwrap();
        }),
    ];
    for (i, (first, change_first)) in steps.iter().enumerate() {
        for (second, change_second) in &steps[i..] {
            let host = Host::with(KeyType::Ed25519, |settings| {
                settings.authorities = vec!["agent-b.example".into()];
            });
            let mut signed = host.signed(1);
            // The last step needs a host that still accepts the message.
            change_second(&host, &mut signed);
            if first != second {
                change_first(&host, &mut signed);
            }
            if *first == Reason::Digest {
                // Steps 6 and 7 both see the field, so sign the new one.
                let base = HttpSigner::signature_base(&signed, &covered(), &params(1)).unwrap();
                let bytes = host.key.sign(base.as_bytes()).unwrap().to_bytes();
                put_signature(signed.headers_mut(), &params(1), &bytes);
            }
            let refused = host.check(&signed).unwrap_err();
            assert_eq!(refused, *first, "{first} before {second}");
            let reads = host.registry.reads.load(Ordering::SeqCst);
            let used = usize::from(*second == Reason::Replay);
            assert_eq!(
                reads - used,
                usize::from(i >= 4),
                "{first}: reads of the registry"
            );
        }
    }
}

#[test]
fn a_refused_message_leaves_its_nonce() {
    let host = Host::new(KeyType::Ed25519);
    let signed = host.signed(1);
    let expect = Expect::default();
    assert_eq!(
        host.check_with(&signed, b"{}", &expect).unwrap_err(),
        Reason::Digest
    );
    let mut changed = signed.clone();
    *changed.method_mut() = http::Method::PUT;
    assert_eq!(host.check(&changed).unwrap_err(), Reason::Signature);
    let other = HttpSigner::new(KeyPair::generate(KeyType::Ed25519).unwrap())
        .with_key_id(SIGNER)
        .sign_request_with(
            request(),
            Some(BODY),
            &covered(),
            &SignatureParams {
                key_id: Some(SIGNER.into()),
                ..params(1)
            },
        )
        .unwrap();
    assert_eq!(host.check(&other).unwrap_err(), Reason::Signature);
    host.check(&signed).unwrap();
    assert_eq!(host.check(&signed).unwrap_err(), Reason::Replay);
}

#[test]
fn a_nonce_is_used_once_for_each_signer() {
    let host = Host::new(KeyType::Ed25519);
    host.check(&host.signed(1)).unwrap();
    for (key_id, want) in [
        (format!("{SIGNER}#key-2"), Some(Reason::Replay)),
        (SIGNER.to_string(), Some(Reason::Replay)),
        (SIGNER.replace("ethereum", "ETH"), Some(Reason::Replay)),
    ] {
        let params = SignatureParams {
            key_id: Some(key_id),
            ..params(1)
        };
        assert_eq!(host.check(&host.signed_with(&params)).err(), want);
    }
    // Later, inside the window, and with a new signature.
    host.clock.set(NOW + 299);
    host.change_record(|record| record.read_at = NOW + 299);
    let params = SignatureParams {
        created: Some(NOW + 299),
        ..params(1)
    };
    assert_eq!(
        host.check(&host.signed_with(&params)).unwrap_err(),
        Reason::Replay
    );
    host.check(&host.signed(2)).unwrap();
}

#[test]
fn a_new_verifier_refuses_what_an_earlier_one_may_have_accepted() {
    let host = Host::new(KeyType::Ed25519);
    let settings = VerifierSettings {
        clock: host.clock.clone(),
        ..VerifierSettings::default()
    };
    let guard = Arc::new(MemoryReplayGuard::new(host.clock.clone()).unwrap());
    let restarted = || {
        HttpVerifier::with_replay_guard(host.registry.clone(), guard.clone(), settings.clone())
            .unwrap()
    };
    let (first, second) = (restarted(), restarted());
    for (nonce, (created, want)) in (1..).zip([
        (NOW, Some(Reason::Replay)),
        (NOW + 59, Some(Reason::Replay)),
        (NOW + 60, None),
    ]) {
        let params = SignatureParams {
            created: Some(created),
            ..params(nonce)
        };
        let signed = host.signed_with(&params);
        let verified = first.verify_request(&signed, BODY, &Expect::default());
        assert_eq!(reason(verified).err(), want, "{created}");
        // A shared guard knows what the other verifier accepted.
        let verified = second.verify_request(&signed, BODY, &Expect::default());
        assert_eq!(reason(verified).err(), Some(Reason::Replay), "{created}");
    }
}

#[test]
fn a_guard_that_cannot_reserve_refuses() {
    struct Answer(ReplayError);
    impl ReplayGuard for Answer {
        fn reserve(&self, _: &Reservation<'_>) -> std::result::Result<(), ReplayError> {
            Err(self.0)
        }
    }
    let host = Host::new(KeyType::Ed25519);
    for (answer, want) in [
        (ReplayError::Seen, Reason::Replay),
        (ReplayError::Restored, Reason::Replay),
        (ReplayError::Full, Reason::ReplayFull),
        (ReplayError::Unavailable, Reason::ReplayUnavailable),
    ] {
        let settings = VerifierSettings {
            clock: host.clock.clone(),
            ..VerifierSettings::default()
        };
        let guard = Arc::new(Answer(answer));
        let verifier =
            HttpVerifier::with_replay_guard(host.registry.clone(), guard, settings).unwrap();
        let verified = verifier.verify_request(&host.signed(1), BODY, &Expect::default());
        assert_eq!(reason(verified).unwrap_err(), want);
    }
}

#[test]
fn without_a_clock_nothing_is_accepted() {
    let host = Host::new(KeyType::Ed25519);
    let signed = host.signed(1);
    let answer = host.answered(&signed, &params(1));
    for millis in [-1, 0] {
        host.clock.set_millis(millis);
        assert_eq!(host.check(&signed).unwrap_err(), Reason::Clock);
        assert_eq!(
            host.check_answer(&answer, &signed).unwrap_err(),
            Reason::Clock
        );
    }
    host.clock.set(NOW);
    host.check(&signed).unwrap();
}

/// The time moves on while the registry is read.
#[test]
fn the_time_is_read_again_for_the_reservation() {
    struct Ticking(AtomicUsize);
    impl Clock for Ticking {
        fn now(&self) -> Result<Duration> {
            // The guard, the record, step 5, and then the reservation.
            let reads = self.0.fetch_add(1, Ordering::SeqCst);
            let times = [NOW - 3600, NOW, NOW + 300, NOW + 301];
            Ok(Duration::from_secs(times[reads.min(3)] as u64))
        }
    }
    let host = Host::new(KeyType::Ed25519);
    let settings = VerifierSettings {
        clock: Arc::new(Ticking(AtomicUsize::new(0))),
        ..VerifierSettings::default()
    };
    let verifier = HttpVerifier::new(host.registry.clone(), settings).unwrap();
    let verified = verifier.verify_request(&host.signed(1), BODY, &Expect::default());
    assert_eq!(reason(verified).unwrap_err(), Reason::Stale);
}

/// Values of `X-SAGE-DID` that the signature does not cover.
#[test]
fn x_sage_did_names_the_signer() {
    let host = Host::new(KeyType::Ed25519);
    let value = |v: &str| HeaderValue::from_bytes(v.as_bytes()).unwrap();
    let alias = SIGNER.replace("ethereum", "ETH");
    let chain = SIGNER.replace("ethereum", "solana");
    let accented = format!("{SIGNER}é");
    let asked = host.signed(0);
    for (nonce, (lines, want)) in (1..).zip([
        (vec![], None),
        (vec![SIGNER], None),
        (vec![&*alias], None),
        (vec![OTHER], Some(Reason::HeaderMismatch)),
        (vec![&*chain], Some(Reason::HeaderMismatch)),
        (vec![""], Some(Reason::HeaderMismatch)),
        (vec![&*accented], Some(Reason::Malformed)),
        (vec![SIGNER, SIGNER], Some(Reason::Duplicate)),
    ]) {
        let mut signed = host.signed(nonce);
        let mut answer = host.answered(&asked, &params(nonce));
        for line in &lines {
            signed.headers_mut().append("x-sage-did", value(line));
            answer.headers_mut().append("x-sage-did", value(line));
        }
        assert_eq!(host.check(&signed).err(), want, "{lines:?}");
        assert_eq!(host.check_answer(&answer, &asked).err(), want, "{lines:?}");
    }
}
