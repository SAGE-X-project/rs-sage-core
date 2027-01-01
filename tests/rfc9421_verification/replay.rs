//! A nonce is used once: the last step of sage-spec `03-rfc9421.md` §5.

use crate::host::*;
use sage_crypto_core::rfc9421::{
    Expect, HttpSigner, HttpVerifier, MemoryReplayGuard, ReplayError, ReplayGuard, Reservation,
    SignatureParams, VerifierSettings,
};
use sage_crypto_core::{KeyPair, KeyType, Reason};
use std::sync::Arc;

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
fn a_guard_refuses_what_is_older_than_itself() {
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
