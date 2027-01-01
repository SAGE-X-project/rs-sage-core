//! The request that a response answers, as the signer and the verifier of the
//! response read it: by the rules of sage-spec `03-rfc9421.md` §2 to §4.

use super::host::*;
use http::HeaderValue;
use sage_crypto_core::rfc9421::Expect;
use sage_crypto_core::{Error, KeyType, Reason};

/// Whether `asked` can be answered, and else why an answer to it is refused.
fn answer_to(host: &Host, asked: &Asked) -> Option<Reason> {
    let (signer, covered, params) = (host.signer(), covered_answer(), params(1));
    match signer.sign_response_with(response(), asked, Some(BODY), &covered, &params) {
        Ok(answer) => {
            host.check_answer(&answer, asked).unwrap();
            None
        }
        Err(error) => {
            assert!(matches!(error, Error::InvalidInput(_)), "{error}");
            let answer = host.answered(&host.signed(1), &params);
            Some(host.check_answer(&answer, asked).unwrap_err())
        }
    }
}

#[test]
fn a_response_answers_a_request_that_keeps_the_rules() {
    let host = Host::new(KeyType::Ed25519);
    let mut good = host.signed(1);
    assert_eq!(answer_to(&host, &good), None);
    set(good.headers_mut(), "x-sage-did", SIGNER);
    assert_eq!(answer_to(&host, &good), None);
    for name in [
        "signature",
        "signature-input",
        "content-digest",
        "x-sage-did",
    ] {
        let mut twice = good.clone();
        let line = twice.headers()[name].clone();
        twice.headers_mut().append(name, line);
        let refused = answer_to(&host, &twice);
        assert_eq!(refused, Some(Reason::Duplicate), "{name}");

        let mut latin = good.clone();
        let line = HeaderValue::from_bytes(b"\xe9").unwrap();
        latin.headers_mut().insert(name, line);
        let refused = answer_to(&host, &latin);
        assert_eq!(refused, Some(Reason::Malformed), "{name}");
    }
    for (name, reason) in [
        ("signature", Reason::UnsignedRequest),
        ("signature-input", Reason::Malformed),
    ] {
        let mut half = good.clone();
        half.headers_mut().remove(name);
        assert_eq!(answer_to(&host, &half), Some(reason), "{name}");
        set(half.headers_mut(), name, "junk!");
        let refused = answer_to(&host, &half);
        assert_eq!(refused, Some(Reason::Malformed), "{name}");
    }
    let mut large = good.clone();
    set(large.headers_mut(), "x-large", &"a".repeat(64 * 1024));
    assert_eq!(answer_to(&host, &large), Some(Reason::TooLarge));
    for body in [&b"{\"amount\":2}"[..], b""] {
        let mut other = good.clone();
        *other.body_mut() = body;
        assert_eq!(answer_to(&host, &other), Some(Reason::Digest));
    }
    set(good.headers_mut(), "content-digest", "junk");
    assert_eq!(answer_to(&host, &good), Some(Reason::Digest));
}

/// The receiver of a request with two labels names the one that it verifies.
#[test]
fn a_request_that_was_verified_can_be_answered() {
    let host = Host::new(KeyType::Ed25519);
    let mut asked = host.signed(1);
    for name in ["signature-input", "signature"] {
        let first = asked.headers()[name].to_str().unwrap().to_string();
        let second = first.replace("sig1=", "sig2=");
        set(asked.headers_mut(), name, &format!("{second}, {first}"));
    }
    let expect = Expect {
        label: Some("sig1".into()),
        ..Expect::default()
    };
    host.check_with(&asked, BODY, &expect).unwrap();
    assert_eq!(answer_to(&host, &asked), None);
}
