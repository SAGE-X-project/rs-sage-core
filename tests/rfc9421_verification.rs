//! Verification of HTTP message signatures: the body, the times and the
//! fields that name the signer.

use http::{HeaderMap, HeaderValue, Request, Response};
use sage_crypto_core::rfc9421::{
    content_digest, default_request_components, HttpSigner, HttpVerifier, SignatureComponent,
    SignatureParams, VerifyOptions,
};
use sage_crypto_core::{KeyPair, KeyType, Result};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SIGNER: &str = "did:sage:ethereum:0x1111111111111111111111111111111111111111";
const OTHER: &str = "did:sage:ethereum:0x2222222222222222222222222222222222222222";
const BODY: &[u8] = b"{\"amount\":1}";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn key() -> KeyPair {
    KeyPair::generate(KeyType::Ed25519).unwrap()
}

fn signer(key: &KeyPair) -> HttpSigner {
    HttpSigner::new(key.clone()).with_key_id(format!("{SIGNER}#key-1"))
}

fn request() -> Request<()> {
    Request::builder()
        .method("POST")
        .uri("https://agent-b.example/mcp")
        .header("content-type", "application/json")
        .body(())
        .unwrap()
}

fn response() -> Response<()> {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(())
        .unwrap()
}

fn params(created: Option<i64>) -> SignatureParams {
    SignatureParams {
        key_id: Some(format!("{SIGNER}#key-1")),
        alg: Some("ed25519".into()),
        created,
        nonce: Some("0123456789abcdef".into()),
        ..Default::default()
    }
}

/// A request signed at `created`. It has no body and no optional fields.
fn signed_at(key: &KeyPair, created: Option<i64>) -> Request<()> {
    let components: Vec<_> = default_request_components()
        .into_iter()
        .filter(|c| !matches!(c, SignatureComponent::Header(_)))
        .collect();
    signer(key)
        .sign_request_with(request(), None, &components, &params(created))
        .unwrap()
}

/// Every call gets a verifier of its own, so no call sees a nonce twice.
fn check_request(
    key: &KeyPair,
    request: &Request<()>,
    body: Option<&[u8]>,
    options: &VerifyOptions,
) -> Result<()> {
    HttpVerifier::new(key.public_key().clone()).verify_request_with(request, body, options)
}

fn check_response(
    key: &KeyPair,
    response: &Response<()>,
    request: &Request<()>,
    body: Option<&[u8]>,
) -> Result<()> {
    HttpVerifier::new(key.public_key().clone()).verify_response(
        response,
        request,
        body,
        &VerifyOptions::strict_response(),
    )
}

#[test]
fn an_absent_request_body_counts_as_an_empty_one() {
    let key = key();
    let with_body = signer(&key).sign_request(request(), Some(BODY)).unwrap();
    let empty_body = signer(&key).sign_request(request(), Some(b"")).unwrap();
    for options in [VerifyOptions::default(), VerifyOptions::strict_request()] {
        check_request(&key, &with_body, Some(BODY), &options).unwrap();
        for body in [None, Some(b"".as_slice())] {
            assert!(check_request(&key, &with_body, body, &options).is_err());
            check_request(&key, &empty_body, body, &options).unwrap();
        }
        assert!(check_request(&key, &empty_body, Some(BODY), &options).is_err());
    }
    let verifier = HttpVerifier::new(key.public_key().clone());
    assert!(verifier.verify_request(&with_body).is_err());
    verifier.verify_request(&empty_body).unwrap();
}

#[test]
fn an_absent_response_body_counts_as_an_empty_one() {
    let key = key();
    let asked = signer(&key).sign_request(request(), Some(BODY)).unwrap();
    let with_body = signer(&key)
        .sign_response(response(), &asked, Some(BODY))
        .unwrap();
    let empty_body = signer(&key)
        .sign_response(response(), &asked, Some(b""))
        .unwrap();
    check_response(&key, &with_body, &asked, Some(BODY)).unwrap();
    for body in [None, Some(b"".as_slice())] {
        assert!(check_response(&key, &with_body, &asked, body).is_err());
        check_response(&key, &empty_body, &asked, body).unwrap();
    }
}

#[test]
fn a_repeated_content_digest_is_refused() {
    let key = key();
    let mut twice = request();
    for body in [BODY, b"other"] {
        twice
            .headers_mut()
            .append("content-digest", content_digest(body).parse().unwrap());
    }
    let signed = signer(&key).sign_request(twice, Some(BODY)).unwrap();
    assert!(check_request(&key, &signed, Some(BODY), &VerifyOptions::strict_request()).is_err());
}

#[test]
fn created_far_from_now_is_refused() {
    let key = key();
    for created in [
        i64::MIN,
        i64::MIN + 1,
        i64::MIN + now(),
        -1,
        0,
        i64::MAX - 1,
        i64::MAX,
    ] {
        let signed = signed_at(&key, Some(created));
        for options in [VerifyOptions::default(), VerifyOptions::strict_request()] {
            assert!(
                check_request(&key, &signed, None, &options).is_err(),
                "created={created}"
            );
        }
    }
    let fresh = signed_at(&key, Some(now()));
    check_request(&key, &fresh, None, &VerifyOptions::strict_request()).unwrap();
}

#[test]
fn a_large_window_does_not_wrap() {
    let key = key();
    let options = VerifyOptions {
        max_age: Some(Duration::MAX),
        max_clock_skew: Duration::MAX,
        ..Default::default()
    };
    for created in [i64::MIN, 0, i64::MAX] {
        check_request(&key, &signed_at(&key, Some(created)), None, &options).unwrap();
    }
}

#[test]
fn a_missing_created_is_refused() {
    let key = key();
    let signed = signed_at(&key, None);
    for options in [
        VerifyOptions::default(),
        VerifyOptions::default().without_age_check(),
        VerifyOptions::strict_request(),
    ] {
        assert!(check_request(&key, &signed, None, &options).is_err());
    }
    let asked = signed_at(&key, Some(now()));
    let components = [
        SignatureComponent::Status,
        SignatureComponent::Header("signature".into()).req(),
    ];
    for (created, accepted) in [(Some(now()), true), (None, false)] {
        let answer = signer(&key)
            .sign_response_with(response(), &asked, None, &components, &params(created))
            .unwrap();
        assert_eq!(
            check_response(&key, &answer, &asked, None).is_ok(),
            accepted
        );
    }
}

/// Values of `X-SAGE-DID` that are not covered by the signature, and whether
/// a message of `SIGNER` may carry them.
fn did_fields() -> Vec<(&'static str, Vec<HeaderValue>, bool)> {
    let value = |v: &str| HeaderValue::from_str(v).unwrap();
    let unreadable = HeaderValue::from_bytes(b"did:sage:ethereum:0x\xff").unwrap();
    vec![
        ("absent", vec![], true),
        ("the signer", vec![value(SIGNER)], true),
        (
            "the signer, other forms of the chain name",
            vec![value(&SIGNER.replace("ethereum", "ETH"))],
            true,
        ),
        ("another agent", vec![value(OTHER)], false),
        (
            "the signer on another chain",
            vec![value(&SIGNER.replace("ethereum", "solana"))],
            false,
        ),
        ("empty", vec![value("")], false),
        ("not ASCII", vec![unreadable.clone()], false),
        ("two lines", vec![value(SIGNER), value(OTHER)], false),
        (
            "a second line not ASCII",
            vec![value(SIGNER), unreadable],
            false,
        ),
    ]
}

fn with_did(headers: &mut HeaderMap, values: Vec<HeaderValue>) {
    for value in values {
        headers.append("x-sage-did", value);
    }
}

#[test]
fn x_sage_did_of_a_request_names_the_signer() {
    let key = key();
    let signed = signer(&key).sign_request(request(), Some(BODY)).unwrap();
    for (name, values, accepted) in did_fields() {
        let mut message = signed.clone();
        with_did(message.headers_mut(), values);
        for options in [VerifyOptions::default(), VerifyOptions::strict_request()] {
            let result = check_request(&key, &message, Some(BODY), &options);
            assert_eq!(result.is_ok(), accepted, "{name}: {result:?}");
        }
    }
}

#[test]
fn x_sage_did_of_a_response_names_the_signer() {
    let key = key();
    let asked = signer(&key).sign_request(request(), Some(BODY)).unwrap();
    let signed = signer(&key)
        .sign_response(response(), &asked, Some(BODY))
        .unwrap();
    for (name, values, accepted) in did_fields() {
        let mut message = signed.clone();
        with_did(message.headers_mut(), values);
        let result = check_response(&key, &message, &asked, Some(BODY));
        assert_eq!(result.is_ok(), accepted, "{name}: {result:?}");
    }
}
