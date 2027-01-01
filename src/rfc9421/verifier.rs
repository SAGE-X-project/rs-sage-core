//! HTTP message signature verification for RFC 9421 (sage-spec
//! `03-rfc9421.md` §5).

use crate::clock;
use crate::crypto::{PublicKey, Signature, Verifier as CryptoVerifier};
use crate::did::Did;
use crate::error::{Error, Result};
use crate::rfc9421::base::{request_base, response_base, RequestParts, ResponseParts};
use crate::rfc9421::digest::check_body;
use crate::rfc9421::replay::{MemoryReplayGuard, ReplayGuard};
use crate::rfc9421::{algorithm_for, ReceivedSignature, SignatureParams};
use http::{HeaderMap, Request, Response};
use std::sync::Arc;
use std::time::Duration;

/// Default freshness window and clock skew (5 minutes).
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(300);

/// Verification policy, mirroring the Go core's `HTTPVerificationOptions`.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Signature label to verify; `None` selects the lexicographically first.
    pub label: Option<String>,
    /// Maximum age of `created`; `None` disables the age check (archived
    /// messages and test vectors).
    pub max_age: Option<Duration>,
    /// How far in the future `created` may be.
    pub max_clock_skew: Duration,
    /// Skip the replay check even when a guard is configured.
    pub disable_replay_check: bool,
    /// The DID the `keyid` must carry (`did` or `did#fragment`), compared in
    /// canonical form.
    pub expected_did: Option<String>,
    /// The exact `keyid` expected.
    pub expected_key_id: Option<String>,
    /// `@authority` must be covered and equal one of these.
    pub expected_authorities: Vec<String>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            label: None,
            max_age: Some(DEFAULT_MAX_AGE),
            max_clock_skew: DEFAULT_MAX_AGE,
            disable_replay_check: false,
            expected_did: None,
            expected_key_id: None,
            expected_authorities: Vec::new(),
        }
    }
}

impl VerifyOptions {
    /// The same as the default: the components and parameters of sage-spec
    /// `03-rfc9421.md` §3 are always required.
    pub fn strict_request() -> Self {
        Self::default()
    }

    /// The same as the default: the components and parameters of sage-spec
    /// `03-rfc9421.md` §4 are always required.
    pub fn strict_response() -> Self {
        Self::default()
    }

    /// Bind the signer's DID.
    pub fn expected_did(mut self, did: impl Into<String>) -> Self {
        self.expected_did = Some(did.into());
        self
    }

    /// Disable the age check.
    pub fn without_age_check(mut self) -> Self {
        self.max_age = None;
        self.max_clock_skew = Duration::from_secs(100 * 365 * 24 * 3600);
        self
    }
}

/// Verifies HTTP requests and responses against one public key.
pub struct HttpVerifier {
    public_key: PublicKey,
    replay: Option<Arc<dyn ReplayGuard>>,
}

impl HttpVerifier {
    /// A verifier with an in-memory replay guard sized to the default age.
    pub fn new(public_key: PublicKey) -> Self {
        Self {
            public_key,
            replay: Some(Arc::new(MemoryReplayGuard::new(DEFAULT_MAX_AGE))),
        }
    }

    /// A verifier with a shared replay guard, or none (`None` disables
    /// replay detection).
    pub fn with_replay_guard(public_key: PublicKey, guard: Option<Arc<dyn ReplayGuard>>) -> Self {
        Self {
            public_key,
            replay: guard,
        }
    }

    /// The key this verifier checks against.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Verify a request with the default options and no body. A request that
    /// covers the `Content-Digest` of a body that is not empty is refused;
    /// give its body to [`HttpVerifier::verify_request_with`].
    pub fn verify_request<B>(&self, request: &Request<B>) -> Result<()> {
        self.verify_request_with(request, None, &VerifyOptions::default())
    }

    /// Verify a request. A covered `Content-Digest` must match `body`;
    /// `None` counts as an empty body.
    pub fn verify_request_with<B>(
        &self,
        request: &Request<B>,
        body: Option<&[u8]>,
        opts: &VerifyOptions,
    ) -> Result<()> {
        let parts = RequestParts::new(request, body.unwrap_or_default());
        let signature = ReceivedSignature::parse(parts.headers, opts.label.as_deref())?;
        let base = request_base(&signature, &parts)?;
        if !opts.expected_authorities.is_empty() {
            let authority = request.uri().authority().map(|a| a.as_str());
            if !authority.is_some_and(|a| opts.expected_authorities.iter().any(|e| e == a)) {
                return Err(Error::Verification("authority is not expected".into()));
            }
        }
        self.verify(&signature, &base, parts.headers, parts.body, opts)
    }

    /// Verify a response bound to its request. A covered `Content-Digest` must
    /// match `body`; `None` counts as an empty body.
    pub fn verify_response<B, R>(
        &self,
        response: &Response<B>,
        request: &Request<R>,
        body: Option<&[u8]>,
        opts: &VerifyOptions,
    ) -> Result<()> {
        let parts = ResponseParts::new(response, body.unwrap_or_default());
        let signature = ReceivedSignature::parse(parts.headers, opts.label.as_deref())?;
        let base = response_base(&signature, &parts, &RequestParts::new(request, &[]))?;
        self.verify(&signature, &base, parts.headers, parts.body, opts)
    }

    fn verify(
        &self,
        signature: &ReceivedSignature,
        base: &str,
        headers: &HeaderMap,
        body: &[u8],
        opts: &VerifyOptions,
    ) -> Result<()> {
        let signer = signature.signer(headers)?;
        if let Some(did) = &opts.expected_did {
            if Did::parse(did)? != *signer.did() {
                return Err(Error::Verification(
                    "keyid does not carry the expected DID".into(),
                ));
            }
        }
        check_params(signature.params(), opts, &self.public_key)?;
        let bytes = Signature::from_bytes(self.public_key.key_type(), signature.signature())?;
        self.public_key.verify(base.as_bytes(), &bytes)?;
        check_body(headers, body)?;
        self.check_replay(signature.params(), opts)
    }

    fn check_replay(&self, params: &SignatureParams, opts: &VerifyOptions) -> Result<()> {
        if opts.disable_replay_check {
            return Ok(());
        }
        if let (Some(guard), Some(nonce)) = (&self.replay, &params.nonce) {
            let scope = params.key_id.clone().unwrap_or_default();
            if !guard.check_and_mark(&scope, nonce) {
                return Err(Error::Verification("nonce already used".into()));
            }
        }
        Ok(())
    }
}

/// The times of a signature against `now` (Unix seconds). `created` is
/// required; every value of it has a distance from `now` that fits `u64`.
fn check_times(params: &SignatureParams, opts: &VerifyOptions, now: i64) -> Result<()> {
    let created = params
        .created
        .ok_or_else(|| Error::Verification("created is missing".into()))?;
    let distance = now.abs_diff(created);
    if created > now {
        if distance > opts.max_clock_skew.as_secs() {
            return Err(Error::Verification(
                "signature created in the future".into(),
            ));
        }
    } else if opts.max_age.is_some_and(|max| distance > max.as_secs()) {
        return Err(Error::Verification("signature expired".into()));
    }
    if params.expires.is_some_and(|expires| now > expires) {
        return Err(Error::Verification("signature expired".into()));
    }
    Ok(())
}

fn check_params(
    params: &SignatureParams,
    opts: &VerifyOptions,
    public_key: &PublicKey,
) -> Result<()> {
    check_times(params, opts, clock::unix_seconds()?)?;
    if let Some(alg) = &params.alg {
        if alg != algorithm_for(public_key.key_type()).identifier() {
            return Err(Error::Verification(format!(
                "alg {alg} does not match the key type"
            )));
        }
    }
    if let Some(expected) = &opts.expected_key_id {
        if params.key_id.as_deref() != Some(expected.as_str()) {
            return Err(Error::Verification("keyid mismatch".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeyPair, KeyType};
    use crate::rfc9421::HttpSigner;

    #[test]
    fn the_expected_did_is_compared_in_canonical_form() {
        let key = KeyPair::generate(KeyType::Ed25519).unwrap();
        let verifier = HttpVerifier::new(key.public_key().clone());
        let verifies = |key_id: &str, did: &str| {
            let signed = HttpSigner::new(key.clone())
                .with_key_id(key_id)
                .sign_request(request(), Some(b"{}"))
                .unwrap();
            let options = VerifyOptions::strict_request().expected_did(did);
            verifier
                .verify_request_with(&signed, Some(b"{}"), &options)
                .is_ok()
        };
        for key_id in ["did:sage:ethereum:0xabc#key-1", "did:sage:ETH:0xabc"] {
            assert!(verifies(key_id, "did:sage:ethereum:0xabc"));
            assert!(verifies(key_id, "did:sage:eth:0xabc"));
            assert!(!verifies(key_id, "did:sage:ethereum:0xABC"));
            assert!(!verifies(key_id, "did:sage:solana:0xabc"));
        }
    }

    fn request() -> Request<()> {
        Request::builder()
            .method("POST")
            .uri("https://agent-b.example/mcp")
            .header("content-type", "application/json")
            .header("x-sage-did", "did:sage:ethereum:0xabc")
            .header("date", "Tue, 01 Sep 2026 12:00:00 GMT")
            .body(())
            .unwrap()
    }

    #[test]
    fn strict_round_trip_and_replay() {
        for kt in [KeyType::Ed25519, KeyType::Secp256k1, KeyType::P256] {
            let kp = KeyPair::generate(kt).unwrap();
            let signer = HttpSigner::new(kp.clone()).with_key_id("did:sage:ethereum:0xabc#key-1");
            let signed = signer.sign_request(request(), Some(b"{}")).unwrap();
            let verifier = HttpVerifier::new(kp.public_key().clone());
            let opts = VerifyOptions::strict_request().expected_did("did:sage:ethereum:0xabc");
            verifier
                .verify_request_with(&signed, Some(b"{}"), &opts)
                .unwrap();
            // same nonce again: replay
            assert!(verifier
                .verify_request_with(&signed, Some(b"{}"), &opts)
                .is_err());
            // tampered body
            let v2 = HttpVerifier::new(kp.public_key().clone());
            assert!(v2
                .verify_request_with(&signed, Some(b"{ }"), &opts)
                .is_err());
            // wrong DID expectation
            let v3 = HttpVerifier::new(kp.public_key().clone());
            assert!(v3
                .verify_request_with(
                    &signed,
                    Some(b"{}"),
                    &VerifyOptions::strict_request().expected_did("did:sage:ethereum:0xdef")
                )
                .is_err());
        }
    }

    #[test]
    fn response_bound_to_request() {
        let a = KeyPair::generate(KeyType::Ed25519).unwrap();
        let b = KeyPair::generate(KeyType::Ed25519).unwrap();
        let req = HttpSigner::new(a.clone())
            .with_key_id("did:sage:ethereum:0xabc")
            .sign_request(request(), Some(b"{}"))
            .unwrap();
        let resp = Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(())
            .unwrap();
        let body = br#"{"ok":true}"#;
        let signed = HttpSigner::new(b.clone())
            .with_key_id("did:sage:ethereum:0xbbb#key-1")
            .sign_response(resp, &req, Some(body))
            .unwrap();
        let input = signed.headers()["signature-input"].to_str().unwrap();
        assert!(input.contains("\"@method\";req") && input.contains("\"signature\";req"));
        let verifier = HttpVerifier::new(b.public_key().clone());
        verifier
            .verify_response(
                &signed,
                &req,
                Some(body),
                &VerifyOptions::strict_response().expected_did("did:sage:ethereum:0xbbb"),
            )
            .unwrap();
        // a different request does not verify
        let other = request();
        assert!(verifier
            .verify_response(
                &signed,
                &other,
                Some(body),
                &VerifyOptions::strict_response()
            )
            .is_err());
    }

    #[test]
    fn time_limits_are_inclusive() {
        let now = 1_788_609_600;
        let opts = VerifyOptions {
            max_clock_skew: Duration::from_secs(60),
            ..Default::default()
        };
        for (created, expires, accepted) in [
            (now, None, true),
            (now - 300, None, true),
            (now - 301, None, false),
            (now + 60, None, true),
            (now + 61, None, false),
            (i64::MIN, None, false),
            (i64::MAX, None, false),
            (now, Some(now), true),
            (now, Some(now - 1), false),
            (now, Some(i64::MIN), false),
            (now, Some(i64::MAX), true),
        ] {
            let params = SignatureParams {
                created: Some(created),
                expires,
                ..Default::default()
            };
            assert_eq!(
                check_times(&params, &opts, now).is_ok(),
                accepted,
                "{created} {expires:?}"
            );
        }
        assert!(check_times(&SignatureParams::default(), &opts, now).is_err());
    }
}
