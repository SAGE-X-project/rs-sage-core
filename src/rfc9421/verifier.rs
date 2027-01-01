//! Verification of HTTP message signatures, in the order of sage-spec
//! `03-rfc9421.md` §5.

use super::base::{request_base, response_base, RequestParts, ResponseParts};
use super::digest::{check_body, check_size};
use super::replay::{MemoryReplayGuard, ReplayGuard, Reservation};
use super::target::is_normal_authority;
use super::{algorithm_for, ReceivedSignature, SignatureParams};
use crate::clock::{self, Clock, SystemClock};
use crate::crypto::{PublicKey, Signature, Verifier as _};
use crate::did::record::resolve_agent;
use crate::did::{Did, KeyRef, RecordResolver};
use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};
use http::{HeaderMap, Request, Response};
use std::sync::Arc;
use std::time::Duration;

/// The largest value of every duration in [`VerifierSettings`].
const MAX_SETTING: Duration = Duration::from_secs(300);

/// What a verifier accepts. No check can be switched off.
#[derive(Clone)]
pub struct VerifierSettings {
    /// Largest age of a signature: more than 0 and at most 300 seconds
    /// (default 300).
    pub max_age: Duration,
    /// How far `created` may be in the future: at most 300 seconds (default
    /// 60).
    pub max_clock_skew: Duration,
    /// How long a registry record may be used after it was read: more than 0
    /// and at most 300 seconds (default 60).
    pub max_resolution_age: Duration,
    /// The authorities that requests may be sent to, such as
    /// `agent-b.example` or `agent-b.example:8443`: lower-case, without the
    /// default port. Empty accepts any.
    pub authorities: Vec<String>,
    /// Where the time comes from (default [`SystemClock`]).
    pub clock: Arc<dyn Clock>,
}

impl Default for VerifierSettings {
    fn default() -> Self {
        VerifierSettings {
            max_age: MAX_SETTING,
            max_clock_skew: Duration::from_secs(60),
            max_resolution_age: Duration::from_secs(60),
            authorities: Vec::new(),
            clock: Arc::new(SystemClock),
        }
    }
}

impl VerifierSettings {
    fn check(&self) -> Result<()> {
        let refuse = |detail: &str| Err(Error::InvalidInput(detail.into()));
        let is_age = |age: Duration| age > Duration::ZERO && age <= MAX_SETTING;
        if !is_age(self.max_age) || !is_age(self.max_resolution_age) {
            return refuse("max_age and max_resolution_age must be in (0, 300] seconds");
        }
        if self.max_clock_skew > MAX_SETTING {
            return refuse("max_clock_skew must be at most 300 seconds");
        }
        if !self.authorities.iter().all(|a| is_normal_authority(a)) {
            return refuse("an authority is not in its normal form");
        }
        Ok(())
    }
}

/// What the caller expects of one message. An absent value is not checked.
#[derive(Debug, Clone, Default)]
pub struct Expect {
    /// The signer.
    pub did: Option<Did>,
    /// The `keyid`: the same DID and the same fragment.
    pub key_id: Option<KeyRef>,
    /// The label of the signature to verify. Other labels are then ignored;
    /// without it a message with more than one label is refused.
    pub label: Option<String>,
}

impl Expect {
    /// Expect a message of `did`.
    pub fn from_signer(did: Did) -> Self {
        Expect {
            did: Some(did),
            ..Expect::default()
        }
    }

    fn check(&self, key_id: &KeyRef) -> std::result::Result<(), Rejection> {
        let refuse = |detail| Err(Rejection::new(Reason::PeerMismatch, detail));
        if self.did.as_ref().is_some_and(|did| did != key_id.did()) {
            return refuse("keyid is not of the expected signer");
        }
        if self.key_id.as_ref().is_some_and(|expected| {
            expected.did() != key_id.did() || expected.fragment() != key_id.fragment()
        }) {
            return refuse("keyid is not the expected one");
        }
        Ok(())
    }
}

/// A message that passed every check. Only an [`HttpVerifier`] makes one.
#[derive(Debug, Clone)]
pub struct Verified {
    key_id: KeyRef,
    key: PublicKey,
    signature: ReceivedSignature,
}

impl Verified {
    /// The signer.
    pub fn signer(&self) -> &Did {
        self.key_id.did()
    }

    /// The `keyid`. Its fragment says nothing about the key that was used.
    pub fn key_id(&self) -> &KeyRef {
        &self.key_id
    }

    /// The key that verified the signature.
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The signature: its label, covered components and parameters. Header
    /// fields that are not covered are not verified.
    pub fn signature(&self) -> &ReceivedSignature {
        &self.signature
    }
}

/// Verifies signed requests and responses.
///
/// Answer every [`Rejection`] in the same way: status 401, the body
/// `authentication failed` and one constant `WWW-Authenticate` value.
///
/// ```
/// use sage_crypto_core::did::{Did, RecordResolver, ResolvedRecord};
/// use sage_crypto_core::rfc9421::{external_uri, Expect, HttpVerifier, VerifierSettings};
/// use sage_crypto_core::{Error, Result};
/// use std::sync::Arc;
///
/// struct Registry;
///
/// impl RecordResolver for Registry {
///     fn resolve(&self, did: &Did) -> Result<ResolvedRecord> {
///         // Read the registry of the chain here.
///         Err(Error::Other(format!("{did} is not registered")))
///     }
/// }
///
/// # fn main() -> Result<()> {
/// let settings = VerifierSettings {
///     authorities: vec!["agent-b.example".into()],
///     ..VerifierSettings::default()
/// };
/// // Make one when the process starts and keep it.
/// let verifier = HttpVerifier::new(Arc::new(Registry), settings)?;
///
/// // A server receives the path; the origin comes from its configuration.
/// let (body, mut request) = (b"{}", http::Request::new(()));
/// *request.uri_mut() = external_uri("https://agent-b.example", request.uri())?;
/// let refused = verifier
///     .verify_request(&request, body, &Expect::default())
///     .unwrap_err();
/// assert_eq!(refused.to_string(), "authentication failed");
/// assert_eq!(refused.reason().as_str(), "malformed"); // for the local log
/// # Ok(())
/// # }
/// ```
pub struct HttpVerifier {
    resolver: Arc<dyn RecordResolver>,
    guard: Arc<dyn ReplayGuard>,
    settings: VerifierSettings,
}

impl HttpVerifier {
    /// A verifier with a [`MemoryReplayGuard`] of its own. It refuses requests
    /// that were created before it was made, plus `max_clock_skew`, and accepts
    /// on average 27 requests per second of one signer and 218 in all; see
    /// [`MemoryReplayGuard::new`].
    pub fn new(resolver: Arc<dyn RecordResolver>, settings: VerifierSettings) -> Result<Self> {
        let guard = MemoryReplayGuard::new(settings.clock.clone())?;
        Self::with_replay_guard(resolver, Arc::new(guard), settings)
    }

    /// A verifier with a replay guard that the caller keeps or shares.
    pub fn with_replay_guard(
        resolver: Arc<dyn RecordResolver>,
        guard: Arc<dyn ReplayGuard>,
        settings: VerifierSettings,
    ) -> Result<Self> {
        settings.check()?;
        Ok(HttpVerifier {
            resolver,
            guard,
            settings,
        })
    }

    /// Verify a request and reserve its nonce, so that it is accepted once.
    ///
    /// The URI of `request` must be the one that the signer used (see
    /// [`external_uri`](super::external_uri)), and `body` the whole body as
    /// transferred; the body that `request` holds is not read.
    pub fn verify_request<B>(
        &self,
        request: &Request<B>,
        body: &[u8],
        expect: &Expect,
    ) -> std::result::Result<Verified, Rejection> {
        self.request(request, body, expect, |did| self.resolve(did))
    }

    /// [`HttpVerifier::verify_request`] with the key of `signer` that the
    /// caller knows, for example a P-256 key, which no registry record has.
    ///
    /// The registry is not read: nothing says that the agent is active or that
    /// it still has the key. Every other check is made.
    pub fn verify_request_with_known_key<B>(
        &self,
        request: &Request<B>,
        body: &[u8],
        expect: &Expect,
        signer: &Did,
        key: &PublicKey,
    ) -> std::result::Result<Verified, Rejection> {
        self.request(request, body, expect, |did| known_key(did, signer, key))
    }

    /// Verify the response of `responder` to the signed request `request`.
    ///
    /// `responder` is the agent that the request was sent to, taken from where
    /// its address came from and not from the response: a response that another
    /// agent signed is refused.
    ///
    /// `request` is the request as it was sent, with its signature and its body,
    /// and `body` the whole body of the response as transferred. A request that
    /// had a body but no `Content-Digest` is refused: nothing binds the
    /// response to that body. So is one that is not signed, that has two lines of
    /// a signature field, or whose body does not match its digest. Do not use a response that is refused or not
    /// signed. No nonce is reserved: the response covers the signature of the
    /// request.
    pub fn verify_response<B, R: AsRef<[u8]>>(
        &self,
        response: &Response<B>,
        body: &[u8],
        request: &Request<R>,
        responder: &Did,
        expect: &Expect,
    ) -> std::result::Result<Verified, Rejection> {
        let resolve = |did: &Did| match did == responder {
            true => self.resolve(did),
            false => Err(Rejection::new(
                Reason::PeerMismatch,
                "keyid is not of the responder",
            )),
        };
        self.response(response, body, request, expect, resolve)
    }

    /// [`HttpVerifier::verify_response`] with the key of the responder `signer`
    /// that the caller knows. As with
    /// [`HttpVerifier::verify_request_with_known_key`], the registry is not
    /// read.
    pub fn verify_response_with_known_key<B, R: AsRef<[u8]>>(
        &self,
        response: &Response<B>,
        body: &[u8],
        request: &Request<R>,
        expect: &Expect,
        signer: &Did,
        key: &PublicKey,
    ) -> std::result::Result<Verified, Rejection> {
        let known = |did: &Did| known_key(did, signer, key);
        self.response(response, body, request, expect, known)
    }

    fn request<B>(
        &self,
        request: &Request<B>,
        body: &[u8],
        expect: &Expect,
        key: impl FnOnce(&Did) -> std::result::Result<PublicKey, Rejection>,
    ) -> std::result::Result<Verified, Rejection> {
        check_size(body)?;
        let parts = RequestParts::new(request, body);
        let signature = ReceivedSignature::parse(parts.headers, expect.label.as_deref())?;
        let base = request_base(&signature, &parts)?;
        let key_id = signature.signer(parts.headers)?;
        expect.check(&key_id)?;
        self.check_authority(request.uri())?;
        let key = key(key_id.did())?;
        let verified = Verified {
            key_id,
            key,
            signature,
        };
        self.check(&verified, &base, parts.headers, body)?;
        self.reserve(&verified)?;
        Ok(verified)
    }

    fn response<B, R: AsRef<[u8]>>(
        &self,
        response: &Response<B>,
        body: &[u8],
        request: &Request<R>,
        expect: &Expect,
        key: impl FnOnce(&Did) -> std::result::Result<PublicKey, Rejection>,
    ) -> std::result::Result<Verified, Rejection> {
        check_size(body)?;
        let parts = ResponseParts::new(response, body);
        let signature = ReceivedSignature::parse(parts.headers, expect.label.as_deref())?;
        let asked = RequestParts::new(request, request.body().as_ref());
        let base = response_base(&signature, &parts, &asked)?;
        let key_id = signature.signer(parts.headers)?;
        expect.check(&key_id)?;
        let key = key(key_id.did())?;
        let verified = Verified {
            key_id,
            key,
            signature,
        };
        self.check(&verified, &base, parts.headers, body)?;
        Ok(verified)
    }

    /// The end of step 3, for requests.
    fn check_authority(&self, uri: &http::Uri) -> std::result::Result<(), Rejection> {
        let allowed = &self.settings.authorities;
        let authority = uri.authority().map(|authority| authority.as_str());
        if allowed.is_empty() || allowed.iter().any(|a| Some(a.as_str()) == authority) {
            Ok(())
        } else {
            Err(Rejection::new(
                Reason::PeerMismatch,
                "the authority is not an expected one",
            ))
        }
    }

    /// Step 4: the key that the registry record of `did` gives.
    fn resolve(&self, did: &Did) -> std::result::Result<PublicKey, Rejection> {
        let (agent, _) = resolve_agent(
            &*self.resolver,
            did,
            &*self.settings.clock,
            self.settings.max_resolution_age,
        )?;
        Ok(agent.signing_key().clone())
    }

    /// Steps 5 to 7.
    fn check(
        &self,
        message: &Verified,
        base: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> std::result::Result<(), Rejection> {
        self.check_time(message.signature.params())?;
        check_signature(&message.key, &message.signature, base)?;
        check_body(headers, body)
    }

    /// Step 5.
    fn check_time(&self, params: &SignatureParams) -> std::result::Result<(), Rejection> {
        let refuse = |reason, detail| Err(Rejection::new(reason, detail));
        let now = clock::read(&*self.settings.clock)?;
        let Some(created) = params.created.map(since_epoch) else {
            return refuse(Reason::Parameters, "the signature has no created");
        };
        if now.saturating_sub(created) > self.settings.max_age {
            return refuse(Reason::Stale, "created is too long ago");
        }
        if created.saturating_sub(now) > self.settings.max_clock_skew {
            return refuse(Reason::Future, "created is too far in the future");
        }
        match params.expires.map(since_epoch) {
            Some(expires) if expires <= created => {
                refuse(Reason::Expired, "expires is not after created")
            }
            Some(expires) if now >= expires => refuse(Reason::Expired, "expires has passed"),
            _ => Ok(()),
        }
    }

    /// Step 8. The time is checked again: the steps before take time, and a
    /// nonce is kept only as long as its signature can be accepted.
    fn reserve(&self, message: &Verified) -> std::result::Result<(), Rejection> {
        let params = message.signature.params();
        self.check_time(params)?;
        let (Some(nonce), Some(created)) = (params.nonce.as_deref(), params.created) else {
            return Err(Rejection::new(
                Reason::Parameters,
                "the signature has no nonce or no created",
            ));
        };
        Ok(self.guard.reserve(&Reservation {
            signer: message.signer(),
            nonce,
            created,
            max_clock_skew: self.settings.max_clock_skew,
        })?)
    }
}

/// Unix seconds as they were read, which are not negative.
fn since_epoch(seconds: i64) -> Duration {
    Duration::from_secs(seconds.try_into().unwrap_or(0))
}

fn known_key(
    did: &Did,
    signer: &Did,
    key: &PublicKey,
) -> std::result::Result<PublicKey, Rejection> {
    if did == signer {
        Ok(key.clone())
    } else {
        Err(Rejection::new(
            Reason::KeyNotEligible,
            "the known key is not one of the DID of keyid",
        ))
    }
}

/// Step 6.
fn check_signature(
    key: &PublicKey,
    signature: &ReceivedSignature,
    base: &str,
) -> std::result::Result<(), Rejection> {
    let algorithm = algorithm_for(key.key_type()).identifier();
    let named = signature.params().alg.as_deref();
    if named.is_some_and(|alg| alg != algorithm) {
        return Err(Rejection::new(
            Reason::Algorithm,
            "alg is not the algorithm of the key",
        ));
    }
    Signature::from_bytes(key.key_type(), signature.signature())
        .and_then(|bytes| key.verify(base.as_bytes(), &bytes))
        .map_err(|_| Rejection::new(Reason::Signature, "the signature does not verify"))
}
