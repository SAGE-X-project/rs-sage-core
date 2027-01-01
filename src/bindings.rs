//! What the C and the WebAssembly interface share: checks that get the time,
//! the record and every limit as arguments, because the host of these
//! interfaces cannot implement [`RecordResolver`] or [`Clock`].
//!
//! A fault of the host, such as a value that is missing or out of range, is
//! [`Error::InvalidInput`]. Whatever a peer can cause is a [`Rejection`].

use crate::clock::{self, Clock};
use crate::crypto::{KeyType, PublicKey};
use crate::did::record::{evaluate_within, MAX_RESOLUTION_AGE};
use crate::did::{
    verify_key_pop, Agent, CardVerifier, Did, RecordResolver, ResolvedRecord, VerifiedCard,
};
use crate::error::{Error, Result};
use crate::jcs::SignedObject;
use crate::rejection::{Reason, Rejection};
use crate::rfc9421::{
    Expect, HttpVerifier, MemoryReplayGuard, ReceivedSignature, ReplayError, ReplayGuard,
    Reservation, VerifierSettings,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use serde::de::{DeserializeOwned, IgnoredAny};
use std::sync::Arc;
use std::time::Duration;

fn invalid(detail: &str) -> Error {
    Error::InvalidInput(detail.into())
}

/// Read JSON that the host wrote around texts of a peer. A fault in the JSON is
/// one of the host; a text in it that is not Unicode is refused with `reason`.
pub(crate) fn from_json<T: DeserializeOwned>(json: &[u8], what: &str, reason: Reason) -> Result<T> {
    serde_json::from_slice(json).map_err(|e| {
        // This does not look at the characters of a text.
        if e.is_syntax() && serde_json::from_slice::<IgnoredAny>(json).is_ok() {
            Rejection::new(reason, format!("{what}: {e}")).into()
        } else {
            Error::InvalidInput(format!("{what}: {e}"))
        }
    })
}

/// The time that the host gives for one check.
#[derive(Clone, Copy)]
pub(crate) struct At(Duration);

impl At {
    /// From Unix seconds with their fraction. 0 means that the host did not set
    /// the time.
    pub fn new(now: f64) -> Result<Self> {
        Duration::try_from_secs_f64(now)
            .ok()
            .filter(|now| !now.is_zero())
            .map(At)
            .ok_or_else(|| invalid("now is missing or not a time"))
    }
}

impl Clock for At {
    fn now(&self) -> Result<Duration> {
        Ok(self.0)
    }
}

/// A registry record that the host has read.
pub(crate) struct GivenRecord {
    resolved: ResolvedRecord,
    max_age: Duration,
}

impl GivenRecord {
    /// `json` is the JSON form of [`Record`](crate::did::Record), `read_at` the
    /// time of the read in Unix seconds, and `max_age` how many seconds the
    /// record may be used for.
    pub fn parse(json: &[u8], read_at: i64, max_age: u64) -> Result<Self> {
        let record = from_json(json, "the record", Reason::Resolution)?;
        if read_at <= 0 {
            return Err(invalid("the time when the record was read is missing"));
        }
        if !(1..=MAX_RESOLUTION_AGE.as_secs()).contains(&max_age) {
            return Err(invalid("a record is used for 1 to 300 seconds"));
        }
        Ok(GivenRecord {
            resolved: ResolvedRecord { record, read_at },
            max_age: Duration::from_secs(max_age),
        })
    }

    /// What the record can be used for at `now`.
    pub fn evaluate(&self, did: &Did, now: At) -> std::result::Result<Agent, Rejection> {
        let ResolvedRecord { record, read_at } = &self.resolved;
        evaluate_within(did, record, *read_at, now.0, self.max_age)
    }
}

/// The record is compared with the DID that is asked for when it is evaluated.
impl RecordResolver for GivenRecord {
    fn resolve(&self, _: &Did) -> Result<ResolvedRecord> {
        Ok(self.resolved.clone())
    }
}

/// What the host expects of one message.
pub(crate) struct Expected {
    signer: Did,
    now: At,
    max_age: Duration,
    max_skew: Duration,
}

impl Expected {
    /// The signer as [`claimed_signer`] gives it or as it was sent, the time in
    /// Unix seconds and the limits in seconds.
    pub fn new(signer: &str, now: f64, max_age: u64, max_skew: u64) -> Result<Self> {
        Ok(Expected {
            signer: Did::from_host(signer)?,
            now: At::new(now)?,
            max_age: Duration::from_secs(max_age),
            max_skew: Duration::from_secs(max_skew),
        })
    }

    fn verifier(&self, key: &KeySource, guard: Arc<dyn ReplayGuard>) -> Result<HttpVerifier> {
        let (resolver, max_resolution_age): (Arc<dyn RecordResolver>, _) = match key {
            KeySource::Record(record) => (record.clone(), record.max_age),
            KeySource::Known(_) => (Arc::new(Unused), Duration::from_secs(1)),
        };
        let settings = VerifierSettings {
            max_age: self.max_age,
            max_clock_skew: self.max_skew,
            max_resolution_age,
            clock: Arc::new(self.now),
            ..VerifierSettings::default()
        };
        HttpVerifier::with_replay_guard(resolver, guard, settings)
    }
}

/// Where the key of the signer comes from.
pub(crate) enum KeySource {
    Record(Arc<GivenRecord>),
    /// The host knows that this is the key of the expected signer.
    Known(PublicKey),
}

/// The part of a verifier that a check does not reach. It refuses.
struct Unused;

impl RecordResolver for Unused {
    fn resolve(&self, _: &Did) -> Result<ResolvedRecord> {
        Err(invalid("there is no record"))
    }
}

impl ReplayGuard for Unused {
    fn reserve(&self, _: &Reservation<'_>) -> std::result::Result<(), ReplayError> {
        Err(ReplayError::Unavailable)
    }
}

/// The nonces of one process, for requests that come with their time.
pub(crate) struct Guard(Arc<MemoryReplayGuard>);

impl Guard {
    /// A guard that starts at `now`.
    pub fn new(now: f64, per_signer: usize, total: usize) -> Result<Self> {
        let clock = Arc::new(At::new(now)?);
        MemoryReplayGuard::with_limits(clock, per_signer, total).map(|guard| Guard(Arc::new(guard)))
    }
}

struct GuardAt(Arc<MemoryReplayGuard>, At);

impl ReplayGuard for GuardAt {
    fn reserve(&self, reservation: &Reservation<'_>) -> std::result::Result<(), ReplayError> {
        let elapsed = clock::elapsed().map_err(|_| ReplayError::Unavailable)?;
        self.0.reserve_at(reservation, self.1 .0, elapsed)
    }
}

/// Verify a request and reserve its nonce.
pub(crate) fn check_request(
    guard: &Guard,
    request: &Request<&[u8]>,
    expected: &Expected,
    key: &KeySource,
) -> Result<()> {
    let guard = GuardAt(guard.0.clone(), expected.now);
    let verifier = expected.verifier(key, Arc::new(guard))?;
    let (body, signer) = (request.body(), &expected.signer);
    let expect = Expect::from_signer(signer.clone());
    match key {
        KeySource::Record(_) => verifier.verify_request(request, body, &expect),
        KeySource::Known(key) => {
            verifier.verify_request_with_known_key(request, body, &expect, signer, key)
        }
    }?;
    Ok(())
}

/// Verify the response to `request`, which is the request as it was sent.
pub(crate) fn check_response(
    request: &Request<&[u8]>,
    response: &Response<&[u8]>,
    expected: &Expected,
    key: &KeySource,
) -> Result<()> {
    let verifier = expected.verifier(key, Arc::new(Unused))?;
    let (body, signer) = (response.body(), &expected.signer);
    let expect = Expect::from_signer(signer.clone());
    match key {
        KeySource::Record(_) => verifier.verify_response(response, body, request, signer, &expect),
        KeySource::Known(key) => {
            verifier.verify_response_with_known_key(response, body, request, &expect, signer, key)
        }
    }?;
    Ok(())
}

/// Verify the agent card of `wanted`.
pub(crate) fn check_card(
    card: &[u8],
    wanted: &Did,
    record: Arc<GivenRecord>,
    now: At,
) -> Result<VerifiedCard> {
    let max_age = record.max_age;
    let verifier = CardVerifier::new(record)
        .with_clock(Arc::new(now))
        .with_max_resolution_age(max_age)?;
    Ok(verifier.verify(card, Some(wanted))?)
}

/// The DID that the signature in `headers` names, in canonical form. Nothing is
/// verified: the host looks up the record of this DID and then checks the
/// message with it.
pub(crate) fn claimed_signer(headers: &HeaderMap) -> std::result::Result<String, Rejection> {
    let signature = ReceivedSignature::parse(headers, None)?;
    Ok(signature.signer(headers)?.did().to_string())
}

// ----- other things that a peer sends -----

/// A DID as a peer wrote it.
pub(crate) fn received_did(text: &[u8]) -> std::result::Result<Did, Rejection> {
    let refuse = |detail: String| Rejection::new(Reason::Identifier, detail);
    let text = std::str::from_utf8(text).map_err(|_| refuse("the DID is not UTF-8".into()))?;
    Did::parse(text).map_err(|e| refuse(e.to_string()))
}

/// Verify the proof of possession of a key of the record of `did`.
pub(crate) fn check_key_pop(
    did: &[u8],
    key_type: KeyType,
    key: &[u8],
    proof: &[u8],
) -> std::result::Result<(), Rejection> {
    let refuse = |detail: String| Rejection::new(Reason::KeyNotEligible, detail);
    let did = std::str::from_utf8(did).map_err(|_| refuse("the DID is not UTF-8".into()))?;
    verify_key_pop(did, key_type, key, proof).map_err(|e| refuse(e.to_string()))
}

/// The bytes that the signature in the member `signature` of `json` is over.
pub(crate) fn signed_bytes(
    json: &[u8],
    signature: &str,
) -> std::result::Result<Vec<u8>, Rejection> {
    SignedObject::receive(json)?
        .canonical_without(signature)
        .map_err(|e| Rejection::new(Reason::Malformed, e.to_string()))
}

/// The error for a record that a session does not open. What is not caused by
/// the record, such as a session that has expired, stays as it is.
pub(crate) fn unopened(error: Error) -> Error {
    let reason = match error {
        Error::InvalidInput(_) => Reason::Malformed,
        Error::CryptoError(_) => Reason::Signature,
        Error::Verification(_) => Reason::Replay,
        other => return other,
    };
    Rejection::new(reason, error.to_string()).into()
}

// ----- messages -----

fn malformed(detail: &'static str) -> Rejection {
    Rejection::new(Reason::Malformed, detail)
}

pub(crate) fn header_map<'a>(
    fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> std::result::Result<HeaderMap, Rejection> {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        else {
            return Err(malformed("a header field is not one of HTTP"));
        };
        headers
            .try_append(name, value)
            .map_err(|_| malformed("the message has too many header fields"))?;
    }
    Ok(headers)
}

pub(crate) fn request<'a>(
    method: &[u8],
    uri: &[u8],
    headers: HeaderMap,
    body: &'a [u8],
) -> std::result::Result<Request<&'a [u8]>, Rejection> {
    let method = Method::from_bytes(method).map_err(|_| malformed("the method is not a token"))?;
    // `Uri` would cut a fragment off.
    let uri = Some(uri)
        .filter(|uri| !uri.contains(&b'#'))
        .and_then(|uri| Uri::try_from(uri).ok())
        .ok_or_else(|| malformed("the target is not a URI without a fragment"))?;
    let mut request = Request::new(body);
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok(request)
}

pub(crate) fn response(
    status: i64,
    headers: HeaderMap,
    body: &[u8],
) -> std::result::Result<Response<&[u8]>, Rejection> {
    let status = u16::try_from(status)
        .ok()
        .and_then(|status| StatusCode::from_u16(status).ok())
        .ok_or_else(|| malformed("the status is not one of HTTP"))?;
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const DID: &str = "did:sage:ethereum:0xabc";

    fn record() -> Value {
        json!({
            "did": DID, "name": "a", "description": "b", "endpoint": "https://a.example",
            "capabilities": "{}", "owner": "0x1", "is_active": true, "public_kem_key": "00ff",
            "created_at": 1, "updated_at": 2,
            "keys": [{
                "type": 2, "key_data": "0a", "signature": "", "verified": true, "created_at": 3,
            }],
        })
    }

    fn parse(json: &str) -> Result<GivenRecord> {
        GivenRecord::parse(json.as_bytes(), 1000, 60)
    }

    fn is_fault_of_the_host<T>(result: Result<T>) -> bool {
        matches!(result, Err(Error::InvalidInput(_)))
    }

    #[test]
    fn a_record_as_json_has_every_member() {
        let given = parse(&record().to_string()).unwrap().resolved.record;
        assert_eq!((&*given.did, &*given.owner), (DID, "0x1"));
        assert_eq!(given.public_kem_key, [0, 0xff]);
        assert_eq!((given.created_at, given.updated_at), (1, 2));
        let key = &given.keys[0];
        assert_eq!(
            (key.key_type, &*key.key_data, key.verified),
            (2, &[10][..], true)
        );

        for member in record().as_object().unwrap().keys() {
            let mut json = record();
            json.as_object_mut().unwrap().remove(member);
            assert!(is_fault_of_the_host(parse(&json.to_string())), "{member}");
        }
        for member in record()["keys"][0].as_object().unwrap().keys() {
            let mut json = record();
            json["keys"][0].as_object_mut().unwrap().remove(member);
            assert!(is_fault_of_the_host(parse(&json.to_string())), "{member}");
        }
    }

    #[test]
    fn a_record_as_json_has_no_other_members_and_values() {
        for (member, value) in [
            ("role", json!("admin")),
            ("is_active", json!("true")),
            ("is_active", json!(1)),
            ("is_active", json!(null)),
            ("created_at", json!("1")),
            ("public_kem_key", json!("00FF")),
            ("public_kem_key", json!("0x00ff")),
            ("public_kem_key", json!("0")),
            ("keys", json!(null)),
        ] {
            let mut json = record();
            json[member] = value;
            assert!(is_fault_of_the_host(parse(&json.to_string())), "{json}");
        }
        for (member, value) in [
            ("role", json!("admin")),
            ("type", json!(256)),
            ("type", json!("1")),
            ("key_data", json!("0A")),
            ("signature", json!("0x")),
        ] {
            let mut json = record();
            json["keys"][0][member] = value;
            assert!(is_fault_of_the_host(parse(&json.to_string())), "{json}");
        }
        let text = record().to_string();
        let twice = text.replacen('{', r#"{"is_active":false,"#, 1);
        for json in ["", "null", "{}", "[]", &twice, &format!("{text} {text}")] {
            assert!(is_fault_of_the_host(parse(json)), "{json}");
        }
    }

    #[test]
    fn the_host_gives_every_time_and_limit() {
        for read_at in [0, -1, i64::MIN] {
            let given = GivenRecord::parse(record().to_string().as_bytes(), read_at, 60);
            assert!(is_fault_of_the_host(given), "{read_at}");
        }
        for (max_age, fault) in [(0, true), (1, false), (300, false), (301, true)] {
            let given = GivenRecord::parse(record().to_string().as_bytes(), 1, max_age);
            assert_eq!(is_fault_of_the_host(given), fault, "{max_age}");
        }
    }

    #[test]
    fn a_record_is_used_for_the_time_that_the_host_allows() {
        let given = parse(&record().to_string()).unwrap();
        let did = Did::parse(DID).unwrap();
        for (now, want) in [
            (999.9, Reason::ResolutionStale),
            // The record has no signing key, which is checked afterwards.
            (1000.0, Reason::KeyNotEligible),
            (1060.0, Reason::KeyNotEligible),
            (1060.001, Reason::ResolutionStale),
        ] {
            let refused = given.evaluate(&did, At::new(now).unwrap()).unwrap_err();
            assert_eq!(refused.reason(), want, "{now}");
        }
    }

    #[test]
    fn the_time_is_a_positive_number_of_seconds() {
        for now in [f64::NAN, f64::INFINITY, -1.0, -0.5, 0.0, 1e-12, 1e300] {
            assert!(is_fault_of_the_host(At::new(now)), "{now}");
        }
        assert_eq!(
            At::new(1000.25).unwrap().0,
            Duration::from_millis(1_000_250)
        );
    }

    #[test]
    fn a_message_has_the_syntax_of_http() {
        let made = |method: &str, uri: &str| {
            request(method.as_bytes(), uri.as_bytes(), HeaderMap::new(), b"").is_ok()
        };
        assert!(made("POST", "https://a.example/x?y=%23"));
        for (method, uri) in [
            ("", "https://a.example/"),
            ("PO ST", "https://a.example/"),
            ("POST", ""),
            ("POST", "https://a.example/#x"),
            ("POST", "https://a.example/a b"),
        ] {
            assert!(!made(method, uri), "{method} {uri}");
        }
        for (status, ok) in [
            (-1, false),
            (99, false),
            (100, true),
            (999, true),
            (65_736, false),
        ] {
            assert_eq!(
                response(status, HeaderMap::new(), b"").is_ok(),
                ok,
                "{status}"
            );
        }
        let lines: [(&[u8], &[u8]); 3] = [(b"X-A", b"1"), (b"x-b", b"\xe9"), (b"x-a", b"2")];
        let headers = header_map(lines).unwrap();
        assert_eq!(
            headers.get_all("x-a").iter().collect::<Vec<_>>(),
            ["1", "2"]
        );
        for line in [
            (&b"x a"[..], &b"1"[..]),
            (b"", b"1"),
            (b"x-a", b"1\r\nx-b: 2"),
        ] {
            assert!(header_map([line]).is_err());
        }
    }
}
