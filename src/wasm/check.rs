//! WASM bindings that check what a peer sent, with the registry record of the
//! peer: HTTP messages (sage-spec 03), agent cards (07) and the record itself
//! (06 §3.1).
//!
//! The package reads no registry and no clock. The host reads the record and
//! passes it with the time of the read and the present time. Nothing has a
//! default: a value that is missing or out of range throws an error without a
//! `reason`.
//!
//! Everything that a peer can cause throws an error with a `reason` and the
//! message `authentication failed`. Answer it in one way, status 401 and that
//! message, and use nothing of the HTTP message. `reason` and `detail` are for
//! the local log.

use super::http::headers_from_json;
use super::*;
use crate::bindings::{self, At, Expected, GivenRecord, Guard, KeySource};
use crate::did::{Agent, Did};
use crate::jcs::SignedObject;
use std::sync::Arc;

/// Unix seconds.
fn seconds(value: f64, what: &str) -> WasmResult<i64> {
    whole(value, what).map(|seconds| seconds as i64)
}

/// The nonces that were used. Make one when the process starts and use it for
/// every request.
#[wasm_bindgen]
pub struct WasmReplayGuard {
    inner: Guard,
}

#[wasm_bindgen]
impl WasmReplayGuard {
    /// A guard that holds at most `perSigner` nonces of one signer and `total`
    /// nonces in all, each until 600 seconds after `created`. A request for
    /// which there is no room is refused, so for `n` requests per second the
    /// limit is `600 * n`: 16384 and 131072 allow about 27 per second of one
    /// signer and 218 in all.
    ///
    /// `now` is the present in Unix seconds with their fraction
    /// (`Date.now() / 1000`). The guard knows nothing of the time before, so it refuses requests that were created before `now` plus
    /// `maxSkew`.
    #[wasm_bindgen(constructor)]
    pub fn new(now: f64, per_signer: f64, total: f64) -> WasmResult<WasmReplayGuard> {
        let limit = |value, what| {
            usize::try_from(whole(value, what)?)
                .map_err(|_| WasmError::new(format!("{what} is too large")))
        };
        let (per_signer, total) = (limit(per_signer, "perSigner")?, limit(total, "total")?);
        let inner = Guard::new(now, per_signer, total)?;
        Ok(WasmReplayGuard { inner })
    }
}

/// What the host expects of one message.
#[wasm_bindgen]
pub struct WasmHttpCheck {
    inner: Expected,
}

#[wasm_bindgen]
impl WasmHttpCheck {
    /// `expectedDid` is the signer; a server that does not know it yet asks
    /// `claimedSigner`. `now` is the present in Unix seconds with their fraction
    /// (`Date.now() / 1000`), `maxAge` the largest age of a signature (1 to 300 seconds, 300 is usual) and `maxSkew`
    /// how far `created` may be in the future (0 to 300 seconds, 60 is usual).
    #[wasm_bindgen(constructor)]
    pub fn new(
        expected_did: &str,
        now: f64,
        max_age: f64,
        max_skew: f64,
    ) -> WasmResult<WasmHttpCheck> {
        let inner = Expected::new(
            expected_did,
            now,
            whole(max_age, "maxAge")?,
            whole(max_skew, "maxSkew")?,
        )?;
        Ok(WasmHttpCheck { inner })
    }
}

/// A registry record that the host has read.
#[wasm_bindgen]
pub struct WasmRecord {
    inner: Arc<GivenRecord>,
}

#[wasm_bindgen]
impl WasmRecord {
    /// `json` is an object with exactly these members, as the registry returned
    /// them: the strings `did`, `name`, `description`, `endpoint`,
    /// `capabilities` (the JSON text as stored) and `owner`, the boolean
    /// `is_active`, `public_kem_key` in hex (`""` when it is not set),
    /// `created_at` and `updated_at` in Unix seconds, and the array `keys` of
    /// objects with `type` (0 secp256k1, 1 Ed25519, 2 X25519; these are the
    /// codes of the registry and not those of `WasmKeyType`), `key_data` and
    /// `signature` in hex, the boolean `verified` and `created_at`. Hex is in
    /// lower case.
    ///
    /// `readAt` is when the registry was read, in Unix seconds rounded down, and
    /// `maxAge`
    /// how many seconds the record may be used for after that (1 to 300, 60 is
    /// usual).
    #[wasm_bindgen(constructor)]
    pub fn new(json: &str, read_at: f64, max_age: f64) -> WasmResult<WasmRecord> {
        let (read_at, max_age) = (seconds(read_at, "readAt")?, whole(max_age, "maxAge")?);
        let inner = GivenRecord::parse(json.as_bytes(), read_at, max_age)?;
        Ok(WasmRecord {
            inner: Arc::new(inner),
        })
    }
}

impl WasmRecord {
    fn key(&self) -> KeySource {
        KeySource::Record(self.inner.clone())
    }
}

/// An active agent with the keys of its record.
#[wasm_bindgen]
pub struct WasmAgent {
    inner: Agent,
}

#[wasm_bindgen]
impl WasmAgent {
    /// The DID in canonical form.
    #[wasm_bindgen(getter)]
    pub fn did(&self) -> String {
        self.inner.did().to_string()
    }

    /// The one key that verifies signatures of this agent.
    #[wasm_bindgen(getter, js_name = signingKey)]
    pub fn signing_key(&self) -> WasmPublicKey {
        WasmPublicKey {
            inner: self.inner.signing_key().clone(),
        }
    }

    /// The X25519 key for HPKE, if the agent has one.
    #[wasm_bindgen(getter, js_name = kemKey)]
    pub fn kem_key(&self) -> Option<Vec<u8>> {
        self.inner.kem_key().map(|key| key.to_vec())
    }
}

/// The DID that the signature in the headers names, in canonical form. Nothing
/// is verified: read the record of this DID, then check the message with it.
///
/// Use it for requests. A client knows who answers its request and expects that
/// DID in `checkResponse`, not the one that the response names.
#[wasm_bindgen(js_name = claimedSigner)]
pub fn claimed_signer(headers_json: &str) -> WasmResult<String> {
    let headers = http::header_map(&headers_from_json(headers_json)?)?;
    Ok(bindings::claimed_signer(&headers)?)
}

/// Verify a signed request with the record of its signer and use up its nonce.
///
/// The request is verified only when nothing is thrown. Else use nothing of it
/// and answer with the status 401 and the body `authentication failed`. The
/// `reason` and the `detail` of the error are for the local log; do not send
/// them to the peer. An error without a `reason` is a fault of the host.
///
/// The URL of `request` is the one that the signer used: the origin that the
/// host is configured with and the path as received. Do not take it from the
/// `Host` header.
#[wasm_bindgen(js_name = checkRequest)]
pub fn check_request(
    guard: &WasmReplayGuard,
    request: &WasmHttpRequest,
    check: &WasmHttpCheck,
    record: &WasmRecord,
) -> WasmResult<()> {
    let request = request.parts()?;
    bindings::check_request(&guard.inner, &request, &check.inner, &record.key())?;
    Ok(())
}

/// `checkRequest` with the key of the expected signer that the host knows by
/// other means, for example a P-256 key, which no record has. Nothing says that
/// the agent is active or still has the key. Every other check is made.
#[wasm_bindgen(js_name = checkRequestWithKnownKey)]
pub fn check_request_with_known_key(
    guard: &WasmReplayGuard,
    request: &WasmHttpRequest,
    check: &WasmHttpCheck,
    key: &WasmPublicKey,
) -> WasmResult<()> {
    let (request, key) = (request.parts()?, KeySource::Known(key.inner.clone()));
    bindings::check_request(&guard.inner, &request, &check.inner, &key)?;
    Ok(())
}

/// Verify the signed response to `request` with the record of its signer.
/// `request` is the request as it was sent, with its signature and its body.
#[wasm_bindgen(js_name = checkResponse)]
pub fn check_response(
    request: &WasmHttpRequest,
    response: &WasmHttpResponse,
    check: &WasmHttpCheck,
    record: &WasmRecord,
) -> WasmResult<()> {
    let (request, response) = (request.parts()?, response.parts()?);
    bindings::check_response(&request, &response, &check.inner, &record.key())?;
    Ok(())
}

/// `checkResponse` with the key of the expected signer that the host knows by
/// other means; see `checkRequestWithKnownKey`.
#[wasm_bindgen(js_name = checkResponseWithKnownKey)]
pub fn check_response_with_known_key(
    request: &WasmHttpRequest,
    response: &WasmHttpResponse,
    check: &WasmHttpCheck,
    key: &WasmPublicKey,
) -> WasmResult<()> {
    let (request, response) = (request.parts()?, response.parts()?);
    let key = KeySource::Known(key.inner.clone());
    bindings::check_response(&request, &response, &check.inner, &key)?;
    Ok(())
}

/// Decide what the record that was read for `did` can be used for at `now`
/// (Unix seconds), and give the agent with its keys. It throws for a record of
/// another DID, of an inactive agent, over the size limits, too old, or without
/// a signing key.
#[wasm_bindgen(js_name = evaluateRecord)]
pub fn evaluate_record(did: &str, record: &WasmRecord, now: f64) -> WasmResult<WasmAgent> {
    let now = At::new(now)?;
    let inner = record.inner.evaluate(&Did::from_host(did)?, now)?;
    Ok(WasmAgent { inner })
}

/// Verify the agent card of `wantedDid` with the record of that agent at `now`
/// (Unix seconds), and give the agent.
///
/// `card` has the bytes as they were received, such as
/// `new Uint8Array(await response.arrayBuffer())`. Do not use `text()`, which
/// drops a byte order mark and replaces what is not UTF-8.
///
/// It throws unless the parts of the card agree with each other, its proof
/// verifies, and the record is of an active agent, lists the key of the proof
/// as an eligible key and has the same endpoint. Use the keys of the returned
/// agent and the endpoint of the record, not those of the card.
#[wasm_bindgen(js_name = verifyAgentCard)]
pub fn verify_agent_card(
    card: &Uint8Array,
    wanted_did: &str,
    record: &WasmRecord,
    now: f64,
) -> WasmResult<WasmAgent> {
    let card = bytes_within(card, "the card", SignedObject::check_length)?;
    checked_card(card, wanted_did, record, now)
}

fn checked_card(
    card: Result<Vec<u8>, Rejection>,
    wanted_did: &str,
    record: &WasmRecord,
    now: f64,
) -> WasmResult<WasmAgent> {
    let (now, wanted) = (At::new(now)?, Did::from_host(wanted_did)?);
    let card = bindings::check_card(&card?, &wanted, record.inner.clone(), now)?;
    Ok(WasmAgent {
        inner: card.agent().clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::{generate_key_pop, sign_card, Record, ResolvedRecord};
    use serde_json::{json, Value};

    const DID: &str = "did:sage:ethereum:0xabc";
    const OTHER: &str = "did:sage:ethereum:0xb0b";
    const ENDPOINT: &str = "https://agent-a.example/a2a";
    const NOW: f64 = 1_788_609_600.0;
    const MISSING: f64 = f64::NAN;

    fn record(key: &WasmKeyPair) -> Value {
        json!({
            "did": DID, "name": "a", "description": "", "endpoint": ENDPOINT,
            "capabilities": "", "owner": "", "is_active": true, "public_kem_key": "",
            "created_at": 1, "updated_at": 1,
            "keys": [{
                "type": 1, "key_data": key.export_public_key_hex(),
                "signature": hex::encode(generate_key_pop(DID, &key.inner).unwrap()),
                "verified": false, "created_at": 1,
            }],
        })
    }

    fn given(record: &Value, read_at: f64) -> WasmRecord {
        WasmRecord::new(&record.to_string(), read_at, 60.0).unwrap()
    }

    fn empty() -> Result<Vec<u8>, Rejection> {
        Ok(Vec::new())
    }

    fn reason<T>(result: WasmResult<T>) -> Option<String> {
        let error = result.err()?;
        let refused = error.reason().is_some();
        assert_eq!(refused, error.message() == "authentication failed");
        assert_eq!(refused, error.detail().is_some());
        Some(error.reason().unwrap_or_else(|| "fault of the host".into()))
    }

    #[test]
    fn a_missing_number_is_a_fault_of_the_host() {
        for value in [MISSING, -1.0, 0.5, f64::INFINITY, 1e16] {
            assert!(whole(value, "x").is_err(), "{value}");
            assert!(WasmReplayGuard::new(NOW, value, 1.0).is_err(), "{value}");
            assert!(WasmReplayGuard::new(NOW, 1.0, value).is_err(), "{value}");
            assert!(WasmHttpCheck::new(DID, NOW, value, 1.0).is_err(), "{value}");
            assert!(WasmHttpCheck::new(DID, NOW, 1.0, value).is_err(), "{value}");
            assert!(
                WasmHttpResponse::with_body(value, "[]", empty()).is_err(),
                "{value}"
            );
        }
        assert_eq!(whole(0.0, "x").unwrap(), 0);
        for now in [MISSING, -1.0, 0.0, f64::INFINITY] {
            assert!(WasmReplayGuard::new(now, 1.0, 1.0).is_err(), "{now}");
            assert!(WasmHttpCheck::new(DID, now, 1.0, 1.0).is_err(), "{now}");
        }
        assert!(WasmHttpCheck::new("key-1", NOW, 1.0, 1.0).is_err());
        assert!(WasmHttpCheck::new(DID, NOW, 300.0, 60.0).is_ok());
    }

    #[test]
    fn a_card_is_that_of_the_wanted_agent() {
        let key = WasmKeyPair::generate_ed25519().unwrap();
        let json = record(&key);
        let resolved = ResolvedRecord {
            record: serde_json::from_value::<Record>(json.clone()).unwrap(),
            read_at: NOW as i64,
        };
        let clock = At::new(NOW).unwrap();
        let card = sign_card(&resolved, &key.inner, &clock).unwrap();
        let (record, old) = (given(&json, NOW), given(&json, NOW - 61.0));
        let checked = |wanted: &str, record: &WasmRecord, now| {
            checked_card(Ok(card.clone().into()), wanted, record, now)
        };
        let agent = checked(DID, &record, NOW).unwrap();
        assert_eq!(agent.did(), DID);
        assert_eq!(agent.signing_key().to_hex(), key.export_public_key_hex());
        assert!(agent.kem_key().is_none());
        for (wanted, record, now, want) in [
            (OTHER, &record, NOW, "peer_mismatch"),
            (DID, &old, NOW, "resolution_stale"),
            (DID, &record, NOW - 1.0, "resolution_stale"),
            (DID, &record, NOW + 60.001, "resolution_stale"),
            ("key-1", &record, NOW, "fault of the host"),
            (DID, &record, MISSING, "fault of the host"),
        ] {
            let refused = reason(checked(wanted, record, now));
            assert_eq!(refused.as_deref(), Some(want));
        }
        assert!(evaluate_record(DID, &record, NOW).is_ok());
        let refused = reason(evaluate_record(OTHER, &record, NOW));
        assert_eq!(refused.as_deref(), Some("resolution"));
    }

    #[test]
    fn a_message_is_from_the_expected_signer() {
        let key = WasmKeyPair::generate_ed25519().unwrap();
        let now = crate::clock::read(&crate::SystemClock).unwrap().as_secs() as f64;
        let record = given(&record(&key), now);
        let mut signer = WasmHttpSigner::new(&key);
        signer.set_key_id(DID);
        let url = "https://agent-b.example/";
        let asked = WasmHttpRequest::with_body("GET", url, "[]", empty()).unwrap();
        let lines = signer.sign_request(&asked).unwrap();
        assert_eq!(claimed_signer(&lines).unwrap(), DID);
        let asked = WasmHttpRequest::with_body("GET", url, &lines, empty()).unwrap();
        let answer = WasmHttpResponse::with_body(200.0, "[]", empty()).unwrap();
        let lines = signer.sign_response(&asked, &answer).unwrap();
        let answer = WasmHttpResponse::with_body(200.0, &lines, empty()).unwrap();
        let guard = WasmReplayGuard::new(now - 3600.0, 1.0, 1.0).unwrap();
        let public = key.get_public_key();
        for (did, want) in [(OTHER, Some("peer_mismatch")), (DID, None)] {
            let check = WasmHttpCheck::new(did, now, 300.0, 60.0).unwrap();
            let refused = reason(check_request(&guard, &asked, &check, &record));
            assert_eq!(refused.as_deref(), want);
            let refused = reason(check_response(&asked, &answer, &check, &record));
            assert_eq!(refused.as_deref(), want);
            if want.is_some() {
                let key = &public;
                let refused = reason(check_request_with_known_key(&guard, &asked, &check, key));
                assert_eq!(refused.as_deref(), want);
            }
            let refused = reason(check_response_with_known_key(
                &asked, &answer, &check, &public,
            ));
            assert_eq!(refused.as_deref(), want);
        }
        let check = WasmHttpCheck::new(DID, now, 300.0, 60.0).unwrap();
        let refused = reason(check_request_with_known_key(
            &guard, &asked, &check, &public,
        ));
        assert_eq!(refused.as_deref(), Some("replay"));
    }
}
