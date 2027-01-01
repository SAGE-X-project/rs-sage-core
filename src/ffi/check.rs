//! FFI functions that check what a peer sent, with the registry record of the
//! peer: HTTP messages (sage-spec 03), agent cards (07) and the record itself
//! (06 §3.1).
//!
//! The library reads no registry and no clock. The host reads the record and
//! passes it with the time of the read and the present time. Nothing has a
//! default: a value that is missing (NULL or 0) or out of range gives
//! `InvalidInput`.
//!
//! Everything that a peer can cause gives `VerificationFailed`. Answer it in
//! one way, status 401 and the body `authentication failed`, and use nothing of
//! the message. `sage_last_error` then has the reason for the local log, such
//! as `stale: created is too long ago`. Never send it to the peer.

use super::http::{bytes_at, c_str, header_lines, request_of, response_of};
use super::spec::{input, write_out};
use super::*;
use crate::bindings::{self, At, Expected, GivenRecord, Guard, KeySource};
use crate::did::Did;
use crate::error::Result;
use std::sync::Arc;

/// The nonces that were used. Make one with `sage_replay_guard_new` when the
/// process starts and use it for every request; several threads may use it at
/// the same time.
pub struct SageReplayGuard {
    inner: Guard,
}

/// What the host expects of one message
#[repr(C)]
pub struct SageHttpCheck {
    /// The DID of the signer. A server that does not know it yet asks
    /// `sage_http_claimed_signer`
    pub expected_did: *const c_char,
    /// The present, in Unix seconds with their fraction. Every limit is exact to
    /// the precision of this value
    pub now: f64,
    /// Largest age of a signature in seconds, 1 to 300 (300 is usual)
    pub max_age: u64,
    /// How many seconds `created` may be in the future, 0 to 300 (60 is usual)
    pub max_skew: u64,
}

/// A registry record that the host has read
///
/// `json` is an object with exactly these members, as the registry returned
/// them: the strings `did`, `name`, `description`, `endpoint`, `capabilities`
/// (the JSON text as stored) and `owner`, the boolean `is_active`,
/// `public_kem_key` in hex (`""` when it is not set), `created_at` and
/// `updated_at` in Unix seconds, and the array `keys` of objects with `type`
/// (0 secp256k1, 1 Ed25519, 2 X25519; these are the codes of the registry and
/// not those of `SageKeyType`), `key_data` and `signature` in hex, the boolean
/// `verified` and `created_at`. Hex is in lower case.
#[repr(C)]
pub struct SageRecord {
    /// The record as JSON
    pub json: *const c_uchar,
    /// Length of `json`
    pub json_len: size_t,
    /// When the registry was read, in Unix seconds, rounded down. A cache keeps
    /// the time of the read
    pub read_at: i64,
    /// How many seconds the record may be used for after that, 1 to 300 (60 is
    /// usual)
    pub max_age: u64,
}

/// The keys of an active agent
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SageAgentKeys {
    /// Type of the signing key
    pub signing_key_type: SageKeyType,
    /// The signing key: 32 bytes for Ed25519, 65 bytes for secp256k1
    pub signing_key: [c_uchar; 65],
    /// Length of the signing key
    pub signing_key_len: size_t,
    /// Whether the agent has a KEM key
    pub has_kem_key: bool,
    /// The X25519 key for HPKE, when `has_kem_key` is true
    pub kem_key: [c_uchar; 32],
}

const NO_KEYS: SageAgentKeys = SageAgentKeys {
    signing_key_type: SageKeyType::Ed25519,
    signing_key: [0; 65],
    signing_key_len: 0,
    has_kem_key: false,
    kem_key: [0; 32],
};

fn code(result: Result<()>) -> SageResult {
    match result {
        Ok(()) => SageErrorCode::Success.into(),
        Err(e) => fail(e),
    }
}

fn missing(what: &str) -> Error {
    Error::InvalidInput(format!("{what} is missing"))
}

unsafe fn did_of(did: *const c_char) -> Result<Did> {
    Did::from_host(c_str(did).ok_or_else(|| missing("the DID"))?)
}

unsafe fn record_of(record: *const SageRecord) -> Result<Arc<GivenRecord>> {
    let record = record.as_ref().ok_or_else(|| missing("the record"))?;
    if record.json.is_null() {
        return Err(missing("the JSON of the record"));
    }
    let json = input(record.json, record.json_len);
    GivenRecord::parse(json, record.read_at, record.max_age).map(Arc::new)
}

unsafe fn known_key(key: *const SagePublicKey) -> Result<KeySource> {
    let key = key.as_ref().ok_or_else(|| missing("the key"))?;
    Ok(KeySource::Known(key.inner.clone()))
}

unsafe fn expected_of(check: *const SageHttpCheck) -> Result<Expected> {
    let check = check.as_ref().ok_or_else(|| missing("the check"))?;
    let did = c_str(check.expected_did).ok_or_else(|| missing("expected_did"))?;
    Expected::new(did, check.now, check.max_age, check.max_skew)
}

unsafe fn check_request(
    guard: *const SageReplayGuard,
    request: *const SageHttpRequest,
    check: *const SageHttpCheck,
    key: Result<KeySource>,
) -> Result<()> {
    let guard = guard.as_ref().ok_or_else(|| missing("the replay guard"))?;
    let request = request.as_ref().ok_or_else(|| missing("the request"))?;
    let (expected, key) = (expected_of(check)?, key?);
    bindings::check_request(&guard.inner, &request_of(request)?, &expected, &key)
}

unsafe fn check_response(
    request: *const SageHttpRequest,
    response: *const SageHttpResponse,
    check: *const SageHttpCheck,
    key: Result<KeySource>,
) -> Result<()> {
    let request = request.as_ref().ok_or_else(|| missing("the request"))?;
    let response = response.as_ref().ok_or_else(|| missing("the response"))?;
    let (expected, key) = (expected_of(check)?, key?);
    let (request, response) = (request_of(request)?, response_of(response)?);
    bindings::check_response(&request, &response, &expected, &key)
}

unsafe fn keys_of(
    did: *const c_char,
    record: *const SageRecord,
    now: f64,
) -> Result<SageAgentKeys> {
    let agent = record_of(record)?.evaluate(&did_of(did)?, At::new(now)?)?;
    let bytes = agent.signing_key().to_bytes();
    let mut keys = SageAgentKeys {
        signing_key_type: agent.signing_key().key_type().into(),
        signing_key_len: bytes.len(),
        has_kem_key: agent.kem_key().is_some(),
        kem_key: agent.kem_key().copied().unwrap_or_default(),
        ..NO_KEYS
    };
    keys.signing_key[..bytes.len()].copy_from_slice(&bytes);
    Ok(keys)
}

unsafe fn check_card(
    card: Result<&[u8]>,
    wanted: *const c_char,
    record: *const SageRecord,
    now: f64,
) -> Result<()> {
    bindings::check_card(card?, &did_of(wanted)?, record_of(record)?, At::new(now)?)?;
    Ok(())
}

/// Create a replay guard that holds at most `per_signer` nonces of one signer
/// and `total` nonces in all, each until 600 seconds after `created`. A request
/// for which there is no room is refused, so for `n` requests per second the
/// limit is `600 * n`: 16384 and 131072 allow about 27 per second of one signer
/// and 218 in all.
///
/// `now` is the present in Unix seconds with their fraction. The guard knows
/// nothing of the time before, so it refuses requests that were created before
/// `now` plus `max_skew`.
///
/// # Safety
/// `out` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn sage_replay_guard_new(
    now: f64,
    per_signer: size_t,
    total: size_t,
    out: *mut *mut SageReplayGuard,
) -> SageResult {
    if out.is_null() {
        return fail(missing("the output"));
    }
    *out = ptr::null_mut();
    code(Guard::new(now, per_signer, total).map(|inner| {
        *out = Box::into_raw(Box::new(SageReplayGuard { inner }));
    }))
}

/// Free a replay guard.
///
/// # Safety
/// `guard` must have been returned by `sage_replay_guard_new` or be NULL.
#[no_mangle]
pub unsafe extern "C" fn sage_replay_guard_free(guard: *mut SageReplayGuard) {
    if !guard.is_null() {
        let _ = Box::from_raw(guard);
    }
}

/// The DID that the signature in `headers` names, in canonical form and
/// without NUL. It has at most 261 bytes. Nothing is verified: read the record
/// of this DID, then check the message with it.
///
/// Use it for requests. A client knows who answers its request and gives
/// that DID to `sage_http_check_response`, not the one that the response names.
///
/// # Safety
/// `headers` must point to `headers_count` entries; buffer convention for `out`.
#[no_mangle]
pub unsafe extern "C" fn sage_http_claimed_signer(
    headers: *const SageHttpHeader,
    headers_count: size_t,
    out: *mut c_uchar,
    out_len: *mut size_t,
) -> SageResult {
    let signer = header_lines(headers, headers_count)
        .and_then(|lines| Ok(bindings::claimed_signer(&bindings::header_map(lines)?)?));
    match signer {
        Ok(did) => write_out(did.as_bytes(), out, out_len),
        Err(e) => fail(e),
    }
}

/// Verify a signed request with the record of its signer and use up its nonce.
///
/// The request is verified only when the result is `Success`. When it is not,
/// use nothing of the request and answer with the status 401 and the body
/// `authentication failed`. Then `sage_last_error` has the reason for the local
/// log, such as `stale: created is too long ago`; do not send it to the peer.
/// `VerificationFailed` means that the request or the record is refused, and
/// `InvalidInput` that an argument is missing or out of range: no argument has
/// a default.
///
/// `request->uri` is the URI that the signer used: the origin that the host is
/// configured with and the path as received. Do not take it from the `Host`
/// header. `request->body` is the whole body as transferred.
///
/// # Safety
/// All pointers and the lengths next to them must be valid.
#[no_mangle]
pub unsafe extern "C" fn sage_http_check_request(
    guard: *const SageReplayGuard,
    request: *const SageHttpRequest,
    check: *const SageHttpCheck,
    record: *const SageRecord,
) -> SageResult {
    let key = record_of(record).map(KeySource::Record);
    code(check_request(guard, request, check, key))
}

/// `sage_http_check_request` with the key of `check->expected_did` that the
/// host knows by other means, for example a P-256 key, which no record has.
/// Nothing says that the agent is active or still has the key. Every other
/// check is made.
///
/// # Safety
/// All pointers and the lengths next to them must be valid.
#[no_mangle]
pub unsafe extern "C" fn sage_http_check_request_with_known_key(
    guard: *const SageReplayGuard,
    request: *const SageHttpRequest,
    check: *const SageHttpCheck,
    key: *const SagePublicKey,
) -> SageResult {
    code(check_request(guard, request, check, known_key(key)))
}

/// Verify the signed response to `request` with the record of its signer. The
/// results are those of `sage_http_check_request`.
///
/// `request` is the request as it was sent, with its signature and its body.
/// No nonce is used up: the response covers the signature of the request.
///
/// # Safety
/// All pointers and the lengths next to them must be valid.
#[no_mangle]
pub unsafe extern "C" fn sage_http_check_response(
    request: *const SageHttpRequest,
    response: *const SageHttpResponse,
    check: *const SageHttpCheck,
    record: *const SageRecord,
) -> SageResult {
    let key = record_of(record).map(KeySource::Record);
    code(check_response(request, response, check, key))
}

/// `sage_http_check_response` with the key of `check->expected_did` that the
/// host knows by other means; see `sage_http_check_request_with_known_key`.
///
/// # Safety
/// All pointers and the lengths next to them must be valid.
#[no_mangle]
pub unsafe extern "C" fn sage_http_check_response_with_known_key(
    request: *const SageHttpRequest,
    response: *const SageHttpResponse,
    check: *const SageHttpCheck,
    key: *const SagePublicKey,
) -> SageResult {
    code(check_response(request, response, check, known_key(key)))
}

/// Decide what the record that was read for `did` can be used for at `now`
/// (Unix seconds), and give the keys of the agent.
///
/// A record of another DID, of an inactive agent, over the size limits, too
/// old, or without a signing key gives `VerificationFailed`. Without `Success`
/// `out` has no key.
///
/// # Safety
/// `did` must be a NUL-terminated string; `record` and `out` valid.
#[no_mangle]
pub unsafe extern "C" fn sage_record_evaluate(
    did: *const c_char,
    record: *const SageRecord,
    now: f64,
    out: *mut SageAgentKeys,
) -> SageResult {
    if out.is_null() {
        return fail(missing("the output"));
    }
    *out = NO_KEYS;
    code(keys_of(did, record, now).map(|keys| *out = keys))
}

/// Verify the agent card of `wanted_did`, as it was received, with the record
/// of that agent at `now` (Unix seconds). The results are those of
/// `sage_http_check_request`.
///
/// The card is refused unless its parts agree with each other, its proof
/// verifies, and the record is of an active agent, lists the key of the proof
/// as an eligible key and has the same endpoint. Take the keys from
/// `sage_record_evaluate` and the endpoint from the record, not from the card.
///
/// # Safety
/// `card` must point to `card_len` bytes; `wanted_did` NUL-terminated;
/// `record` valid.
#[no_mangle]
pub unsafe extern "C" fn sage_card_check(
    card: *const c_uchar,
    card_len: size_t,
    wanted_did: *const c_char,
    record: *const SageRecord,
    now: f64,
) -> SageResult {
    code(check_card(
        bytes_at(card, card_len, "the card"),
        wanted_did,
        record,
        now,
    ))
}
