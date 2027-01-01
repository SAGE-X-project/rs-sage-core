//! Calls of the C functions.

use crate::Verdict;
use sage_crypto_core::crypto::{KeyPair, KeyType};
use sage_crypto_core::ffi::*;
use serde_json::Value;
use std::ffi::{CStr, CString};
use std::ptr;

const OK: SageResult = SageErrorCode::Success as SageResult;

pub fn c_string(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// The verdict of a function that checks what a peer sent.
pub fn verdict(result: SageResult) -> Verdict {
    if result == OK {
        return Ok(());
    }
    let error = unsafe { CStr::from_ptr(sage_last_error()) };
    let error = error.to_str().unwrap();
    assert_eq!(result, SageErrorCode::VerificationFailed as i32, "{error}");
    Err(error.split(':').next().unwrap().to_owned())
}

/// The output of a function that follows the buffer convention.
fn output(call: impl Fn(*mut u8, *mut usize) -> SageResult) -> Result<Vec<u8>, SageResult> {
    let mut out = vec![0; 64 * 1024];
    let mut len = out.len();
    match call(out.as_mut_ptr(), &mut len) {
        OK => {
            out.truncate(len);
            Ok(out)
        }
        refused => Err(refused),
    }
}

/// A key of the vectors, as a handle that is freed.
struct Handle<T>(*mut T, unsafe extern "C" fn(*mut T));

impl<T> Drop for Handle<T> {
    fn drop(&mut self) {
        unsafe { (self.1)(self.0) }
    }
}

fn kind(key: &KeyPair) -> SageKeyType {
    match key.key_type() {
        KeyType::Ed25519 => SageKeyType::Ed25519,
        KeyType::Secp256k1 => SageKeyType::Secp256k1,
        KeyType::P256 => SageKeyType::P256,
    }
}

fn key_pair(key: &KeyPair) -> Handle<SageKeyPair> {
    let (private, mut handle) = (key.private_key_bytes(), ptr::null_mut());
    let result =
        unsafe { sage_keypair_import(kind(key), private.as_ptr(), private.len(), &mut handle) };
    assert_eq!(result, OK);
    Handle(handle, sage_keypair_free)
}

fn public_key(key: &KeyPair) -> Handle<SagePublicKey> {
    let (public, mut handle) = (key.public_key_bytes(), ptr::null_mut());
    let result =
        unsafe { sage_public_key_import(kind(key), public.as_ptr(), public.len(), &mut handle) };
    assert_eq!(result, OK);
    Handle(handle, sage_public_key_free)
}

// ----- DIDs, proofs of possession and JSON -----

pub fn prove(did: &str, key: &KeyPair) -> Vec<u8> {
    let (key, did) = (key_pair(key), c_string(did));
    output(|out, len| unsafe { sage_key_pop_generate(key.0, did.as_ptr(), out, len) }).unwrap()
}

pub fn proves(did: &str, key: &KeyPair, key_data: &[u8], proof: &[u8]) -> bool {
    let did = c_string(did);
    let result = unsafe {
        sage_key_pop_verify(
            kind(key),
            key_data.as_ptr(),
            key_data.len(),
            did.as_ptr(),
            proof.as_ptr(),
            proof.len(),
        )
    };
    result == OK
}

pub fn canonical_did(did: &str) -> Option<String> {
    let did = c_string(did);
    let canonical = output(|out, len| unsafe { sage_did_canonical(did.as_ptr(), out, len) });
    let valid = unsafe { sage_did_validate(did.as_ptr()) } == OK;
    assert_eq!(canonical.is_ok(), valid);
    canonical.ok().map(|did| String::from_utf8(did).unwrap())
}

pub fn canonical_without(json: &str, member: &str) -> String {
    let member = c_string(member);
    let canonical = output(|out, len| unsafe {
        sage_jcs_canonicalize_signed(json.as_ptr(), json.len(), member.as_ptr(), out, len)
    });
    String::from_utf8(canonical.unwrap()).unwrap()
}

pub fn sign(key: &KeyPair, message: &str) -> Vec<u8> {
    let (key, mut signature) = (key_pair(key), ptr::null_mut());
    let result = unsafe { sage_sign(key.0, message.as_ptr(), message.len(), &mut signature) };
    assert_eq!(result, OK);
    let signature = Handle(signature, sage_signature_free);
    output(|out, len| unsafe { sage_signature_export(signature.0, out, len) }).unwrap()
}

// ----- checks -----

/// A record that was read at the time of the check.
fn with_record<T>(record: &Value, now: i64, call: impl FnOnce(*const SageRecord) -> T) -> T {
    let json = record.to_string();
    call(&SageRecord {
        json: json.as_ptr(),
        json_len: json.len(),
        read_at: now,
        max_age: 60,
    })
}

/// Memory that a program did not clear.
pub fn unset_keys() -> SageAgentKeys {
    SageAgentKeys {
        signing_key_type: SageKeyType::P256,
        signing_key: [0xaa; 65],
        signing_key_len: 65,
        has_kem_key: true,
        kem_key: [0xaa; 32],
    }
}

pub fn evaluate(record: &Value, now: i64) -> Result<SageAgentKeys, String> {
    let did = c_string(record["did"].as_str().unwrap());
    let mut keys = unset_keys();
    with_record(record, now, |record| {
        let result = unsafe { sage_record_evaluate(did.as_ptr(), record, now as f64, &mut keys) };
        assert_eq!(keys.signing_key_len == 0, result != OK);
        verdict(result).map(|()| keys)
    })
}

pub fn check_card(card: &str, record: &Value, now: i64) -> Verdict {
    let wanted = c_string(record["did"].as_str().unwrap());
    with_record(record, now, |record| {
        let (card, len, now) = (card.as_ptr(), card.len(), now as f64);
        verdict(unsafe { sage_card_check(card, len, wanted.as_ptr(), record, now) })
    })
}

/// The nonces of one receiver.
pub struct Guard(Handle<SageReplayGuard>);

impl Guard {
    pub fn new(now: i64) -> Self {
        let mut guard = ptr::null_mut();
        assert_eq!(
            unsafe { sage_replay_guard_new(now as f64, 16, 64, &mut guard) },
            OK
        );
        Guard(Handle(guard, sage_replay_guard_free))
    }
}

pub struct Message {
    pub method: String,
    pub uri: String,
    /// Of a response.
    pub status: i32,
    pub lines: Vec<(String, String)>,
    pub body: String,
}

/// The header lines as C strings, with the views that point to them.
fn views(message: &Message) -> (Vec<(CString, CString)>, Vec<SageHttpHeader>) {
    let strings: Vec<_> = message
        .lines
        .iter()
        .map(|(name, value)| (c_string(name), c_string(value)))
        .collect();
    let views = strings
        .iter()
        .map(|(name, value)| SageHttpHeader {
            name: name.as_ptr(),
            value: value.as_ptr(),
        })
        .collect();
    (strings, views)
}

/// Check `request` as its receiver, or the response to it as its sender. The
/// signer is the one that the message names; the registry has `key` for it, or
/// the host knows it when it is a P-256 key.
pub fn check_message(
    guard: &Guard,
    request: &Message,
    response: Option<&Message>,
    key: &KeyPair,
    now: i64,
) -> Verdict {
    let (_asked, asked) = views(request);
    let (method, uri) = (c_string(&request.method), c_string(&request.uri));
    let c_request = SageHttpRequest {
        method: method.as_ptr(),
        uri: uri.as_ptr(),
        headers: asked.as_ptr(),
        headers_count: asked.len(),
        body: request.body.as_ptr(),
        body_len: request.body.len(),
    };
    let signed = response.unwrap_or(request);
    let (_lines, lines) = views(signed);
    let c_response = SageHttpResponse {
        status: signed.status,
        headers: lines.as_ptr(),
        headers_count: lines.len(),
        body: signed.body.as_ptr(),
        body_len: signed.body.len(),
    };
    let signer = output(|out, len| unsafe {
        sage_http_claimed_signer(lines.as_ptr(), lines.len(), out, len)
    });
    let signer = match signer {
        Ok(signer) => String::from_utf8(signer).unwrap(),
        Err(refused) => return verdict(refused),
    };
    let expected = c_string(&signer);
    let check = SageHttpCheck {
        expected_did: expected.as_ptr(),
        now: now as f64,
        max_age: 300,
        max_skew: 60,
    };
    let guard = guard.0 .0;
    if key.key_type() == KeyType::P256 {
        let key = public_key(key);
        return verdict(unsafe {
            match response {
                None => sage_http_check_request_with_known_key(guard, &c_request, &check, key.0),
                Some(_) => {
                    sage_http_check_response_with_known_key(&c_request, &c_response, &check, key.0)
                }
            }
        });
    }
    with_record(&crate::record_of(&signer, key), now, |record| {
        verdict(unsafe {
            match response {
                None => sage_http_check_request(guard, &c_request, &check, record),
                Some(_) => sage_http_check_response(&c_request, &c_response, &check, record),
            }
        })
    })
}
