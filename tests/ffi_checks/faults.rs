//! What the host leaves out or gets wrong is `InvalidInput`, and what a peer
//! can cause is `VerificationFailed` with the reason in `sage_last_error`.

use crate::c::{c_string, unset_keys, verdict};
use crate::{key, record_of};
use ::http::{HeaderMap, Request, Response};
use sage_crypto_core::did::{sign_card, ResolvedRecord};
use sage_crypto_core::ffi::*;
use sage_crypto_core::rfc9421::HttpSigner;
use sage_crypto_core::{Clock as _, SystemClock};
use std::ffi::{CStr, CString};
use std::ptr;

const DID: &str = "did:sage:ethereum:0xabc";
const INVALID: SageResult = SageErrorCode::InvalidInput as SageResult;

/// The arguments of a check that succeeds, and what they point to.
struct Call {
    guard: *mut SageReplayGuard,
    request: SageHttpRequest,
    response: SageHttpResponse,
    check: SageHttpCheck,
    record: SageRecord,
    _lines: [Lines; 2],
    _strings: [CString; 3],
    _json: String,
}

struct Lines {
    _strings: Vec<(CString, CString)>,
    views: Vec<SageHttpHeader>,
}

impl Lines {
    fn of(headers: &HeaderMap) -> Self {
        let strings: Vec<_> = headers
            .iter()
            .map(|(name, value)| (c_string(name.as_str()), c_string(value.to_str().unwrap())))
            .collect();
        let views = strings
            .iter()
            .map(|(name, value)| SageHttpHeader {
                name: name.as_ptr(),
                value: value.as_ptr(),
            })
            .collect();
        Lines {
            _strings: strings,
            views,
        }
    }
}

const URI: &str = "https://agent-b.example/mcp";

impl Call {
    /// A request with `body` and the response `{}` to it, both signed now.
    fn new(body: &'static str) -> Self {
        let key = key("sage-spec/vectors/ed25519/agent-a");
        let now = SystemClock.now().unwrap().as_secs() as i64;
        let signer = HttpSigner::new(key.clone()).with_key_id(DID);
        let request = Request::post(URI).body(body).unwrap();
        let request = signer.sign_request(request, Some(body.as_bytes())).unwrap();
        let response = signer
            .sign_response(Response::new(()), &request, Some(b"{}"))
            .unwrap();
        let lines = [Lines::of(request.headers()), Lines::of(response.headers())];
        let strings = [c_string("POST"), c_string(URI), c_string(DID)];
        let json = record_of(DID, &key).to_string();
        let mut guard = ptr::null_mut();
        assert_eq!(
            unsafe { sage_replay_guard_new((now - 3600) as f64, 16, 64, &mut guard) },
            0
        );
        Call {
            guard,
            request: SageHttpRequest {
                method: strings[0].as_ptr(),
                uri: strings[1].as_ptr(),
                headers: lines[0].views.as_ptr(),
                headers_count: lines[0].views.len(),
                body: body.as_ptr(),
                body_len: body.len(),
            },
            response: SageHttpResponse {
                status: 200,
                headers: lines[1].views.as_ptr(),
                headers_count: lines[1].views.len(),
                body: b"{}".as_ptr(),
                body_len: 2,
            },
            check: SageHttpCheck {
                expected_did: strings[2].as_ptr(),
                now: now as f64,
                max_age: 300,
                max_skew: 60,
            },
            record: SageRecord {
                json: json.as_ptr(),
                json_len: json.len(),
                read_at: now,
                max_age: 60,
            },
            _lines: lines,
            _strings: strings,
            _json: json,
        }
    }

    fn check_request(&self) -> SageResult {
        unsafe { sage_http_check_request(self.guard, &self.request, &self.check, &self.record) }
    }

    fn check_response(&self) -> SageResult {
        unsafe {
            sage_http_check_response(&self.request, &self.response, &self.check, &self.record)
        }
    }

    fn evaluate(&self) -> SageResult {
        let (did, now) = (self.check.expected_did, self.check.now);
        unsafe { sage_record_evaluate(did, &self.record, now, &mut unset_keys()) }
    }

    fn check_card(&self) -> SageResult {
        let (did, now) = (self.check.expected_did, self.check.now);
        unsafe { sage_card_check(b"{}".as_ptr(), 2, did, &self.record, now) }
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        unsafe { sage_replay_guard_free(self.guard) }
    }
}

type Change = (&'static str, fn(&mut Call));

/// Faults in the arguments that every check has.
const SHARED: [Change; 10] = [
    ("no DID", |c| c.check.expected_did = ptr::null()),
    ("not a DID", |c| c.check.expected_did = c"key-1".as_ptr()),
    ("no time", |c| c.check.now = 0.0),
    ("time before 1970", |c| c.check.now = -1.0),
    ("not a time", |c| c.check.now = f64::NAN),
    ("no JSON", |c| c.record.json = ptr::null()),
    ("empty JSON", |c| c.record.json_len = 0),
    ("no time of the read", |c| c.record.read_at = 0),
    ("no age of the record", |c| c.record.max_age = 0),
    ("age of the record over 300", |c| c.record.max_age = 301),
];

/// Faults in the limits of an HTTP message.
const LIMITS: [Change; 3] = [
    ("no max_age", |c| c.check.max_age = 0),
    ("max_age over 300", |c| c.check.max_age = 301),
    ("max_skew over 300", |c| c.check.max_skew = 301),
];

#[test]
fn a_value_that_is_missing_or_out_of_range_is_a_fault_of_the_host() {
    assert_eq!(Call::new("{}").check_request(), 0);
    assert_eq!(Call::new("{}").check_response(), 0);
    assert_eq!(Call::new("{}").evaluate(), 0);
    // `{}` is not a card, which is not a fault of the host.
    assert_eq!(
        verdict(Call::new("{}").check_card()),
        Err("malformed".into())
    );
    for (name, change) in SHARED {
        let mut call = Call::new("{}");
        change(&mut call);
        assert_eq!(call.check_request(), INVALID, "{name}");
        assert_eq!(call.check_response(), INVALID, "{name}");
        assert_eq!(call.evaluate(), INVALID, "{name}");
        assert_eq!(call.check_card(), INVALID, "{name}");
    }
    for (name, change) in LIMITS {
        let mut call = Call::new("{}");
        change(&mut call);
        assert_eq!(call.check_request(), INVALID, "{name}");
        assert_eq!(call.check_response(), INVALID, "{name}");
    }
    let of_request: [Change; 4] = [
        ("no method", |c| c.request.method = ptr::null()),
        ("no uri", |c| c.request.uri = ptr::null()),
        ("no headers", |c| c.request.headers = ptr::null()),
        ("no body", |c| c.request.body = ptr::null()),
    ];
    for (name, change) in of_request {
        let mut call = Call::new("{}");
        change(&mut call);
        assert_eq!(call.check_request(), INVALID, "{name}");
        assert_eq!(call.check_response(), INVALID, "{name}");
    }
    let of_response: [Change; 2] = [
        ("no headers", |c| c.response.headers = ptr::null()),
        ("no body", |c| c.response.body = ptr::null()),
    ];
    for (name, change) in of_response {
        let mut call = Call::new("{}");
        change(&mut call);
        assert_eq!(call.check_response(), INVALID, "{name}");
    }
}

#[test]
fn a_null_argument_is_a_fault_of_the_host() {
    let call = Call::new("{}");
    let (guard, now) = (call.guard, call.check.now);
    let (request, response, check, record) =
        (&call.request, &call.response, &call.check, &call.record);
    let mut keys = unset_keys();
    let line = SageHttpHeader {
        name: ptr::null(),
        value: ptr::null(),
    };
    let (mut out, mut len) = ([0u8; 64], 64);
    unsafe {
        for result in [
            sage_http_check_request(ptr::null(), request, check, record),
            sage_http_check_request(guard, ptr::null(), check, record),
            sage_http_check_request(guard, request, ptr::null(), record),
            sage_http_check_request(guard, request, check, ptr::null()),
            sage_http_check_request_with_known_key(guard, request, check, ptr::null()),
            sage_http_check_response(ptr::null(), response, check, record),
            sage_http_check_response(request, ptr::null(), check, record),
            sage_http_check_response(request, response, ptr::null(), record),
            sage_http_check_response(request, response, check, ptr::null()),
            sage_http_check_response_with_known_key(request, response, check, ptr::null()),
            sage_http_claimed_signer(ptr::null(), 1, out.as_mut_ptr(), &mut len),
            sage_http_claimed_signer(&line, 1, out.as_mut_ptr(), &mut len),
            sage_record_evaluate(check.expected_did, ptr::null(), now, &mut keys),
            sage_record_evaluate(check.expected_did, record, now, ptr::null_mut()),
            sage_card_check(ptr::null(), 2, check.expected_did, record, now),
            sage_card_check(b"{}".as_ptr(), 2, check.expected_did, ptr::null(), now),
        ] {
            assert_eq!(result, INVALID);
        }
    }
    // None of them used the nonce up.
    assert_eq!(call.check_request(), 0);
    assert_eq!(verdict(call.check_request()), Err("replay".into()));
}

#[test]
fn what_a_peer_can_cause_is_refused_with_a_reason_for_the_log() {
    let cases: [Change; 14] = [
        ("peer_mismatch", |c| {
            c.check.expected_did = c"did:sage:ethereum:0xb0b".as_ptr()
        }),
        ("resolution_stale", |c| c.record.read_at -= 61),
        ("resolution_stale", |c| c.record.read_at += 1),
        ("resolution_stale", |c| c.check.now += 60.001),
        ("stale", |c| {
            c.check.now += 300.0;
            c.record.read_at += 300;
            c.check.max_age = 299;
        }),
        ("stale", |c| {
            c.check.now += 300.5;
            c.record.read_at += 300;
        }),
        ("future", |c| {
            c.check.now -= 61.0;
            c.record.read_at -= 61;
        }),
        ("malformed", |c| c.request.method = c"PO ST".as_ptr()),
        ("malformed", |c| c.request.method = c"".as_ptr()),
        ("malformed", |c| {
            c.request.uri = c"https://agent b/".as_ptr()
        }),
        ("malformed", |c| {
            c.request.uri = c"https://agent-b.example/mcp#part".as_ptr()
        }),
        ("signature", |c| {
            c.request.uri = c"https://agent-b.example/mcp?a".as_ptr()
        }),
        ("signature", |c| c.request.method = c"PUT".as_ptr()),
        ("malformed", |c| c.request.headers_count = 0),
    ];
    for (reason, change) in cases {
        let mut call = Call::new("{}");
        change(&mut call);
        assert_eq!(verdict(call.check_request()), Err(reason.into()));
    }
    let mut call = Call::new("{}");
    call.request.body = b"[]".as_ptr();
    assert_eq!(verdict(call.check_request()), Err("digest".into()));
    let line = SageHttpHeader {
        name: c"x-a".as_ptr(),
        value: c"a\nb".as_ptr(),
    };
    call.request.headers = &line;
    call.request.headers_count = 1;
    assert_eq!(verdict(call.check_request()), Err("malformed".into()));
}

#[test]
fn a_response_is_checked_with_the_request_as_it_was_sent() {
    for status in [0, -1, 99, 1000, 65_736] {
        let mut call = Call::new("{}");
        call.response.status = status;
        assert_eq!(verdict(call.check_response()), Err("malformed".into()));
    }
    // The request was sent without a body, so nothing binds this one.
    let mut call = Call::new("");
    assert_eq!(call.check_response(), 0);
    (call.request.body, call.request.body_len) = (b"{}".as_ptr(), 2);
    assert_eq!(verdict(call.check_response()), Err("coverage".into()));
    assert_eq!(verdict(call.check_request()), Err("coverage".into()));
}

#[test]
fn a_card_is_that_of_the_wanted_agent() {
    let key = key("sage-spec/vectors/ed25519/agent-a");
    let mut json = record_of(DID, &key);
    (json["created_at"], json["updated_at"]) = (1.into(), 1.into());
    let mut call = Call::new("");
    let resolved = ResolvedRecord {
        record: serde_json::from_value(json.clone()).unwrap(),
        read_at: call.record.read_at,
    };
    let card = sign_card(&resolved, &key, &SystemClock).unwrap();
    let json = json.to_string();
    (call.record.json, call.record.json_len) = (json.as_ptr(), json.len());
    let now = call.check.now;
    let check = |record: &SageRecord, wanted: &CStr, now| {
        let (card, len) = (card.as_ptr(), card.len());
        verdict(unsafe { sage_card_check(card, len, wanted.as_ptr(), record, now) })
    };
    let did = c_string(DID);
    assert_eq!(check(&call.record, &did, now), Ok(()));
    let refused = check(&call.record, c"did:sage:ethereum:0xb0b", now);
    assert_eq!(refused, Err("peer_mismatch".into()));
    assert_eq!(check(&call.record, &did, now + 60.0), Ok(()));
    for other in [now - 1.0, now + 60.5] {
        let refused = check(&call.record, &did, other);
        assert_eq!(refused, Err("resolution_stale".into()));
    }
}

#[test]
fn a_replay_guard_needs_a_time_and_limits() {
    for (now, per_signer, total) in [
        (0.0, 1, 1),
        (-1.0, 1, 1),
        (f64::NAN, 1, 1),
        (1.0, 0, 1),
        (1.0, 1, 0),
        (1.0, 2, 1),
    ] {
        let mut guard = ptr::dangling_mut();
        let result = unsafe { sage_replay_guard_new(now, per_signer, total, &mut guard) };
        assert_eq!(result, INVALID);
        assert!(guard.is_null());
    }
    assert_eq!(
        unsafe { sage_replay_guard_new(1.0, 1, 1, ptr::null_mut()) },
        INVALID
    );
}
