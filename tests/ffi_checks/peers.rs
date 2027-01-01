//! Whatever a peer can send gives `VerificationFailed` with a reason, in every
//! C function that takes it; and `sage_last_error` has the text of every error.

use crate::c::{c_string, unset_keys, verdict};
use crate::{key, record_of, Verdict};
use ::http::{Request, Response};
use sage_crypto_core::did::{sign_card, ResolvedRecord};
use sage_crypto_core::ffi::*;
use sage_crypto_core::rfc9421::HttpSigner;
use sage_crypto_core::{Clock as _, SystemClock};
use std::ffi::{CStr, CString};
use std::ptr;

const DID: &str = "did:sage:ethereum:0xabc";
const ED25519: &str = "sage-spec/vectors/ed25519/agent-a";
const INVALID: SageResult = SageErrorCode::InvalidInput as SageResult;

fn refused(reason: &str) -> Verdict {
    Err(reason.into())
}

/// Call a function with room for its output.
fn output(call: impl FnOnce(*mut u8, *mut usize) -> SageResult) -> Result<String, String> {
    let (mut out, mut len) = (vec![0; 64 * 1024], 64 * 1024);
    verdict(call(out.as_mut_ptr(), &mut len))?;
    out.truncate(len);
    Ok(String::from_utf8(out).unwrap())
}

fn canonical(did: &CStr) -> Result<String, String> {
    output(|out, len| unsafe { sage_did_canonical(did.as_ptr(), out, len) })
}

fn signed_json(json: &[u8]) -> Result<String, String> {
    let member = c"proof".as_ptr();
    output(|out, len| unsafe {
        sage_jcs_canonicalize_signed(json.as_ptr(), json.len(), member, out, len)
    })
}

fn sized(chain: &str, size: usize) -> String {
    let start = format!("did:sage:{chain}:");
    format!("{start}{}", "a".repeat(size - start.len()))
}

/// The host has the DID of the signer from the message, and the record as the
/// registry stores it.
#[test]
fn a_did_with_an_alias_may_have_a_longer_canonical_form() {
    let key = key(ED25519);
    for (chain, size, canonical_size) in [
        ("ethereum", 256, 256),
        ("eth", 251, 256),
        ("eth", 252, 257),
        ("ETH", 256, 261),
        ("sol", 256, 259),
    ] {
        let did = sized(chain, size);
        let mut json = record_of(&did, &key);
        (json["created_at"], json["updated_at"]) = (1.into(), 1.into());
        let now = SystemClock.now().unwrap().as_secs() as i64;
        let resolved = ResolvedRecord {
            record: serde_json::from_value(json.clone()).unwrap(),
            read_at: now,
        };
        let card = sign_card(&resolved, &key, &SystemClock).unwrap();
        let json = json.to_string();
        let record = SageRecord {
            json: json.as_ptr(),
            json_len: json.len(),
            read_at: now,
            max_age: 60,
        };

        let signer = HttpSigner::new(key.clone()).with_key_id(&did);
        let uri = "https://agent-b.example/mcp";
        let asked = signer
            .sign_request(Request::post(uri).body("").unwrap(), None)
            .unwrap();
        let answer = signer
            .sign_response(Response::new(()), &asked, None)
            .unwrap();
        let strings = [asked.headers(), answer.headers()].map(|headers| {
            let lines = headers.iter();
            lines
                .map(|(n, v)| (c_string(n.as_str()), c_string(v.to_str().unwrap())))
                .collect::<Vec<_>>()
        });
        let views = strings.each_ref().map(|lines| {
            let lines = lines.iter().map(|(name, value)| SageHttpHeader {
                name: name.as_ptr(),
                value: value.as_ptr(),
            });
            lines.collect::<Vec<_>>()
        });
        let uri = c_string(uri);
        let request = SageHttpRequest {
            method: c"POST".as_ptr(),
            uri: uri.as_ptr(),
            headers: views[0].as_ptr(),
            headers_count: views[0].len(),
            body: ptr::null(),
            body_len: 0,
        };
        let response = SageHttpResponse {
            status: 200,
            headers: views[1].as_ptr(),
            headers_count: views[1].len(),
            body: ptr::null(),
            body_len: 0,
        };
        let named = output(|out, len| unsafe {
            sage_http_claimed_signer(views[0].as_ptr(), views[0].len(), out, len)
        })
        .unwrap();
        assert_eq!(named.len(), canonical_size);
        assert_eq!(canonical(&c_string(&did)).unwrap(), named);
        let named = c_string(&named);
        let check = SageHttpCheck {
            expected_did: named.as_ptr(),
            now: now as f64,
            max_age: 300,
            max_skew: 60,
        };
        let (mut guard, mut keys, now) = (ptr::null_mut(), unset_keys(), now as f64);
        unsafe {
            assert_eq!(sage_replay_guard_new(now - 3600.0, 1, 1, &mut guard), 0);
            for result in [
                sage_http_check_request(guard, &request, &check, &record),
                sage_http_check_response(&request, &response, &check, &record),
                sage_record_evaluate(named.as_ptr(), &record, now, &mut keys),
                sage_card_check(card.as_ptr(), card.len(), named.as_ptr(), &record, now),
            ] {
                assert_eq!(verdict(result), Ok(()), "{chain} {size}");
            }
            sage_replay_guard_free(guard);
        }
    }
}

#[test]
fn a_did_of_a_peer_is_refused_with_a_reason() {
    for did in [
        c_string(""),
        c_string("key-1"),
        c_string("did:web:x"),
        c_string("did:sage:eth:a#key-1"),
        c_string(&sized("eth", 257)),
        c_string(&sized("ethereum", 257)),
        CString::new(&b"did:sage:eth:\xff"[..]).unwrap(),
    ] {
        assert_eq!(canonical(&did).unwrap_err(), "identifier", "{did:?}");
        let valid = unsafe { sage_did_validate(did.as_ptr()) };
        assert_eq!(verdict(valid), refused("identifier"), "{did:?}");
    }
    assert_eq!(unsafe { sage_did_validate(ptr::null()) }, INVALID);
}

#[test]
fn a_record_of_an_agent_is_refused_with_a_reason() {
    let record = record_of(DID, &key(ED25519)).to_string();
    let did = c_string(DID);
    let evaluate = |json: &[u8]| {
        let record = SageRecord {
            json: json.as_ptr(),
            json_len: json.len(),
            read_at: 1000,
            max_age: 60,
        };
        unsafe { sage_record_evaluate(did.as_ptr(), &record, 1000.0, &mut unset_keys()) }
    };
    let named = |name: &[u8]| {
        let (start, end) = record.split_once(r#""name":"""#).unwrap();
        [
            start.as_bytes(),
            b"\"name\":\"",
            name,
            b"\"",
            end.as_bytes(),
        ]
        .concat()
    };
    assert_eq!(evaluate(&named(b"a \xc3\xa9")), 0);
    let long = [b'a'; 257];
    for name in [&b"\xff"[..], b"\xed\xa0\x80", b"\\ud800", &long] {
        assert_eq!(verdict(evaluate(&named(name))), refused("resolution"));
    }
    // What the host itself writes.
    for json in [
        &b"\xef\xbb\xbf{}"[..],
        b"{",
        b"{}",
        b"\xff",
        &named(b"\\x"),
        &named(b"\n"),
    ] {
        assert_eq!(evaluate(json), INVALID);
    }
}

#[test]
fn received_signed_json_is_refused_with_a_reason() {
    let json = br#"{"b":"1","proof":"x","a":"2"}"#;
    assert_eq!(signed_json(json).unwrap(), r#"{"a":"2","b":"1"}"#);
    let bom = [&b"\xef\xbb\xbf"[..], json].concat();
    let large = format!(r#"{{"a":"{}","proof":"x"}}"#, "a".repeat(65_536));
    let record = record_of(DID, &key(ED25519)).to_string();
    let record = SageRecord {
        json: record.as_ptr(),
        json_len: record.len(),
        read_at: 1000,
        max_age: 60,
    };
    let did = c_string(DID);
    for (json, reason) in [
        (&b""[..], "malformed"),
        (b"{\"a\":\"\xff\",\"proof\":\"x\"}", "malformed"),
        (b"{\"a\":\"\xed\xa0\x80\",\"proof\":\"x\"}", "malformed"),
        (br#"{"a":"\ud800","proof":"x"}"#, "malformed"),
        (b"{\"a\":\"\0\",\"proof\":\"x\"}", "malformed"),
        (&bom, "malformed"),
        (large.as_bytes(), "too_large"),
        (br#"{"a":1,"proof":"x"}"#, "malformed"),
        (br#"{"proof":"x","proof":"x"}"#, "duplicate"),
        (b"[]", "malformed"),
    ] {
        let name = String::from_utf8_lossy(&json[..json.len().min(40)]);
        assert_eq!(signed_json(json).unwrap_err(), reason, "{name}");
        let (card, len) = (json.as_ptr(), json.len());
        let result = unsafe { sage_card_check(card, len, did.as_ptr(), &record, 1000.0) };
        assert_eq!(verdict(result), refused(reason), "{name}");
    }
    for json in [&br#"{"a":"1"}"#[..], br#"{"Proof":"x"}"#] {
        assert_eq!(signed_json(json).unwrap_err(), "malformed");
    }
    let (mut out, mut len) = ([0; 8], 8);
    let out = out.as_mut_ptr();
    for (json, member) in [
        (ptr::null(), c"proof".as_ptr()),
        (json.as_ptr(), ptr::null()),
    ] {
        let result = unsafe { sage_jcs_canonicalize_signed(json, 2, member, out, &mut len) };
        assert_eq!(result, INVALID);
    }
}

#[test]
fn a_proof_and_a_record_of_a_session_are_refused_with_a_reason() {
    let key = key(ED25519);
    let (public, proof) = (key.public_key_bytes(), crate::c::prove(DID, &key));
    let verify = |did: &CStr, public: &[u8], proof: &[u8]| {
        verdict(unsafe {
            sage_key_pop_verify(
                SageKeyType::Ed25519,
                public.as_ptr(),
                public.len(),
                did.as_ptr(),
                proof.as_ptr(),
                proof.len(),
            )
        })
    };
    let did = c_string(DID);
    assert_eq!(verify(&did, &public, &proof), Ok(()));
    let latin = CString::new(&b"did:sage:eth:\xff"[..]).unwrap();
    for (did, public, proof) in [
        (&*latin, &public[..], &proof[..]),
        (c"did:sage:ethereum:0xabd", &public, &proof),
        (&did, &[], &proof),
        (&did, &public, &[]),
        (&did, &public, &[0; 64]),
    ] {
        assert_eq!(verify(did, public, proof), refused("key_not_eligible"));
    }

    let (mut sender, mut receiver) = (ptr::null_mut(), ptr::null_mut());
    for (role, session) in [(1, &mut sender), (0, &mut receiver)] {
        let result =
            unsafe { sage_session_new(c"s".as_ptr(), [7; 32].as_ptr(), 32, role, 0, session) };
        assert_eq!(result, 0);
    }
    let (mut record, mut len) = ([0; 64], 64);
    let result = unsafe {
        let (out, len) = (record.as_mut_ptr(), &mut len);
        sage_session_encrypt(sender, b"text".as_ptr(), 4, ptr::null(), 0, out, len)
    };
    assert_eq!(result, 0);
    let record = &record[..len];
    let open = |record: &[u8]| {
        let (mut out, mut len) = (vec![0; record.len()], record.len());
        let (record, size) = (record.as_ptr(), record.len());
        verdict(unsafe {
            let out = out.as_mut_ptr();
            sage_session_decrypt(receiver, record, size, ptr::null(), 0, out, &mut len)
        })
    };
    let changed = [&record[..len - 1], &[record[len - 1] ^ 1]].concat();
    assert_eq!(open(&[]), refused("malformed"));
    assert_eq!(open(&record[..35]), refused("malformed"));
    assert_eq!(open(&changed), refused("signature"));
    assert_eq!(open(record), Ok(()));
    assert_eq!(open(record), refused("replay"));
    unsafe {
        sage_session_free(sender);
        sage_session_free(receiver);
    }
}

/// C and Go pass NULL for a message without bytes. Another message is refused.
#[test]
fn a_message_without_bytes_may_be_null() {
    let (mut pair, mut public, mut signature) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    unsafe {
        assert_eq!(sage_keypair_generate(SageKeyType::Ed25519, &mut pair), 0);
        assert_eq!(sage_keypair_get_public_key(pair, &mut public), 0);
        assert_eq!(sage_sign(pair, ptr::null(), 1, &mut signature), INVALID);
        assert_eq!(sage_sign(pair, ptr::null(), 0, &mut signature), 0);
        for (message, len, want) in [
            (ptr::null(), 0, 0),
            (b"".as_ptr(), 0, 0),
            (ptr::null(), 1, INVALID),
            (
                b"a".as_ptr(),
                1,
                SageErrorCode::VerificationFailed as SageResult,
            ),
        ] {
            let result = sage_verify_with_keypair(pair, message, len, signature);
            assert_eq!(result, want);
            let result = sage_verify_with_public_key(public, message, len, signature);
            assert_eq!(result, want);
        }
        let (other, len) = (b"a".as_ptr(), 1);
        for result in [
            sage_verify_with_keypair(pair, other, len, signature),
            sage_verify_with_public_key(public, other, len, signature),
        ] {
            assert_eq!(verdict(result), refused("signature"));
        }
        sage_signature_free(signature);
        sage_public_key_free(public);
        sage_keypair_free(pair);
    }
}
