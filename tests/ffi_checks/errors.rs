//! Every function that returns an error sets the text of `sage_last_error`.

use crate::c::unset_keys;
use sage_crypto_core::ffi::*;
use std::ffi::CStr;
use std::ptr;

const OK: SageResult = SageErrorCode::Success as SageResult;
const INVALID: SageResult = SageErrorCode::InvalidInput as SageResult;
const UNSUPPORTED: SageResult = SageErrorCode::Unsupported as SageResult;

fn last_error() -> String {
    let error = unsafe { CStr::from_ptr(sage_last_error()) };
    error.to_str().unwrap().to_owned()
}

/// The text after a call, which is not the text of the call before.
fn text_of(call: impl FnOnce() -> SageResult) -> (SageResult, String) {
    let result = unsafe { sage_did_validate(c"marker".as_ptr()) };
    assert_ne!(result, OK);
    let before = last_error();
    let result = call();
    let after = last_error();
    assert_ne!(result, OK);
    assert_ne!(after, before, "no text for {result}");
    (result, after)
}

#[test]
fn a_text_with_nul_is_kept() {
    // The name of an unknown member is part of the message.
    let json = br#"{"a\u0000b":1}"#;
    let record = SageRecord {
        json: json.as_ptr(),
        json_len: json.len(),
        read_at: 1000,
        max_age: 60,
    };
    let did = c"did:sage:ethereum:0xabc".as_ptr();
    let (result, text) =
        text_of(|| unsafe { sage_record_evaluate(did, &record, 1000.0, &mut unset_keys()) });
    assert_eq!(result, INVALID);
    assert!(text.contains("a\\0b"), "{text}");
}

#[test]
fn a_null_argument_has_a_text() {
    let (mut out, mut len) = ([0; 64], 64);
    let out = out.as_mut_ptr();
    let (mut pair, mut public, mut signature) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    let did = c"did:sage:eth:0xabc".as_ptr();
    unsafe {
        assert_eq!(sage_keypair_generate(SageKeyType::Ed25519, &mut pair), OK);
        assert_eq!(sage_keypair_get_public_key(pair, &mut public), OK);
        assert_eq!(sage_sign(pair, b"m".as_ptr(), 1, &mut signature), OK);
        let nobody = ptr::null();
        let calls: [(&str, &mut dyn FnMut() -> SageResult); 17] = [
            ("did_canonical", &mut || {
                sage_did_canonical(did, out, ptr::null_mut())
            }),
            ("did_canonical", &mut || {
                sage_did_canonical(ptr::null(), out, &mut len)
            }),
            ("did_validate", &mut || sage_did_validate(ptr::null())),
            ("jcs", &mut || {
                sage_jcs_canonicalize(c"{}".as_ptr().cast(), 2, out, ptr::null_mut())
            }),
            ("generate", &mut || {
                sage_keypair_generate(SageKeyType::Ed25519, ptr::null_mut())
            }),
            ("public", &mut || {
                sage_keypair_get_public_key(nobody, &mut ptr::null_mut())
            }),
            ("key_id", &mut || {
                sage_keypair_get_key_id(pair, out.cast(), ptr::null_mut())
            }),
            ("sign", &mut || {
                sage_sign(ptr::null(), out, 1, &mut signature)
            }),
            ("sign", &mut || sage_sign(pair, out, 1, ptr::null_mut())),
            ("verify", &mut || {
                sage_verify_with_keypair(pair, out, 1, ptr::null())
            }),
            ("verify", &mut || {
                sage_verify_with_public_key(public, out, 1, ptr::null())
            }),
            ("to_pem", &mut || sage_keypair_to_pem(pair, ptr::null_mut())),
            ("to_pem", &mut || {
                sage_public_key_to_pem(public, ptr::null_mut())
            }),
            ("from_pem", &mut || {
                sage_keypair_from_pem(SageKeyType::Ed25519, ptr::null(), &mut ptr::null_mut())
            }),
            ("pop", &mut || {
                sage_key_pop_verify(SageKeyType::Ed25519, out, 32, ptr::null(), out, 64)
            }),
            ("pop", &mut || {
                sage_key_pop_verify(SageKeyType::Ed25519, ptr::null(), 32, did, out, 64)
            }),
            ("nonce", &mut || sage_generate_nonce(ptr::null_mut(), 16)),
        ];
        for (name, call) in calls {
            assert_eq!(text_of(call).0, INVALID, "{name}");
        }
        sage_signature_free(signature);
        sage_public_key_free(public);
        sage_keypair_free(pair);
    }
}

#[test]
fn a_small_buffer_has_a_text_and_a_length() {
    let mut pair = ptr::null_mut();
    let mut out = [0; 8];
    unsafe {
        assert_eq!(sage_keypair_generate(SageKeyType::Ed25519, &mut pair), OK);
        let mut len = 0;
        let small = text_of(|| sage_keypair_get_key_id(pair, out.as_mut_ptr().cast(), &mut len));
        assert_eq!(small, (INVALID, "output buffer too small".into()));
        assert!(len > 0);
        let (raw, mut len) = (SageKeyFormat::Raw, 8);
        let small = text_of(|| {
            let out = out.as_mut_ptr();
            sage_keypair_export_format(pair, raw, out, &mut len)
        });
        assert_eq!(small, (INVALID, "output buffer too small".into()));
        assert_eq!(len, 32);
        let mut len = 8;
        let small = text_of(|| {
            let did = c"did:sage:eth:0xabc".as_ptr();
            sage_did_canonical(did, out.as_mut_ptr(), &mut len)
        });
        assert_eq!(small, (INVALID, "output buffer too small".into()));
        assert_eq!(len, "did:sage:ethereum:0xabc".len());
        sage_keypair_free(pair);
    }
}

/// Keys are imported from raw bytes only.
#[test]
fn an_exported_key_is_imported_from_raw_bytes() {
    for kind in [
        SageKeyType::Ed25519,
        SageKeyType::Secp256k1,
        SageKeyType::P256,
    ] {
        let (mut pair, mut public) = (ptr::null_mut(), ptr::null_mut());
        unsafe {
            assert_eq!(sage_keypair_generate(kind, &mut pair), OK);
            assert_eq!(sage_keypair_get_public_key(pair, &mut public), OK);
            let id = key_id(pair);
            for format in [
                SageKeyFormat::Raw,
                SageKeyFormat::Pem,
                SageKeyFormat::Der,
                SageKeyFormat::Jwk,
            ] {
                let raw = matches!(format, SageKeyFormat::Raw);
                let (mut data, mut len) = ([7; 1024], 1024);
                let result = sage_keypair_export_format(pair, format, data.as_mut_ptr(), &mut len);
                let mut again = ptr::null_mut();
                let mut import =
                    || sage_keypair_import_format(kind, format, data.as_ptr(), len, &mut again);
                if raw {
                    assert_eq!((result, import()), (OK, OK));
                    assert_eq!(key_id(again), id);
                    sage_keypair_free(again);
                } else {
                    assert_eq!(text_of(import).0, UNSUPPORTED, "{kind:?} {format:?}");
                    assert!(again.is_null());
                }

                let (mut data, mut len) = ([7; 1024], 1024);
                let out = data.as_mut_ptr();
                let result = sage_public_key_export_format(public, format, out, &mut len);
                let mut again = ptr::null_mut();
                let mut import =
                    || sage_public_key_import_format(kind, format, data.as_ptr(), len, &mut again);
                if raw {
                    assert_eq!((result, import()), (OK, OK));
                    sage_public_key_free(again);
                } else {
                    assert_eq!(text_of(import).0, UNSUPPORTED, "{kind:?} {format:?}");
                    assert!(again.is_null());
                }
            }
            let mut pem = ptr::null_mut();
            assert_eq!(sage_keypair_to_pem(pair, &mut pem), OK);
            let mut again = ptr::null_mut();
            let import = || sage_keypair_from_pem(kind, pem, &mut again);
            assert_eq!(text_of(import).0, UNSUPPORTED);
            let mut again = ptr::null_mut();
            let import = || sage_public_key_from_pem(kind, pem, &mut again);
            assert_eq!(text_of(import).0, UNSUPPORTED);
            sage_string_free(pem);
            sage_public_key_free(public);
            sage_keypair_free(pair);
        }
    }
}

unsafe fn key_id(pair: *const SageKeyPair) -> Vec<u8> {
    let (mut id, mut len) = (vec![0u8; 128], 128);
    let result = sage_keypair_get_key_id(pair, id.as_mut_ptr().cast(), &mut len);
    assert_eq!(result, OK);
    id.truncate(len);
    id
}
