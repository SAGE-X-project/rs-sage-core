//! FFI functions for HTTP message signatures (RFC 9421, sage-spec 03).
//!
//! Requests and responses are passed as `SageHttpRequest` /
//! `SageHttpResponse` views over caller-owned memory. Signing returns the
//! headers to add to the message (`content-digest` when a body was given,
//! `signature-input`, `signature`) as `SageHttpHeader` entries whose strings
//! are owned by the library and freed with `sage_http_headers_free`.

use super::*;
use crate::rfc9421::HttpSigner;
use ::http::{Request, Response};
use std::ffi::CStr;

/// Opaque handle for HTTP signer
pub struct SageHttpSigner {
    inner: HttpSigner,
}

/// HTTP request view for FFI
#[repr(C)]
pub struct SageHttpRequest {
    /// Method (`POST`)
    pub method: *const c_char,
    /// Absolute target URI
    pub uri: *const c_char,
    /// Headers
    pub headers: *const SageHttpHeader,
    /// Number of headers
    pub headers_count: size_t,
    /// Body bytes (may be NULL when `body_len` is 0)
    pub body: *const c_uchar,
    /// Body length
    pub body_len: size_t,
}

/// HTTP response view for FFI
#[repr(C)]
pub struct SageHttpResponse {
    /// Status code
    pub status: c_int,
    /// Headers
    pub headers: *const SageHttpHeader,
    /// Number of headers
    pub headers_count: size_t,
    /// Body bytes (may be NULL when `body_len` is 0)
    pub body: *const c_uchar,
    /// Body length
    pub body_len: size_t,
}

/// HTTP header (name, value) for FFI
#[repr(C)]
pub struct SageHttpHeader {
    /// Header name
    pub name: *const c_char,
    /// Header value
    pub value: *const c_char,
}

unsafe fn c_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok()
    }
}

unsafe fn headers_of(
    ptr: *const SageHttpHeader,
    count: size_t,
) -> Result<Vec<(String, String)>, SageResult> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(fail_with(SageErrorCode::InvalidInput, "headers is NULL"));
    }
    let mut out = Vec::with_capacity(count);
    for h in slice::from_raw_parts(ptr, count) {
        let (Some(n), Some(v)) = (c_str(h.name), c_str(h.value)) else {
            return Err(fail_with(
                SageErrorCode::InvalidInput,
                "invalid header string",
            ));
        };
        out.push((n.to_string(), v.to_string()));
    }
    Ok(out)
}

unsafe fn body_of(ptr: *const c_uchar, len: size_t) -> Result<Vec<u8>, SageResult> {
    if len == 0 {
        Ok(Vec::new())
    } else if ptr.is_null() {
        Err(fail_with(SageErrorCode::InvalidInput, "body is NULL"))
    } else {
        Ok(slice::from_raw_parts(ptr, len).to_vec())
    }
}

unsafe fn build_request(r: &SageHttpRequest) -> Result<Request<Vec<u8>>, SageResult> {
    let (Some(method), Some(uri)) = (c_str(r.method), c_str(r.uri)) else {
        return Err(fail_with(SageErrorCode::InvalidInput, "method/uri missing"));
    };
    let mut b = Request::builder().method(method).uri(uri);
    for (n, v) in headers_of(r.headers, r.headers_count)? {
        b = b.header(n, v);
    }
    b.body(body_of(r.body, r.body_len)?).map_err(|e| {
        fail_with(
            SageErrorCode::InvalidInput,
            &format!("invalid request: {e}"),
        )
    })
}

unsafe fn build_response(r: &SageHttpResponse) -> Result<Response<Vec<u8>>, SageResult> {
    let status = u16::try_from(r.status)
        .map_err(|_| fail_with(SageErrorCode::InvalidInput, "status is out of range"))?;
    let mut b = Response::builder().status(status);
    for (n, v) in headers_of(r.headers, r.headers_count)? {
        b = b.header(n, v);
    }
    b.body(body_of(r.body, r.body_len)?).map_err(|e| {
        fail_with(
            SageErrorCode::InvalidInput,
            &format!("invalid response: {e}"),
        )
    })
}

/// Write the headers added by signing into caller-provided entries.
unsafe fn emit_headers(
    original: &[(String, String)],
    signed: &::http::HeaderMap,
    out: *mut SageHttpHeader,
    out_count: *mut size_t,
) -> SageResult {
    let had_digest = original
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("content-digest"));
    let mut names: Vec<&str> = Vec::new();
    if !had_digest && signed.contains_key("content-digest") {
        names.push("content-digest");
    }
    names.push("signature-input");
    names.push("signature");
    if names.len() > *out_count {
        *out_count = names.len();
        return fail_with(
            SageErrorCode::InvalidInput,
            "output header buffer too small",
        );
    }
    let mut headers = Vec::with_capacity(names.len());
    for name in names {
        let Some(value) = signed.get(name).and_then(|v| v.to_str().ok()) else {
            return fail_with(
                SageErrorCode::InvalidInput,
                &format!("{name} is not visible ASCII"),
            );
        };
        headers.push((name, value));
    }
    for (i, (name, value)) in headers.iter().enumerate() {
        (*out.add(i)).name = string_to_c(name);
        (*out.add(i)).value = string_to_c(value);
    }
    *out_count = headers.len();
    SageErrorCode::Success.into()
}

/// Create a new HTTP signer. Set the DID of the agent with
/// `sage_http_signer_set_key_id` before you sign.
///
/// # Safety
/// `keypair` and `out_signer` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn sage_http_signer_new(
    keypair: *const SageKeyPair,
    out_signer: *mut *mut SageHttpSigner,
) -> SageResult {
    if keypair.is_null() || out_signer.is_null() {
        return SageErrorCode::InvalidInput.into();
    }
    let signer = HttpSigner::new((*keypair).inner.clone());
    *out_signer = Box::into_raw(Box::new(SageHttpSigner { inner: signer }));
    SageErrorCode::Success.into()
}

/// Set the `keyid` parameter (`did:sage:…` or `did:sage:…#key-1`).
///
/// # Safety
/// `signer` must be a valid signer and `key_id` a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn sage_http_signer_set_key_id(
    signer: *mut SageHttpSigner,
    key_id: *const c_char,
) -> SageResult {
    if signer.is_null() {
        return SageErrorCode::InvalidInput.into();
    }
    let Some(key_id) = c_str(key_id) else {
        return fail_with(SageErrorCode::InvalidInput, "key_id is not a valid string");
    };
    (*signer).inner.set_key_id(key_id);
    SageErrorCode::Success.into()
}

/// Free an HTTP signer
///
/// # Safety
/// `signer` must have been returned by `sage_http_signer_new` or be NULL.
#[no_mangle]
pub unsafe extern "C" fn sage_http_signer_free(signer: *mut SageHttpSigner) {
    if !signer.is_null() {
        let _ = Box::from_raw(signer);
    }
}

/// Sign a request with the sage-spec default components. Returns the
/// headers to add (`content-digest` when a body was given,
/// `signature-input`, `signature`). On a too-small buffer the required
/// count is written to `out_headers_count` and `InvalidInput` returned.
///
/// # Safety
/// All pointers must be valid; `out_signed_headers` must have room for
/// `*out_headers_count` entries.
#[no_mangle]
pub unsafe extern "C" fn sage_http_signer_sign_request(
    signer: *const SageHttpSigner,
    request: *const SageHttpRequest,
    out_signed_headers: *mut SageHttpHeader,
    out_headers_count: *mut size_t,
) -> SageResult {
    if signer.is_null()
        || request.is_null()
        || out_signed_headers.is_null()
        || out_headers_count.is_null()
    {
        return SageErrorCode::InvalidInput.into();
    }
    let request = &*request;
    let original = match headers_of(request.headers, request.headers_count) {
        Ok(h) => h,
        Err(code) => return code,
    };
    let http_request = match build_request(request) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let body = http_request.body().clone();
    let body_opt = if body.is_empty() {
        None
    } else {
        Some(body.as_slice())
    };
    match (*signer).inner.sign_request(http_request, body_opt) {
        Ok(signed) => emit_headers(
            &original,
            signed.headers(),
            out_signed_headers,
            out_headers_count,
        ),
        Err(e) => fail(e),
    }
}

/// Sign a response bound to the request it answers (reference responder
/// component set). Returns the headers to add to the response.
///
/// # Safety
/// All pointers must be valid; `out_signed_headers` must have room for
/// `*out_headers_count` entries.
#[no_mangle]
pub unsafe extern "C" fn sage_http_signer_sign_response(
    signer: *const SageHttpSigner,
    request: *const SageHttpRequest,
    response: *const SageHttpResponse,
    out_signed_headers: *mut SageHttpHeader,
    out_headers_count: *mut size_t,
) -> SageResult {
    if signer.is_null()
        || request.is_null()
        || response.is_null()
        || out_signed_headers.is_null()
        || out_headers_count.is_null()
    {
        return SageErrorCode::InvalidInput.into();
    }
    let response = &*response;
    let original = match headers_of(response.headers, response.headers_count) {
        Ok(h) => h,
        Err(code) => return code,
    };
    let (req, resp) = match (build_request(&*request), build_response(response)) {
        (Ok(r), Ok(s)) => (r, s),
        (Err(code), _) | (_, Err(code)) => return code,
    };
    let body = resp.body().clone();
    let body_opt = if body.is_empty() {
        None
    } else {
        Some(body.as_slice())
    };
    match (*signer).inner.sign_response(resp, &req, body_opt) {
        Ok(signed) => emit_headers(
            &original,
            signed.headers(),
            out_signed_headers,
            out_headers_count,
        ),
        Err(e) => fail(e),
    }
}

/// Free headers returned by the signing functions.
///
/// # Safety
/// `headers` must point to `count` entries whose strings were allocated by
/// this library.
#[no_mangle]
pub unsafe extern "C" fn sage_http_headers_free(headers: *mut SageHttpHeader, count: size_t) {
    if !headers.is_null() {
        for i in 0..count {
            let header = &mut *headers.add(i);
            if !header.name.is_null() {
                let _ = CString::from_raw(header.name as *mut c_char);
                header.name = ptr::null();
            }
            if !header.value.is_null() {
                let _ = CString::from_raw(header.value as *mut c_char);
                header.value = ptr::null();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeyPair, KeyType};
    use crate::did::Did;
    use crate::rfc9421::{verifier_for_tests, Expect};
    use ::http::HeaderMap;

    const DID: &str = "did:sage:ethereum:0x1111111111111111111111111111111111111111";
    const BODY: &[u8] = b"{\"amount\":1}";
    const OK: SageResult = SageErrorCode::Success as SageResult;
    const INVALID: SageResult = SageErrorCode::InvalidInput as SageResult;
    /// A body as C passes it.
    type Body = (*const c_uchar, size_t);

    /// Headers as C strings, with the views that point to them.
    struct CHeaders {
        _strings: Vec<(CString, CString)>,
        views: Vec<SageHttpHeader>,
    }

    impl CHeaders {
        fn new(map: &HeaderMap) -> Self {
            let strings: Vec<_> = map
                .iter()
                .map(|(n, v)| {
                    (
                        CString::new(n.as_str()).unwrap(),
                        CString::new(v.as_bytes()).unwrap(),
                    )
                })
                .collect();
            let views = strings
                .iter()
                .map(|(n, v)| SageHttpHeader {
                    name: n.as_ptr(),
                    value: v.as_ptr(),
                })
                .collect();
            Self {
                _strings: strings,
                views,
            }
        }
    }

    fn headers(lines: &[(&'static str, &str)]) -> HeaderMap {
        lines
            .iter()
            .map(|(name, value)| {
                let value = ::http::HeaderValue::from_bytes(value.as_bytes()).unwrap();
                (::http::HeaderName::from_static(name), value)
            })
            .collect()
    }

    /// Signs with the C functions and adds the headers to `message`.
    fn sign(
        key: &KeyPair,
        key_id: &str,
        message: &mut HeaderMap,
        run: impl Fn(*const SageHttpSigner, *mut SageHttpHeader, *mut size_t) -> SageResult,
    ) -> SageResult {
        let key = SageKeyPair { inner: key.clone() };
        let key_id = CString::new(key_id).unwrap();
        let mut signer = ptr::null_mut();
        let mut out = [const {
            SageHttpHeader {
                name: ptr::null(),
                value: ptr::null(),
            }
        }; 3];
        let mut count = out.len();
        unsafe {
            assert_eq!(sage_http_signer_new(&key, &mut signer), OK);
            assert_eq!(sage_http_signer_set_key_id(signer, key_id.as_ptr()), OK);
            let result = run(signer, out.as_mut_ptr(), &mut count);
            assert_eq!(out[0].value.is_null(), result != OK);
            if result == OK {
                for header in &out[..count] {
                    let name = ::http::HeaderName::from_static(match c_str(header.name) {
                        Some("content-digest") => "content-digest",
                        Some("signature-input") => "signature-input",
                        _ => "signature",
                    });
                    message.insert(name, c_str(header.value).unwrap().parse().unwrap());
                }
            }
            sage_http_headers_free(out.as_mut_ptr(), out.len());
            sage_http_signer_free(signer);
            result
        }
    }

    fn sign_request(
        key: &KeyPair,
        key_id: &str,
        uri: &str,
        lines: &[(&'static str, &str)],
        body: Body,
    ) -> Result<Request<()>, SageResult> {
        let (method, c_uri) = (CString::new("POST").unwrap(), CString::new(uri).unwrap());
        let mut request = Request::builder().method("POST").uri(uri).body(()).unwrap();
        *request.headers_mut() = headers(lines);
        let given = CHeaders::new(request.headers());
        let view = SageHttpRequest {
            method: method.as_ptr(),
            uri: c_uri.as_ptr(),
            headers: given.views.as_ptr(),
            headers_count: given.views.len(),
            body: body.0,
            body_len: body.1,
        };
        let sign_one = |signer, out, count| unsafe {
            sage_http_signer_sign_request(signer, &view, out, count)
        };
        match sign(key, key_id, request.headers_mut(), sign_one) {
            OK => Ok(request),
            refused => Err(refused),
        }
    }

    const URI: &str = "https://agent-b.example/mcp";
    const FULL: Body = (BODY.as_ptr(), BODY.len());

    #[test]
    fn a_signed_request_is_one_that_a_verifier_accepts() {
        for kind in [KeyType::Ed25519, KeyType::Secp256k1, KeyType::P256] {
            let key = KeyPair::generate(kind).unwrap();
            let signed =
                sign_request(&key, DID, URI, &[("content-type", "text/plain")], FULL).unwrap();
            let did = Did::parse(DID).unwrap();
            verifier_for_tests()
                .verify_request_with_known_key(
                    &signed,
                    BODY,
                    &Expect::default(),
                    &did,
                    key.public_key(),
                )
                .unwrap();
        }
    }

    #[test]
    fn a_signed_response_is_one_that_a_verifier_accepts() {
        let key = KeyPair::generate(KeyType::Ed25519).unwrap();
        let asked = sign_request(&key, DID, URI, &[], FULL).unwrap();
        let (method, uri) = (CString::new("POST").unwrap(), CString::new(URI).unwrap());
        let sent = CHeaders::new(asked.headers());
        let request = SageHttpRequest {
            method: method.as_ptr(),
            uri: uri.as_ptr(),
            headers: sent.views.as_ptr(),
            headers_count: sent.views.len(),
            body: ptr::null(),
            body_len: 0,
        };
        for (status, expected) in [(200, OK), (65_736, INVALID), (-1, INVALID)] {
            let view = SageHttpResponse {
                status,
                headers: ptr::null(),
                headers_count: 0,
                body: BODY.as_ptr(),
                body_len: BODY.len(),
            };
            let mut response = Response::new(());
            let sign_one = |signer, out, count| unsafe {
                sage_http_signer_sign_response(signer, &request, &view, out, count)
            };
            let result = sign(&key, DID, response.headers_mut(), sign_one);
            assert_eq!(result, expected, "{status}");
            if result == OK {
                let did = Did::parse(DID).unwrap();
                let verifier = verifier_for_tests();
                let expect = Expect::default();
                verifier
                    .verify_response_with_known_key(
                        &response,
                        BODY,
                        &asked,
                        &expect,
                        &did,
                        key.public_key(),
                    )
                    .unwrap();
            }
        }
    }

    #[test]
    fn signing_refuses_what_no_verifier_accepts() {
        let key = KeyPair::generate(KeyType::Ed25519).unwrap();
        let none: Body = (ptr::null(), 0);
        let sign = |key_id, uri, lines: &[(&'static str, &str)], body| {
            sign_request(&key, key_id, uri, lines, body).err()
        };
        assert_eq!(sign(DID, URI, &[("x-sage-did", DID)], none), None);
        for (key_id, uri, lines, body) in [
            ("key-1", URI, vec![], none),
            ("did:sage:ethereum:0xé", URI, vec![], none),
            (DID, "/mcp", vec![], none),
            (DID, "https://AGENT-B.example/mcp", vec![], none),
            (
                DID,
                URI,
                vec![("x-sage-did", "did:sage:ethereum:0x2")],
                none,
            ),
            (
                DID,
                URI,
                vec![("x-sage-did", "did:sage:ethereum:0xé")],
                none,
            ),
            (DID, URI, vec![("content-digest", "sha-256=:AAAA:")], FULL),
            (DID, URI, vec![("signature", "sig1=:AAAA:")], none),
            (DID, URI, vec![], (ptr::null(), 1)),
        ] {
            let result = sign(key_id, uri, &lines, body);
            assert_eq!(result, Some(INVALID), "{key_id} {uri} {lines:?}");
        }
    }
}
