//! FFI functions for HTTP message signatures (RFC 9421, sage-spec 03).
//!
//! Requests and responses are passed as `SageHttpRequest` /
//! `SageHttpResponse` views over caller-owned memory. Signing returns the
//! headers to add to the message (`content-digest` when a body was given,
//! `signature-input`, `signature`) as `SageHttpHeader` entries whose strings
//! are owned by the library and freed with `sage_http_headers_free`.

use super::*;
use crate::bindings;
use crate::error::Result;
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

pub(super) unsafe fn c_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok()
    }
}

fn invalid(detail: &str) -> Error {
    Error::InvalidInput(detail.into())
}

pub(super) unsafe fn bytes_of<'a>(p: *const c_char, what: &str) -> Result<&'a [u8]> {
    if p.is_null() {
        Err(invalid(&format!("{what} is NULL")))
    } else {
        Ok(CStr::from_ptr(p).to_bytes())
    }
}

pub(super) unsafe fn header_lines<'a>(
    ptr: *const SageHttpHeader,
    count: size_t,
) -> Result<Vec<(&'a [u8], &'a [u8])>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(invalid("headers is NULL"));
    }
    slice::from_raw_parts(ptr, count)
        .iter()
        .map(|header| {
            Ok((
                bytes_of(header.name, "a header name")?,
                bytes_of(header.value, "a header value")?,
            ))
        })
        .collect()
}

/// Bytes may be NULL when there are none.
pub(super) unsafe fn bytes_at<'a>(
    ptr: *const c_uchar,
    len: size_t,
    what: &str,
) -> Result<&'a [u8]> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() {
        Err(invalid(&format!("{what} is NULL")))
    } else {
        Ok(slice::from_raw_parts(ptr, len))
    }
}

/// A request that is not one of HTTP is a refusal; NULL is a fault of the
/// caller.
pub(super) unsafe fn request_of(r: &SageHttpRequest) -> Result<Request<&[u8]>> {
    let (method, uri) = (bytes_of(r.method, "method")?, bytes_of(r.uri, "uri")?);
    let headers = bindings::header_map(header_lines(r.headers, r.headers_count)?)?;
    let body = bytes_at(r.body, r.body_len, "the body")?;
    Ok(bindings::request(method, uri, headers, body)?)
}

/// See [`request_of`].
pub(super) unsafe fn response_of(r: &SageHttpResponse) -> Result<Response<&[u8]>> {
    let headers = bindings::header_map(header_lines(r.headers, r.headers_count)?)?;
    let body = bytes_at(r.body, r.body_len, "the body")?;
    Ok(bindings::response(r.status.into(), headers, body)?)
}

/// What a signer cannot sign is a fault of the caller.
fn unsigned(e: Error) -> SageResult {
    match e {
        Error::Rejected(refused) => fail(invalid(refused.detail())),
        e => fail(e),
    }
}

/// Write the headers added by signing into caller-provided entries.
unsafe fn emit_headers(
    had_digest: bool,
    signed: &::http::HeaderMap,
    out: *mut SageHttpHeader,
    out_count: *mut size_t,
) -> SageResult {
    let mut names: Vec<&str> = Vec::new();
    if !had_digest && signed.contains_key("content-digest") {
        names.push("content-digest");
    }
    names.push("signature-input");
    names.push("signature");
    if names.len() > *out_count {
        *out_count = names.len();
        return too_small();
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
        return null_argument();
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
        return null_argument();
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
        return null_argument();
    }
    let request = match request_of(&*request) {
        Ok(request) => request,
        Err(e) => return unsigned(e),
    };
    let had_digest = request.headers().contains_key("content-digest");
    let body = *request.body();
    match (*signer).inner.sign_request(request, Some(body)) {
        Ok(signed) => emit_headers(
            had_digest,
            signed.headers(),
            out_signed_headers,
            out_headers_count,
        ),
        Err(e) => fail(e),
    }
}

/// Sign a response bound to the request it answers (reference responder
/// component set). Returns the headers to add to the response. `request` is the
/// signed request as received, with its body.
///
/// Verify the request first (`sage_http_check_request`). This function checks
/// the form of the signature fields of `request` and that the body matches
/// `Content-Digest`, not the signature.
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
        return null_argument();
    }
    let (request, response) = match (request_of(&*request), response_of(&*response)) {
        (Ok(request), Ok(response)) => (request, response),
        (Err(e), _) | (_, Err(e)) => return unsigned(e),
    };
    let had_digest = response.headers().contains_key("content-digest");
    let body = *response.body();
    match (*signer)
        .inner
        .sign_response(response, &request, Some(body))
    {
        Ok(signed) => emit_headers(
            had_digest,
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
    use std::result::Result;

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
    ) -> Result<Request<&'static [u8]>, SageResult> {
        let (method, c_uri) = (CString::new("POST").unwrap(), CString::new(uri).unwrap());
        let mut request = Request::post(uri).body(BODY).unwrap();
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
            body: BODY.as_ptr(),
            body_len: BODY.len(),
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
    fn a_digest_that_the_request_has_is_not_given_back() {
        let key = KeyPair::generate(KeyType::Ed25519).unwrap();
        let digest = crate::rfc9421::content_digest(BODY);
        for (lines, lines_of_digest) in [(vec![], 1), (vec![("content-digest", &*digest)], 0)] {
            let mut request = Request::post(URI).body(BODY).unwrap();
            *request.headers_mut() = headers(&lines);
            let added = {
                let (method, uri) = (c"POST", CString::new(URI).unwrap());
                let given = CHeaders::new(request.headers());
                let view = SageHttpRequest {
                    method: method.as_ptr(),
                    uri: uri.as_ptr(),
                    headers: given.views.as_ptr(),
                    headers_count: given.views.len(),
                    body: BODY.as_ptr(),
                    body_len: BODY.len(),
                };
                let mut added = HeaderMap::new();
                let result = sign(&key, DID, &mut added, |signer, out, count| unsafe {
                    sage_http_signer_sign_request(signer, &view, out, count)
                });
                assert_eq!(result, OK);
                added
            };
            assert_eq!(added.len(), 2 + lines_of_digest);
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
