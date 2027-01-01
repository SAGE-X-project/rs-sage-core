//! WASM bindings for HTTP message signatures (RFC 9421, sage-spec 03).
//!
//! Header lines are a JSON array of pairs in a string, in the order of the
//! message and with every repetition:
//! `[["content-type","application/json"],["x-a","1"],["x-a","2"]]`. A body is a
//! `Uint8Array` of at most 16 MiB; a longer one is not copied, and the function
//! that signs or checks the message refuses it. `check.rs` has the functions
//! that verify.

use super::*;
use crate::bindings;
use crate::rejection::Reason;
use crate::rfc9421::{check_body_length, HttpSigner};
use ::http::{HeaderMap, Request, Response};

type Lines = Vec<(String, String)>;

pub(super) fn headers_from_json(json: &str) -> WasmResult<Lines> {
    let what = "headers must be a JSON array of pairs";
    Ok(bindings::from_json(
        json.as_bytes(),
        what,
        Reason::Malformed,
    )?)
}

/// The body of a message, if it is not too long.
type Body = Result<Vec<u8>, Rejection>;

fn body(value: &Uint8Array) -> WasmResult<Body> {
    bytes_within(value, "the body", check_body_length)
}

fn content(body: &Body) -> Result<&[u8], Rejection> {
    body.as_deref().map_err(Clone::clone)
}

pub(super) fn header_map(lines: &Lines) -> Result<HeaderMap, Rejection> {
    bindings::header_map(lines.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())))
}

/// A request: the one to sign, the one that was received, or the one that a
/// response answers.
#[wasm_bindgen]
pub struct WasmHttpRequest {
    method: String,
    url: String,
    headers: Lines,
    body: Body,
}

#[wasm_bindgen]
impl WasmHttpRequest {
    /// `url` is absolute, `headersJson` an array of pairs, and `body` the whole
    /// body as transferred.
    #[wasm_bindgen(constructor)]
    pub fn new(
        method: &str,
        url: &str,
        headers_json: &str,
        body: &Uint8Array,
    ) -> WasmResult<WasmHttpRequest> {
        Self::with_body(method, url, headers_json, self::body(body)?)
    }
}

impl WasmHttpRequest {
    pub(super) fn with_body(
        method: &str,
        url: &str,
        headers_json: &str,
        body: Body,
    ) -> WasmResult<WasmHttpRequest> {
        Ok(WasmHttpRequest {
            method: method.into(),
            url: url.into(),
            headers: headers_from_json(headers_json)?,
            body,
        })
    }

    pub(super) fn parts(&self) -> Result<Request<&[u8]>, Rejection> {
        let (headers, body) = (header_map(&self.headers)?, content(&self.body)?);
        let (method, url) = (self.method.as_bytes(), self.url.as_bytes());
        bindings::request(method, url, headers, body)
    }
}

/// A response: the one to sign or the one that was received.
#[wasm_bindgen]
pub struct WasmHttpResponse {
    status: i64,
    headers: Lines,
    body: Body,
}

#[wasm_bindgen]
impl WasmHttpResponse {
    /// `headersJson` is an array of pairs and `body` the whole body as
    /// transferred.
    #[wasm_bindgen(constructor)]
    pub fn new(status: f64, headers_json: &str, body: &Uint8Array) -> WasmResult<WasmHttpResponse> {
        Self::with_body(status, headers_json, self::body(body)?)
    }
}

impl WasmHttpResponse {
    pub(super) fn with_body(
        status: f64,
        headers_json: &str,
        body: Body,
    ) -> WasmResult<WasmHttpResponse> {
        Ok(WasmHttpResponse {
            status: whole(status, "status")? as i64,
            headers: headers_from_json(headers_json)?,
            body,
        })
    }

    pub(super) fn parts(&self) -> Result<Response<&[u8]>, Rejection> {
        let (headers, body) = (header_map(&self.headers)?, content(&self.body)?);
        bindings::response(self.status, headers, body)
    }
}

/// What a signer cannot sign is a fault of the caller.
fn unsigned(refused: Rejection) -> WasmError {
    Error::InvalidInput(refused.detail().into()).into()
}

/// The lines that signing added, as a JSON array of pairs.
fn added_headers(had_digest: bool, signed: &HeaderMap) -> WasmResult<String> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for name in ["content-digest", "signature-input", "signature"] {
        if had_digest && name == "content-digest" {
            continue;
        }
        if let Some(value) = signed.get(name) {
            let value = value
                .to_str()
                .map_err(|_| WasmError::new(format!("{name} is not visible ASCII")))?;
            out.push((name, value));
        }
    }
    serde_json::to_string(&out).map_err(|e| WasmError::new(format!("headers: {e}")))
}

/// Signs requests and responses.
#[wasm_bindgen]
pub struct WasmHttpSigner {
    inner: HttpSigner,
}

#[wasm_bindgen]
impl WasmHttpSigner {
    /// Create a signer. Set the DID of the agent with `setKeyId` before you sign.
    #[wasm_bindgen(constructor)]
    pub fn new(keypair: &WasmKeyPair) -> WasmHttpSigner {
        WasmHttpSigner {
            inner: HttpSigner::new(keypair.inner.clone()),
        }
    }

    /// Set the `keyid` parameter (`did:sage:…` or `did:sage:…#key-1`).
    #[wasm_bindgen(js_name = setKeyId)]
    pub fn set_key_id(&mut self, key_id: &str) {
        self.inner.set_key_id(key_id);
    }

    /// The `keyid` this signer uses.
    #[wasm_bindgen(getter, js_name = keyId)]
    pub fn key_id(&self) -> String {
        self.inner.key_id().to_string()
    }

    /// Sign a request. Returns the header lines to add as a JSON array of pairs
    /// (`content-digest` when there is a body, `signature-input`, `signature`).
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(&self, request: &WasmHttpRequest) -> WasmResult<String> {
        let parts = request.parts().map_err(unsigned)?;
        let had_digest = parts.headers().contains_key("content-digest");
        let body = *parts.body();
        let signed = self.inner.sign_request(parts, Some(body))?;
        added_headers(had_digest, signed.headers())
    }

    /// Sign the response to `request`, the signed request as received, with its
    /// body. Returns the header lines to add to the response as a JSON array of
    /// pairs.
    ///
    /// Verify the request first (`checkRequest`). This function checks the form
    /// of the signature fields of `request` and that the body matches
    /// `Content-Digest`, not the signature.
    #[wasm_bindgen(js_name = signResponse)]
    pub fn sign_response(
        &self,
        request: &WasmHttpRequest,
        response: &WasmHttpResponse,
    ) -> WasmResult<String> {
        let asked = request.parts().map_err(unsigned)?;
        let parts = response.parts().map_err(unsigned)?;
        let had_digest = parts.headers().contains_key("content-digest");
        let body = *parts.body();
        let signed = self.inner.sign_response(parts, &asked, Some(body))?;
        added_headers(had_digest, signed.headers())
    }
}

/// `Content-Digest` header value for a body.
#[wasm_bindgen(js_name = contentDigest)]
pub fn content_digest(body: &Uint8Array) -> WasmResult<String> {
    Ok(crate::rfc9421::content_digest(&bytes(body, "the body")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::Did;
    use crate::rfc9421::{content_digest, verifier_for_tests, Expect};

    const DID: &str = "did:sage:ethereum:0x1234";
    const URL: &str = "https://example.com/api?x=1";
    const HEADERS: &str = r#"[["content-type","text/plain"],["x-a","1"],["x-a","2"]]"#;

    fn signer(key: &WasmKeyPair) -> WasmHttpSigner {
        let mut signer = WasmHttpSigner::new(key);
        signer.set_key_id(DID);
        signer
    }

    fn request(url: &str, headers: &str, body: &[u8]) -> WasmHttpRequest {
        WasmHttpRequest::with_body("POST", url, headers, Ok(body.into())).unwrap()
    }

    fn response(headers: &str, body: &[u8]) -> WasmHttpResponse {
        WasmHttpResponse::with_body(200.0, headers, Ok(body.into())).unwrap()
    }

    fn merged(a: &str, b: &str) -> String {
        let lines = [headers_from_json(a).unwrap(), headers_from_json(b).unwrap()];
        serde_json::to_string(&lines.concat()).unwrap()
    }

    #[test]
    fn signed_messages_are_ones_that_a_verifier_accepts() {
        let (expect, did) = (Expect::default(), Did::parse(DID).unwrap());
        for key in [
            WasmKeyPair::generate_ed25519().unwrap(),
            WasmKeyPair::generate_secp256k1().unwrap(),
        ] {
            let (signer, verifier) = (signer(&key), verifier_for_tests());
            let added = signer.sign_request(&request(URL, HEADERS, b"{}")).unwrap();
            let asked = request(URL, &merged(HEADERS, &added), b"{}");
            let parts = asked.parts().unwrap();
            assert_eq!(parts.headers().get_all("x-a").iter().count(), 2);
            let public = key.inner.public_key();
            verifier
                .verify_request_with_known_key(&parts, b"{}", &expect, &did, public)
                .unwrap();

            let added = signer.sign_response(&asked, &response(HEADERS, b"ok"));
            let response = response(&merged(HEADERS, &added.unwrap()), b"ok");
            let answer = response.parts().unwrap();
            verifier
                .verify_response_with_known_key(&answer, b"ok", &parts, &expect, &did, public)
                .unwrap();
        }
    }

    #[test]
    fn signing_refuses_what_no_verifier_accepts() {
        let key = WasmKeyPair::generate_ed25519().unwrap();
        let mut signer = signer(&key);
        let sign = |signer: &WasmHttpSigner, url, headers| {
            signer.sign_request(&request(url, headers, b"")).is_ok()
        };
        assert!(sign(&signer, URL, "[]"));
        assert!(!sign(&signer, "/api", "[]"));
        assert!(!sign(&signer, "https://example.com/api#part", "[]"));
        assert!(!sign(&signer, URL, r#"[["a b","1"]]"#));
        let error = signer.sign_request(&request(URL, r#"[["a b","1"]]"#, b""));
        assert!(error.unwrap_err().reason().is_none());
        assert!(!sign(
            &signer,
            URL,
            r#"[["x-sage-did","did:sage:ethereum:0x1235"]]"#
        ));
        let empty = response("[]", b"");
        assert!(signer
            .sign_response(&request(URL, "[]", b""), &empty)
            .is_err());
        // The response to a request with a body that nothing binds.
        let asked = signer.sign_request(&request(URL, "[]", b"")).unwrap();
        assert!(signer
            .sign_response(&request(URL, &asked, b""), &empty)
            .is_ok());
        assert!(signer
            .sign_response(&request(URL, &asked, b"{}"), &empty)
            .is_err());
        for key_id in ["", "key-1", "did:sage:ethereum:0xé"] {
            signer.set_key_id(key_id);
            assert!(!sign(&signer, URL, "[]"), "{key_id}");
        }
    }

    #[test]
    fn a_digest_that_the_request_has_is_not_given_back() {
        let signer = signer(&WasmKeyPair::generate_ed25519().unwrap());
        let digest = serde_json::to_string(&[("content-digest", content_digest(b"{}"))]).unwrap();
        for (headers, added) in [("[]", 3), (&*digest, 2)] {
            let lines = signer.sign_request(&request(URL, headers, b"{}")).unwrap();
            assert_eq!(headers_from_json(&lines).unwrap().len(), added);
        }
    }

    #[test]
    fn headers_are_an_array_of_pairs() {
        assert!(headers_from_json("[]").unwrap().is_empty());
        for json in [
            "",
            "{}",
            r#"{"a":"1"}"#,
            "[1]",
            r#"[["a"]]"#,
            r#"[["a","1","2"]]"#,
            r#"[["a",1]]"#,
        ] {
            assert!(headers_from_json(json).is_err(), "{json}");
        }
    }
}
