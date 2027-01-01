//! WASM bindings for HTTP message signatures (RFC 9421, sage-spec 03).
//!
//! Headers are exchanged as JSON objects encoded in strings
//! (`{"content-type":"application/json", ...}`) to keep the binding free
//! of JavaScript object plumbing; bodies as byte arrays.

use super::*;
use crate::rfc9421::HttpSigner;
use std::collections::BTreeMap;

fn headers_from_json(json: &str) -> WasmResult<BTreeMap<String, String>> {
    if json.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str::<BTreeMap<String, String>>(json).map_err(|e| WasmError {
        message: format!("headers must be a JSON object of strings: {e}"),
    })
}

fn build_request(
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> WasmResult<::http::Request<Vec<u8>>> {
    let mut b = ::http::Request::builder().method(method).uri(url);
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    b.body(body.to_vec()).map_err(|e| WasmError {
        message: format!("invalid request: {e}"),
    })
}

fn build_response(
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> WasmResult<::http::Response<Vec<u8>>> {
    let mut b = ::http::Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    b.body(body.to_vec()).map_err(|e| WasmError {
        message: format!("invalid response: {e}"),
    })
}

fn added_headers(
    original: &BTreeMap<String, String>,
    signed: &::http::HeaderMap,
) -> WasmResult<String> {
    let mut out = BTreeMap::new();
    for name in ["content-digest", "signature-input", "signature"] {
        if name == "content-digest" && original.keys().any(|k| k.eq_ignore_ascii_case(name)) {
            continue;
        }
        if let Some(v) = signed.get(name) {
            let v = v.to_str().map_err(|_| WasmError {
                message: format!("{name} is not visible ASCII"),
            })?;
            out.insert(name.to_string(), v.to_string());
        }
    }
    serde_json::to_string(&out).map_err(|e| WasmError {
        message: format!("headers: {e}"),
    })
}

/// The body to sign: an empty one means that the message has none.
fn body_opt(body: &[u8]) -> Option<&[u8]> {
    if body.is_empty() {
        None
    } else {
        Some(body)
    }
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

    /// Sign a request. Returns a JSON object of the headers to add
    /// (`content-digest` when a body was given, `signature-input`, `signature`).
    #[wasm_bindgen(js_name = signRequest)]
    pub fn sign_request(
        &self,
        method: &str,
        url: &str,
        headers_json: &str,
        body: &[u8],
    ) -> WasmResult<String> {
        let headers = headers_from_json(headers_json)?;
        let req = build_request(method, url, &headers, body)?;
        let signed = self.inner.sign_request(req, body_opt(body))?;
        added_headers(&headers, signed.headers())
    }

    /// Sign a response bound to the request it answers. Returns the headers to add.
    #[wasm_bindgen(js_name = signResponse)]
    pub fn sign_response(
        &self,
        request_method: &str,
        request_url: &str,
        request_headers_json: &str,
        status: u16,
        response_headers_json: &str,
        body: &[u8],
    ) -> WasmResult<String> {
        let req = build_request(
            request_method,
            request_url,
            &headers_from_json(request_headers_json)?,
            &[],
        )?;
        let headers = headers_from_json(response_headers_json)?;
        let resp = build_response(status, &headers, body)?;
        let signed = self.inner.sign_response(resp, &req, body_opt(body))?;
        added_headers(&headers, signed.headers())
    }
}

/// `Content-Digest` header value for a body.
#[wasm_bindgen(js_name = contentDigest)]
pub fn content_digest(body: &[u8]) -> String {
    crate::rfc9421::content_digest(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did::Did;
    use crate::rfc9421::{verifier_for_tests, Expect};

    const DID: &str = "did:sage:ethereum:0x1234";
    const URL: &str = "https://example.com/api?x=1";
    const HEADERS: &str = r#"{"content-type":"application/json"}"#;

    fn signer(key: &WasmKeyPair) -> WasmHttpSigner {
        let mut signer = WasmHttpSigner::new(key);
        signer.set_key_id(DID);
        signer
    }

    fn merged(a: &str, b: &str) -> String {
        let mut all = headers_from_json(a).unwrap();
        all.extend(headers_from_json(b).unwrap());
        serde_json::to_string(&all).unwrap()
    }

    #[test]
    fn signed_messages_are_ones_that_a_verifier_accepts() {
        let (expect, did) = (Expect::default(), Did::parse(DID).unwrap());
        for key in [
            WasmKeyPair::generate_ed25519().unwrap(),
            WasmKeyPair::generate_secp256k1().unwrap(),
        ] {
            let (signer, verifier) = (signer(&key), verifier_for_tests());
            let added = signer.sign_request("POST", URL, HEADERS, b"{}").unwrap();
            let asked = merged(HEADERS, &added);
            let lines = headers_from_json(&asked).unwrap();
            let request = build_request("POST", URL, &lines, b"").unwrap();
            let public = key.inner.public_key();
            verifier
                .verify_request_with_known_key(&request, b"{}", &expect, &did, public)
                .unwrap();

            let added = signer
                .sign_response("POST", URL, &asked, 200, HEADERS, b"ok")
                .unwrap();
            let lines = headers_from_json(&merged(HEADERS, &added)).unwrap();
            let response = build_response(200, &lines, b"").unwrap();
            verifier
                .verify_response_with_known_key(&response, b"ok", &request, &expect, &did, public)
                .unwrap();
        }
    }

    #[test]
    fn signing_refuses_what_no_verifier_accepts() {
        let key = WasmKeyPair::generate_ed25519().unwrap();
        let mut signer = signer(&key);
        assert!(signer.sign_request("GET", URL, "{}", b"").is_ok());
        assert!(signer.sign_request("GET", "/api", "{}", b"").is_err());
        let other = r#"{"x-sage-did":"did:sage:ethereum:0x1235"}"#;
        assert!(signer.sign_request("GET", URL, other, b"").is_err());
        let unsigned = signer.sign_response("GET", URL, "{}", 200, "{}", b"");
        assert!(unsigned.is_err());
        for key_id in ["", "key-1", "did:sage:ethereum:0xé"] {
            signer.set_key_id(key_id);
            assert!(
                signer.sign_request("GET", URL, "{}", b"").is_err(),
                "{key_id}"
            );
        }
    }

    #[test]
    fn rejects_non_object_headers() {
        assert!(headers_from_json("[1,2]").is_err());
        assert!(headers_from_json("").unwrap().is_empty());
    }
}
