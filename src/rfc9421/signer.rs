//! HTTP message signing for RFC 9421 (sage-spec `03-rfc9421.md`).

use crate::clock;
use crate::crypto::{KeyPair, KeyType, Signer as CryptoSigner};
use crate::error::{Error, Result};
use crate::rejection::Rejection;
use crate::rfc9421::base::{request_base, response_base, RequestParts, ResponseParts};
use crate::rfc9421::digest::check_size;
use crate::rfc9421::fields::Bare;
use crate::rfc9421::received::{one_line, CONTENT_DIGEST, SIGNATURE, SIGNATURE_INPUT};
use crate::rfc9421::{
    content_digest, format_signature_input, ReceivedSignature, SignatureAlgorithm,
    SignatureComponent, SignatureParams,
};
use http::{HeaderMap, HeaderValue, Request, Response};

/// Components SAGE signers cover on a request with a body
/// (`03-rfc9421.md` §3). `content-type` and `content-digest` are dropped
/// when the request has no body.
pub fn default_request_components() -> Vec<SignatureComponent> {
    vec![
        SignatureComponent::Method,
        SignatureComponent::TargetUri,
        SignatureComponent::Authority,
        SignatureComponent::Header("content-type".into()),
        SignatureComponent::Header("content-digest".into()),
        SignatureComponent::Header("x-sage-did".into()),
        SignatureComponent::Header("date".into()),
    ]
}

/// Components the reference responder covers (`03-rfc9421.md` §4): the
/// status, the request's method/target/authority bound with `;req`, the
/// request's `content-digest` and `signature` when present, and the
/// response's `content-type` and `content-digest` when present.
pub fn default_response_components<B, R>(
    response: &Response<B>,
    request: &Request<R>,
    has_body: bool,
) -> Vec<SignatureComponent> {
    let mut covered = vec![
        SignatureComponent::Status,
        SignatureComponent::Method.req(),
        SignatureComponent::TargetUri.req(),
        SignatureComponent::Authority.req(),
    ];
    if request.headers().contains_key("content-digest") {
        covered.push(SignatureComponent::Header("content-digest".into()).req());
    }
    if request.headers().contains_key("signature") {
        covered.push(SignatureComponent::Header("signature".into()).req());
    }
    if response.headers().contains_key("content-type") {
        covered.push(SignatureComponent::Header("content-type".into()));
    }
    if has_body {
        covered.push(SignatureComponent::Header("content-digest".into()));
    }
    covered
}

/// RFC 9421 `alg` identifier for a key type (sage-spec `01-crypto.md` §3).
pub fn algorithm_for(key_type: KeyType) -> SignatureAlgorithm {
    match key_type {
        KeyType::Ed25519 => SignatureAlgorithm::Ed25519,
        KeyType::Secp256k1 => SignatureAlgorithm::EcdsaSecp256k1Sha256,
        KeyType::P256 => SignatureAlgorithm::EcdsaP256Sha256,
    }
}

/// Signs HTTP requests and responses.
///
/// It signs only what a verifier of the profile accepts, and returns
/// [`Error::InvalidInput`] for anything else: a message that has a signature, a
/// `Content-Digest` or an `X-SAGE-DID` that is not the right one, an authority
/// that is not in its normal form, a body over 16 MiB, or a response to a request
/// that is not signed or whose body does not match its `Content-Digest`.
pub struct HttpSigner {
    keypair: KeyPair,
    key_id: String,
    label: String,
    default_components: Vec<SignatureComponent>,
}

impl HttpSigner {
    /// Create a signer. Set the DID of the agent with
    /// [`HttpSigner::with_key_id`] before you sign: until then `keyid` is the
    /// id of the key, which is not a DID.
    pub fn new(keypair: KeyPair) -> Self {
        let key_id = keypair.public_key().key_id();
        Self {
            keypair,
            key_id,
            label: "sig1".into(),
            default_components: default_request_components(),
        }
    }

    /// Set the `keyid` parameter (`did:sage:…` or `did:sage:…#key-1`).
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = key_id.into();
        self
    }

    /// Change the `keyid` parameter in place.
    pub fn set_key_id(&mut self, key_id: impl Into<String>) {
        self.key_id = key_id.into();
    }

    /// Set the signature label (default `sig1`).
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Replace the default covered components for requests.
    pub fn with_default_components(mut self, components: Vec<SignatureComponent>) -> Self {
        self.default_components = components;
        self
    }

    /// The `keyid` this signer uses.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &'static str {
        algorithm_for(self.keypair.key_type()).identifier()
    }

    /// Fresh parameters: `keyid`, `alg`, `created = now`, random `nonce`.
    pub fn fresh_params(&self) -> Result<SignatureParams> {
        Ok(SignatureParams {
            key_id: Some(self.key_id.clone()),
            alg: Some(self.algorithm().to_string()),
            created: Some(clock::unix_seconds()?),
            expires: None,
            nonce: Some(uuid::Uuid::new_v4().to_string()),
        })
    }

    /// Sign a request with the default components. `body` sets
    /// `Content-Digest`; pass `None` or an empty one for a request without a
    /// body. Header components that the request does not have are left out,
    /// and so is `content-type` without a body.
    pub fn sign_request<B>(&self, request: Request<B>, body: Option<&[u8]>) -> Result<Request<B>> {
        let params = self.fresh_params()?;
        let has_body = body.is_some_and(|body| !body.is_empty());
        let components: Vec<SignatureComponent> = self
            .default_components
            .iter()
            .filter(|c| match c {
                SignatureComponent::Header(name) if name == CONTENT_DIGEST => has_body,
                SignatureComponent::Header(name) => {
                    request.headers().contains_key(name) && (has_body || name != "content-type")
                }
                _ => true,
            })
            .cloned()
            .collect();
        self.sign_request_with(request, body, &components, &params)
    }

    /// Sign a request with explicit components and parameters (used by the
    /// test vectors and by callers that manage `created`/`nonce`).
    pub fn sign_request_with<B>(
        &self,
        mut request: Request<B>,
        body: Option<&[u8]>,
        components: &[SignatureComponent],
        params: &SignatureParams,
    ) -> Result<Request<B>> {
        let body = body.unwrap_or_default();
        prepare(request.headers_mut(), body)?;
        let input = self.input(components, params);
        let signature = read_input(&input)?;
        let base = request_base(&signature, &RequestParts::new(&request, body)).map_err(refuse)?;
        self.finish(request.headers_mut(), &input, &signature, &base)?;
        Ok(request)
    }

    /// Sign a response bound to the signed request it answers, with the
    /// reference responder's component set. `request` has the body that was
    /// received, and a `Content-Digest` when that is not empty.
    ///
    /// Verify the request first: this checks the form of its signature fields
    /// and that its body matches `Content-Digest`, but has no key to check its
    /// signature.
    pub fn sign_response<B, R: AsRef<[u8]>>(
        &self,
        response: Response<B>,
        request: &Request<R>,
        body: Option<&[u8]>,
    ) -> Result<Response<B>> {
        let params = self.fresh_params()?;
        let has_body = body.is_some_and(|body| !body.is_empty());
        let components = default_response_components(&response, request, has_body);
        self.sign_response_with(response, request, body, &components, &params)
    }

    /// Sign a response with explicit components and parameters. Verify the
    /// request first, as for [`HttpSigner::sign_response`].
    pub fn sign_response_with<B, R: AsRef<[u8]>>(
        &self,
        mut response: Response<B>,
        request: &Request<R>,
        body: Option<&[u8]>,
        components: &[SignatureComponent],
        params: &SignatureParams,
    ) -> Result<Response<B>> {
        let body = body.unwrap_or_default();
        prepare(response.headers_mut(), body)?;
        let input = self.input(components, params);
        let signature = read_input(&input)?;
        let base = response_base(
            &signature,
            &ResponseParts::new(&response, body),
            &RequestParts::new(request, request.body().as_ref()),
        )
        .map_err(refuse)?;
        self.finish(response.headers_mut(), &input, &signature, &base)?;
        Ok(response)
    }

    /// The text that the signature of a request without a body is over, for
    /// diagnostics.
    pub fn signature_base<B>(
        request: &Request<B>,
        components: &[SignatureComponent],
        params: &SignatureParams,
    ) -> Result<String> {
        let input = format!("sig1={}", format_signature_input(components, params));
        request_base(&read_input(&input)?, &RequestParts::new(request, &[])).map_err(refuse)
    }

    /// The value of `Signature-Input`.
    fn input(&self, components: &[SignatureComponent], params: &SignatureParams) -> String {
        format!(
            "{}={}",
            self.label,
            format_signature_input(components, params)
        )
    }

    /// Check what the base does not show, sign it and add the two fields.
    fn finish(
        &self,
        headers: &mut HeaderMap,
        input: &str,
        signature: &ReceivedSignature,
        base: &str,
    ) -> Result<()> {
        let params = signature.params();
        signature.signer(headers).map_err(refuse)?;
        if params
            .alg
            .as_deref()
            .is_some_and(|alg| alg != self.algorithm())
        {
            return Err(Error::InvalidInput("alg is not the one of the key".into()));
        }
        if params
            .expires
            .is_some_and(|expires| params.created >= Some(expires))
        {
            return Err(Error::InvalidInput("expires is not after created".into()));
        }
        let bytes = Bare::Bytes(self.keypair.sign(base.as_bytes())?.to_bytes());
        insert(headers, SIGNATURE_INPUT, input)?;
        insert(headers, SIGNATURE, &format!("{}={bytes}", self.label))?;
        // The limits on sizes hold for the whole message.
        ReceivedSignature::parse(headers, None).map_err(refuse)?;
        Ok(())
    }
}

/// A fault in the message or in the arguments, not in a message of a peer.
fn refuse(reason: Rejection) -> Error {
    Error::InvalidInput(format!("the message cannot be signed: {}", reason.detail()))
}

fn read_input(input: &str) -> Result<ReceivedSignature> {
    ReceivedSignature::from_input(input).map_err(refuse)
}

/// Set `Content-Digest` for a body, in a message without a signature.
fn prepare(headers: &mut HeaderMap, body: &[u8]) -> Result<()> {
    check_size(body).map_err(refuse)?;
    if headers.contains_key(SIGNATURE_INPUT) || headers.contains_key(SIGNATURE) {
        return Err(Error::InvalidInput(
            "the message already has a signature".into(),
        ));
    }
    let digest = (!body.is_empty()).then(|| content_digest(body));
    let present = one_line(headers, CONTENT_DIGEST).map_err(refuse)?;
    if present.is_some() && present != digest.as_deref() {
        return Err(Error::InvalidInput(
            "Content-Digest is not the one of the body".into(),
        ));
    }
    match digest {
        Some(digest) => insert(headers, CONTENT_DIGEST, &digest),
        None => Ok(()),
    }
}

fn insert(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<()> {
    let value = HeaderValue::from_str(value)
        .map_err(|_| Error::InvalidInput(format!("{name} is not a header value")))?;
    headers
        .try_insert(name, value)
        .map_err(|_| Error::InvalidInput("the message has too many header fields".into()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Verifier as _;

    const DID: &str = "did:sage:ethereum:0xabc";

    fn signer(kind: KeyType) -> HttpSigner {
        HttpSigner::new(KeyPair::generate(kind).unwrap()).with_key_id(format!("{DID}#key-1"))
    }

    fn request(lines: &[(&str, &str)]) -> Request<&'static [u8]> {
        let start = Request::builder()
            .method("POST")
            .uri("https://agent-b.example/mcp");
        lines
            .iter()
            // As bytes, which can also be a value that is not ASCII
            .fold(start, |b, (name, value)| b.header(*name, value.as_bytes()))
            .body(&b"{}"[..])
            .unwrap()
    }

    fn input(headers: &HeaderMap) -> &str {
        headers[SIGNATURE_INPUT].to_str().unwrap()
    }

    #[test]
    fn a_request_covers_what_it_has() {
        let lines = [
            ("content-type", "application/json"),
            ("x-sage-did", DID),
            ("date", "Tue, 01 Sep 2026 12:00:00 GMT"),
        ];
        let signer = signer(KeyType::Ed25519);
        let signed = signer.sign_request(request(&lines), Some(b"{}")).unwrap();
        let start = "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"content-type\" \"content-digest\" \"x-sage-did\" \"date\");keyid=\"did:sage:ethereum:0xabc#key-1\";alg=\"ed25519\";created=";
        assert!(input(signed.headers()).starts_with(start));
        assert!(input(signed.headers()).contains(";nonce=\""));
        assert_eq!(signed.headers()[CONTENT_DIGEST], content_digest(b"{}"));

        for body in [None, Some(&b""[..])] {
            let signed = signer.sign_request(request(&lines), body).unwrap();
            let start =
                "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"x-sage-did\" \"date\");";
            assert!(input(signed.headers()).starts_with(start));
            assert!(!signed.headers().contains_key(CONTENT_DIGEST));
        }
    }

    /// A `HeaderMap` holds a limited number of fields.
    #[test]
    fn a_message_without_room_for_the_signature_is_not_signed() {
        let signer = signer(KeyType::Ed25519);
        let asked = signer.sign_request(request(&[]), Some(b"{}")).unwrap();
        let mut headers = HeaderMap::new();
        for i in 0.. {
            let name = http::HeaderName::try_from(format!("x-{i}")).unwrap();
            if headers
                .try_insert(name, HeaderValue::from_static("1"))
                .is_err()
            {
                break;
            }
        }
        let mut full = request(&[]);
        *full.headers_mut() = headers.clone();
        let mut answer = Response::new(());
        *answer.headers_mut() = headers;
        for body in [None, Some(&b"{}"[..])] {
            let request = signer.sign_request(full.clone(), body).map(|_| ());
            let response = signer.sign_response(answer.clone(), &asked, body);
            for signed in [request, response.map(|_| ())] {
                let error = signed.unwrap_err().to_string();
                assert!(error.ends_with("too many header fields"), "{error}");
            }
        }
    }

    #[test]
    fn a_body_over_the_limit_is_not_signed() {
        let signer = signer(KeyType::Ed25519);
        let asked = signer.sign_request(request(&[]), Some(b"{}")).unwrap();
        let limit = 16 * 1024 * 1024;
        let body = vec![b'a'; limit + 1];
        for (body, signed) in [(&body[..limit], true), (&body, false)] {
            let result = signer.sign_request(request(&[]), Some(body));
            assert_eq!(result.is_ok(), signed);
            let result = signer.sign_response(Response::new(()), &asked, Some(body));
            assert_eq!(result.is_ok(), signed);
        }
    }

    #[test]
    fn a_signature_is_over_the_base() {
        for kind in [KeyType::Ed25519, KeyType::Secp256k1, KeyType::P256] {
            let signer = signer(kind);
            let signed = signer.sign_request(request(&[]), None).unwrap();
            let received = ReceivedSignature::parse(signed.headers(), None).unwrap();
            let base =
                HttpSigner::signature_base(&signed, received.components(), received.params())
                    .unwrap();
            let bytes = crate::crypto::Signature::from_bytes(kind, received.signature()).unwrap();
            let key = signer.keypair.public_key();
            key.verify(base.as_bytes(), &bytes).unwrap();
            assert!(base.starts_with("\"@method\": POST\n\"@target-uri\": "));
            assert_eq!(received.params().alg.as_deref(), Some(signer.algorithm()));
        }
    }

    #[test]
    fn a_response_covers_its_request() {
        let signer = signer(KeyType::Ed25519);
        let asked = signer.sign_request(request(&[]), Some(b"{}")).unwrap();
        let answer = || {
            Response::builder()
                .header("content-type", "application/json")
                .body(())
                .unwrap()
        };
        let signed = signer.sign_response(answer(), &asked, Some(b"ok")).unwrap();
        let start = "sig1=(\"@status\" \"@method\";req \"@target-uri\";req \"@authority\";req \"content-digest\";req \"signature\";req \"content-type\" \"content-digest\");";
        assert!(input(signed.headers()).starts_with(start));
        assert!(signer
            .sign_response(answer(), &request(&[]), Some(b"ok"))
            .is_err());
    }

    #[test]
    fn only_a_message_of_the_profile_is_signed() {
        let signer = signer(KeyType::Ed25519);
        let digest = content_digest(b"{}");
        let other = content_digest(b"{ }");
        let long = "a".repeat(64 * 1024);
        for (lines, body, signed) in [
            (vec![("x-sage-did", DID)], &b"{}"[..], true),
            (vec![("x-sage-did", "did:sage:eth:0xabc")], b"{}", true),
            (vec![("content-digest", digest.as_str())], b"{}", true),
            (vec![("content-digest", other.as_str())], b"{}", false),
            (vec![("content-digest", digest.as_str())], b"", false),
            (vec![("content-digest", digest.as_str()); 2], b"{}", false),
            (vec![("x-sage-did", "did:sage:ethereum:0xabd")], b"", false),
            (vec![("signature", "sig1=:AQ==:")], b"", false),
            (vec![("signature-input", "sig2=()")], b"", false),
            (vec![("date", "é")], b"", false),
            (vec![("x-long", long.as_str())], b"", false),
        ] {
            let result = signer.sign_request(request(&lines), Some(body));
            assert_eq!(result.is_ok(), signed, "{:.60}", format!("{lines:?}"));
        }
        for uri in [
            "/mcp",
            "https://Agent-b.example/",
            "https://agent-b.example:443/",
        ] {
            let request = Request::builder().uri(uri).body(()).unwrap();
            assert!(signer.sign_request(request, None).is_err(), "{uri}");
        }
    }

    #[test]
    fn only_the_parameters_of_the_profile_are_signed() {
        let signer = signer(KeyType::Ed25519);
        let fresh = signer.fresh_params().unwrap();
        let sign = |params: SignatureParams| {
            let components = [
                SignatureComponent::Method,
                SignatureComponent::TargetUri,
                SignatureComponent::Authority,
            ];
            signer
                .sign_request_with(request(&[]), None, &components, &params)
                .is_ok()
        };
        let created = fresh.created.unwrap();
        let none = SignatureParams::default;
        assert!(sign(fresh.clone()));
        for (params, signed) in [
            (
                SignatureParams {
                    alg: None,
                    ..none()
                },
                true,
            ),
            (
                SignatureParams {
                    expires: Some(created + 1),
                    ..none()
                },
                true,
            ),
            (
                SignatureParams {
                    expires: Some(created),
                    ..none()
                },
                false,
            ),
            (
                SignatureParams {
                    alg: Some("es256k".into()),
                    ..none()
                },
                false,
            ),
            (
                SignatureParams {
                    nonce: Some("short".into()),
                    ..none()
                },
                false,
            ),
            (
                SignatureParams {
                    key_id: Some("key-1".into()),
                    ..none()
                },
                false,
            ),
            (
                SignatureParams {
                    created: Some(-1),
                    ..none()
                },
                false,
            ),
        ] {
            let params = SignatureParams {
                key_id: params.key_id.or_else(|| fresh.key_id.clone()),
                created: params.created.or(fresh.created),
                nonce: params.nonce.or_else(|| fresh.nonce.clone()),
                ..params
            };
            assert_eq!(sign(params.clone()), signed, "{params:?}");
        }
        for (created, nonce) in [(None, fresh.nonce.clone()), (fresh.created, None)] {
            assert!(!sign(SignatureParams {
                created,
                nonce,
                ..fresh.clone()
            }));
        }
    }

    #[test]
    fn a_signer_needs_a_did_and_a_label() {
        let key = KeyPair::generate(KeyType::Ed25519).unwrap();
        let signer = HttpSigner::new(key);
        assert!(signer.sign_request(request(&[]), None).is_err());
        let signer = signer.with_key_id(DID).with_label("other");
        let signed = signer.sign_request(request(&[]), None).unwrap();
        assert!(input(signed.headers()).starts_with("other=("));
        for label in ["", "A", "a b", "a=(), b"] {
            let signer = signer_with(&signer, label);
            assert!(signer.sign_request(request(&[]), None).is_err(), "{label}");
        }
    }

    fn signer_with(signer: &HttpSigner, label: &str) -> HttpSigner {
        HttpSigner::new(signer.keypair.clone())
            .with_key_id(DID)
            .with_label(label)
    }
}
