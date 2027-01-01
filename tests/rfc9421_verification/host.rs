//! A host that verifies, and the messages it gets.

use http::{HeaderMap, Request, Response};
use sage_crypto_core::crypto::Signer as _;
use sage_crypto_core::did::{
    generate_key_pop, Did, KeyEntry, Record, RecordResolver, ResolvedRecord,
};
use sage_crypto_core::rfc9421::{
    content_digest, format_signature_input, Expect, HttpSigner, HttpVerifier, SignatureComponent,
    SignatureParams, Verified, VerifierSettings,
};
use sage_crypto_core::{Clock, Error, KeyPair, KeyType, Reason, Rejection, Result};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const SIGNER: &str = "did:sage:ethereum:0x1111111111111111111111111111111111111111";
pub const OTHER: &str = "did:sage:ethereum:0x2222222222222222222222222222222222222222";
pub const BODY: &[u8] = b"{\"amount\":1}";
pub const NOW: i64 = 1_788_264_000;

/// A request with its body.
pub type Asked = Request<&'static [u8]>;

// ----- a host: its clock, its registry and its verifier -----

/// A clock that the test sets, in milliseconds.
pub struct Hands(AtomicI64);

impl Hands {
    pub fn set(&self, seconds: i64) {
        self.set_millis(seconds * 1000);
    }

    pub fn set_millis(&self, millis: i64) {
        self.0.store(millis, Ordering::SeqCst);
    }
}

impl Clock for Hands {
    fn now(&self) -> Result<Duration> {
        u64::try_from(self.0.load(Ordering::SeqCst))
            .map(Duration::from_millis)
            .map_err(|_| Error::Other("no time".into()))
    }
}

/// A registry that counts its reads.
pub struct Registry {
    pub records: Mutex<Vec<(Did, ResolvedRecord)>>,
    pub reads: AtomicUsize,
}

impl RecordResolver for Registry {
    fn resolve(&self, did: &Did) -> Result<ResolvedRecord> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let records = self.records.lock().unwrap();
        let found = records.iter().find(|(known, _)| known == did);
        found
            .map(|(_, record)| record.clone())
            .ok_or_else(|| Error::Other("unknown DID".into()))
    }
}

pub struct Host {
    pub clock: Arc<Hands>,
    pub registry: Arc<Registry>,
    pub verifier: HttpVerifier,
    pub key: KeyPair,
}

impl Host {
    pub fn new(kind: KeyType) -> Self {
        Self::with(kind, |_| {})
    }

    /// A host that started an hour ago and knows `SIGNER`.
    pub fn with(kind: KeyType, change: impl FnOnce(&mut VerifierSettings)) -> Self {
        let clock = Arc::new(Hands(AtomicI64::new((NOW - 3600) * 1000)));
        let key = KeyPair::generate(kind).unwrap();
        let registry = Arc::new(Registry {
            records: Mutex::new(vec![(Did::parse(SIGNER).unwrap(), record(&key))]),
            reads: AtomicUsize::new(0),
        });
        let mut settings = VerifierSettings {
            clock: clock.clone(),
            ..VerifierSettings::default()
        };
        change(&mut settings);
        let verifier = HttpVerifier::new(registry.clone(), settings).unwrap();
        clock.set(NOW);
        Host {
            clock,
            registry,
            verifier,
            key,
        }
    }

    pub fn signer(&self) -> HttpSigner {
        HttpSigner::new(self.key.clone()).with_key_id(format!("{SIGNER}#key-1"))
    }

    pub fn change_record(&self, change: impl FnOnce(&mut ResolvedRecord)) {
        change(&mut self.registry.records.lock().unwrap()[0].1);
    }

    pub fn signed(&self, nonce: u32) -> Asked {
        self.signed_with(&params(nonce))
    }

    pub fn signed_with(&self, params: &SignatureParams) -> Asked {
        self.signer()
            .sign_request_with(request(), Some(BODY), &covered(), params)
            .unwrap()
    }

    pub fn answered(&self, asked: &Asked, params: &SignatureParams) -> Response<()> {
        self.signer()
            .sign_response_with(response(), asked, Some(BODY), &covered_answer(), params)
            .unwrap()
    }

    pub fn check(&self, request: &Asked) -> std::result::Result<Verified, Reason> {
        self.check_with(request, BODY, &Expect::default())
    }

    pub fn check_with(
        &self,
        request: &Asked,
        body: &[u8],
        expect: &Expect,
    ) -> std::result::Result<Verified, Reason> {
        reason(self.verifier.verify_request(request, body, expect))
    }

    pub fn check_answer(
        &self,
        response: &Response<()>,
        asked: &Asked,
    ) -> std::result::Result<Verified, Reason> {
        let expect = Expect::default();
        reason(
            self.verifier
                .verify_response(response, BODY, asked, &responder(), &expect),
        )
    }
}

/// Every refusal reads the same from outside.
pub fn reason(
    result: std::result::Result<Verified, Rejection>,
) -> std::result::Result<Verified, Reason> {
    result.map_err(|refused| {
        assert_eq!(refused.to_string(), "authentication failed");
        refused.reason()
    })
}

pub fn record(key: &KeyPair) -> ResolvedRecord {
    let (key_type, signature) = match key.key_type() {
        KeyType::Secp256k1 => (KeyEntry::SECP256K1, generate_key_pop(SIGNER, key).unwrap()),
        KeyType::Ed25519 => (KeyEntry::ED25519, generate_key_pop(SIGNER, key).unwrap()),
        // No record has a P-256 key.
        _ => (9, Vec::new()),
    };
    ResolvedRecord {
        record: Record {
            did: SIGNER.into(),
            is_active: true,
            keys: vec![KeyEntry {
                key_type,
                key_data: key.public_key().to_bytes(),
                signature,
                ..KeyEntry::default()
            }],
            ..Record::default()
        },
        read_at: NOW,
    }
}

// ----- messages -----

/// Who answers.
pub fn responder() -> Did {
    Did::parse(SIGNER).unwrap()
}

pub fn request() -> Asked {
    Request::builder()
        .method("POST")
        .uri("https://agent-b.example/mcp")
        .header("content-type", "application/json")
        .body(BODY)
        .unwrap()
}

pub fn response() -> Response<()> {
    Response::builder().status(200).body(()).unwrap()
}

pub fn params(nonce: u32) -> SignatureParams {
    SignatureParams {
        key_id: Some(format!("{SIGNER}#key-1")),
        alg: None,
        created: Some(NOW),
        expires: None,
        nonce: Some(format!("nonce-{nonce:010}")),
    }
}

pub fn covered() -> Vec<SignatureComponent> {
    vec![
        SignatureComponent::Method,
        SignatureComponent::TargetUri,
        SignatureComponent::Authority,
        SignatureComponent::Header("content-digest".into()),
    ]
}

pub fn covered_answer() -> Vec<SignatureComponent> {
    let of_request = covered().into_iter().map(SignatureComponent::req);
    let signature = SignatureComponent::Header("signature".into()).req();
    [SignatureComponent::Status, signature]
        .into_iter()
        .chain(of_request)
        .chain([SignatureComponent::Header("content-digest".into())])
        .collect()
}

pub fn set(headers: &mut HeaderMap, name: &'static str, value: &str) {
    headers.insert(name, value.parse().unwrap());
}

/// Signs without the checks of [`HttpSigner`].
pub fn sign_by_hand(key: &KeyPair, mut request: Asked, params: &SignatureParams) -> Asked {
    set(
        request.headers_mut(),
        "content-digest",
        &content_digest(BODY),
    );
    let base = HttpSigner::signature_base(&request, &covered(), params).unwrap();
    let bytes = key.sign(base.as_bytes()).unwrap().to_bytes();
    put_signature(request.headers_mut(), params, &bytes);
    request
}

pub fn put_signature(headers: &mut HeaderMap, params: &SignatureParams, bytes: &[u8]) {
    let input = format_signature_input(&covered(), params);
    set(headers, "signature-input", &format!("sig1={input}"));
    let bytes = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
    set(headers, "signature", &format!("sig1=:{bytes}:"));
}
