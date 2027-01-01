//! The suite `rfc9421`.

use crate::input::{key_pair, list, text, time, unusable, Unusable};
use crate::{differ, refused_with, reproduced, Outcome, Vector};
use http::{Request, Response};
use sage_crypto_core::crypto::{KeyPair, KeyType};
use sage_crypto_core::did::{
    generate_key_pop, Did, KeyEntry, KeyRef, Record, RecordResolver, ResolvedRecord,
};
use sage_crypto_core::rfc9421::{
    Expect, HttpSigner, HttpVerifier, ReceivedSignature, SignatureComponent, SignatureParams,
    VerifierSettings,
};
use sage_crypto_core::{Clock, Error, Rejection};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A request with its body.
type Asked = Request<Vec<u8>>;

/// The only clock of a receiver, in Unix seconds.
struct Hands(AtomicU64);

impl Clock for Hands {
    fn now(&self) -> sage_crypto_core::Result<Duration> {
        Ok(Duration::from_secs(self.0.load(Ordering::SeqCst)))
    }
}

/// A registry that lists one key, with its proof, for the DID that is asked
/// for.
struct Registry {
    key: KeyPair,
    clock: Arc<Hands>,
}

impl RecordResolver for Registry {
    fn resolve(&self, did: &Did) -> sage_crypto_core::Result<ResolvedRecord> {
        let did = did.to_string();
        let key = KeyEntry {
            key_type: match self.key.key_type() {
                KeyType::Secp256k1 => KeyEntry::SECP256K1,
                KeyType::Ed25519 => KeyEntry::ED25519,
                _ => return Err(Error::Other("not a key of a record".into())),
            },
            key_data: self.key.public_key_bytes(),
            signature: generate_key_pop(&did, &self.key)?,
            ..KeyEntry::default()
        };
        Ok(ResolvedRecord {
            record: Record {
                did,
                is_active: true,
                keys: vec![key],
                ..Record::default()
            },
            read_at: self.clock.0.load(Ordering::SeqCst) as i64,
        })
    }
}

/// One receiver: a verifier with one replay store, at a fixed time.
pub struct Receiver {
    verifier: HttpVerifier,
    key: KeyPair,
}

impl Receiver {
    /// A receiver that started an hour before `now`.
    pub fn new(key: &KeyPair, now: i64) -> Result<Self, Unusable> {
        let now = u64::try_from(now).map_err(|e| unusable(e.to_string()))?;
        let clock = Arc::new(Hands(AtomicU64::new(now - 3600)));
        let registry = Registry {
            key: key.clone(),
            clock: clock.clone(),
        };
        let settings = VerifierSettings {
            clock: clock.clone(),
            ..VerifierSettings::default()
        };
        let verifier = HttpVerifier::new(Arc::new(registry), settings)
            .map_err(|e| unusable(format!("verifier: {e}")))?;
        clock.0.store(now, Ordering::SeqCst);
        Ok(Receiver {
            verifier,
            key: key.clone(),
        })
    }

    /// No record has a P-256 key (`01-crypto.md` §1), so it is given to the
    /// verifier as the key of the expected signer.
    pub fn request(&self, request: &Asked, body: &[u8], expect: &Expect) -> Result<(), Rejection> {
        let verified = match &expect.did {
            Some(signer) if self.key.key_type() == KeyType::P256 => {
                let key = self.key.public_key();
                self.verifier
                    .verify_request_with_known_key(request, body, expect, signer, key)
            }
            _ => self.verifier.verify_request(request, body, expect),
        };
        verified.map(|_| ())
    }

    /// The registry has every DID, so the responder is the agent that the
    /// response names. Without a readable name any other DID will do.
    fn response(
        &self,
        response: &Response<()>,
        body: &[u8],
        request: &Asked,
        expect: &Expect,
    ) -> Result<(), Rejection> {
        let responder = ReceivedSignature::parse(response.headers(), None)
            .ok()
            .and_then(|signature| KeyRef::parse(signature.params().key_id.as_deref()?).ok())
            .map_or(Did::parse("did:sage:ethereum:0x0"), |id| {
                Ok(id.did().clone())
            })
            .expect("a DID");
        self.verifier
            .verify_response(response, body, request, &responder, expect)
            .map(|_| ())
    }

    /// A message as received: `fields` and `body`.
    fn receive(&self, message: &Value) -> Result<Result<(), Rejection>, Unusable> {
        let body = text(message, "body")?.as_bytes();
        let lines = fields(message)?;
        let expect = Expect::default();
        Ok(match message.get("request") {
            None => self.request(&request(message, &lines)?, body, &expect),
            Some(asked) => {
                let asked = request(asked, &fields(asked)?)?;
                self.response(&response(message, &lines)?, body, &asked, &expect)
            }
        })
    }
}

fn fields(message: &Value) -> Result<Vec<(String, String)>, Unusable> {
    list(message, "fields")?
        .iter()
        .map(|f| match (f[0].as_str(), f[1].as_str()) {
            (Some(name), Some(value)) => Ok((name.to_string(), value.to_string())),
            _ => Err(unusable("field line is not a pair of strings")),
        })
        .collect()
}

fn request(message: &Value, lines: &[(String, String)]) -> Result<Asked, Unusable> {
    let start = Request::builder()
        .method(text(message, "method")?)
        .uri(text(message, "url")?);
    lines
        .iter()
        .fold(start, |b, (name, value)| b.header(name, value))
        .body(text(message, "body")?.into())
        .map_err(|e| unusable(format!("request: {e}")))
}

fn response(message: &Value, lines: &[(String, String)]) -> Result<Response<()>, Unusable> {
    let status = u16::try_from(time(message, "status")?).map_err(|e| unusable(e.to_string()))?;
    lines
        .iter()
        .fold(Response::builder().status(status), |b, (name, value)| {
            b.header(name, value)
        })
        .body(())
        .map_err(|e| unusable(format!("response: {e}")))
}

pub fn rfc9421(v: &Vector) -> Result<Outcome, Unusable> {
    if v.input.get("fields").is_none() {
        return rfc9421_signed(v);
    }
    let key = key_pair(text(&v.input, "key_label")?)?;
    let to = Receiver::new(&key, time(&v.input, "verify_at")?)?;
    let empty = Vec::new();
    for earlier in list(&v.input, "prior").unwrap_or(&empty) {
        if let Err(e) = to.receive(earlier)? {
            return Ok(Outcome::Fail(format!("earlier message: {}", e.detail())));
        }
    }
    for earlier in list(&v.input, "rejected_first").unwrap_or(&empty) {
        if to.receive(earlier)?.is_ok() {
            return Ok(Outcome::Fail("earlier message accepted".into()));
        }
    }
    let verdict = to.receive(&v.input)?;
    if v.is_reject() {
        return refused_with(text(&v.output, "code")?, verdict);
    }
    Ok(reproduced(
        verdict.err().iter().map(|e| e.detail().into()).collect(),
    ))
}

fn components(v: &Value) -> Result<Vec<SignatureComponent>, Unusable> {
    list(v, "covered")?
        .iter()
        .map(|c| {
            SignatureComponent::parse(c.as_str().unwrap_or_default())
                .map_err(|e| unusable(format!("covered: {e}")))
        })
        .collect()
}

fn params(v: &Value) -> Result<SignatureParams, Unusable> {
    Ok(SignatureParams {
        key_id: Some(text(v, "keyid")?.to_string()),
        alg: Some(text(v, "alg")?.to_string()),
        created: Some(time(v, "created")?),
        nonce: Some(text(v, "nonce")?.to_string()),
        ..Default::default()
    })
}

fn header_lines(v: &Value) -> Result<Vec<(String, String)>, Unusable> {
    v.get("headers")
        .and_then(Value::as_object)
        .ok_or_else(|| unusable("no member headers"))?
        .iter()
        .map(|(name, value)| {
            let value = value.as_str().ok_or_else(|| unusable("header value"))?;
            Ok((name.clone(), value.to_string()))
        })
        .collect()
}

fn header<'a>(headers: &'a http::HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

fn sign_request(input: &Value) -> Result<Asked, Unusable> {
    HttpSigner::new(key_pair(text(input, "key_label")?)?)
        .with_key_id(text(input, "keyid")?)
        .sign_request_with(
            request(input, &header_lines(input)?)?,
            Some(text(input, "body")?.as_bytes()),
            &components(input)?,
            &params(input)?,
        )
        .map_err(|e| unusable(format!("sign: {e}")))
}

/// The header lines of the output, which the generator signed.
fn published(v: &Vector) -> Result<Vec<(String, String)>, Unusable> {
    let mut lines = header_lines(&v.input)?;
    for (name, member) in [
        ("content-digest", "content_digest"),
        ("signature-input", "signature_input"),
        ("signature", "signature"),
    ] {
        lines.push((name.into(), text(&v.output, member)?.to_string()));
    }
    Ok(lines)
}

/// The vectors that give the parts of a message and its signature. They are
/// verified at the time of `created`, for the signer and the `keyid` in the
/// vector.
fn rfc9421_signed(v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    let key = key_pair(text(&v.input, "key_label")?)?;
    let key_id = KeyRef::parse(text(&v.input, "keyid")?).map_err(|e| unusable(e.to_string()))?;
    let expect = Expect {
        did: Some(key_id.did().clone()),
        key_id: Some(key_id),
        ..Expect::default()
    };
    let to = Receiver::new(&key, time(&v.input, "created")?)?;
    let body = text(&v.input, "body")?.as_bytes();
    let (signed, verdict) = if let Some(asked_input) = v.input.get("request") {
        let asked = sign_request(asked_input)?;
        for (name, member) in [
            ("signature-input", "request_signature_input"),
            ("signature", "request_signature"),
        ] {
            let got = header(asked.headers(), name);
            differ(&mut out, member, got, text(&v.output, member)?);
        }
        let made = HttpSigner::new(key)
            .with_key_id(text(&v.input, "keyid")?)
            .sign_response_with(
                response(&v.input, &header_lines(&v.input)?)?,
                &asked,
                Some(body),
                &components(&v.input)?,
                &params(&v.input)?,
            )
            .map_err(|e| unusable(format!("sign: {e}")))?;
        let theirs = response(&v.input, &published(v)?)?;
        let verdict = to.response(&theirs, body, &asked, &expect);
        (made.headers().clone(), verdict)
    } else {
        let made = sign_request(&v.input)?;
        let base = HttpSigner::signature_base(&made, &components(&v.input)?, &params(&v.input)?)
            .map_err(|e| unusable(format!("base: {e}")))?;
        let want = text(&v.output, "signature_base")?;
        differ(&mut out, "signature_base", &base, want);
        let theirs = request(&v.input, &published(v)?)?;
        let verdict = to.request(&theirs, body, &expect);
        (made.headers().clone(), verdict)
    };
    if let Err(e) = verdict {
        out.push(format!("verify: {}", e.detail()));
    }
    let mut compared = vec![
        ("content-digest", "content_digest"),
        ("signature-input", "signature_input"),
    ];
    if v.mode == "deterministic" {
        compared.push(("signature", "signature"));
    }
    for (name, member) in compared {
        let got = header(&signed, name);
        differ(&mut out, member, got, text(&v.output, member)?);
    }
    Ok(reproduced(out))
}
