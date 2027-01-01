//! The suite `rfc9421`.

use crate::input::{key_pair, list, text, time, unusable, Unusable};
use crate::{differ, note, refused, reproduced, Outcome, Vector, Verdict};
use http::{Request, Response};
use sage_crypto_core::crypto::KeyPair;
use sage_crypto_core::rfc9421::{
    HttpSigner, HttpVerifier, MemoryReplayGuard, SignatureComponent, SignatureParams,
    VerifyOptions, DEFAULT_MAX_AGE,
};
use serde_json::Value;
use std::sync::Arc;

/// The verification policy under test.
#[derive(Clone, Copy)]
pub enum Policy {
    Strict,
    Default,
}

impl Policy {
    /// The published messages are verified at the time in the vector. The
    /// options take no time, so the age check is off.
    fn options(self, response: bool) -> VerifyOptions {
        match (self, response) {
            (Policy::Strict, false) => VerifyOptions::strict_request(),
            (Policy::Strict, true) => VerifyOptions::strict_response(),
            (Policy::Default, _) => VerifyOptions::default(),
        }
        .without_age_check()
    }
}

/// One receiver: the verifier of one key, with one replay store.
pub fn receiver(key: &KeyPair) -> HttpVerifier {
    let guard = Arc::new(MemoryReplayGuard::new(DEFAULT_MAX_AGE));
    HttpVerifier::with_replay_guard(key.public_key().clone(), Some(guard))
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

fn request(message: &Value, lines: &[(String, String)]) -> Result<Request<()>, Unusable> {
    let start = Request::builder()
        .method(text(message, "method")?)
        .uri(text(message, "url")?);
    lines
        .iter()
        .fold(start, |b, (name, value)| b.header(name, value))
        .body(())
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

/// Gives a message as received (`fields`, `body`) to the verifier.
fn receive(to: &HttpVerifier, policy: Policy, message: &Value) -> Result<Verdict, Unusable> {
    let body = text(message, "body")?.as_bytes();
    let lines = fields(message)?;
    let result = match message.get("request") {
        None => {
            let options = policy.options(false);
            to.verify_request_with(&request(message, &lines)?, Some(body), &options)
        }
        Some(asked) => {
            let asked = request(asked, &fields(asked)?)?;
            let options = policy.options(true);
            to.verify_response(&response(message, &lines)?, &asked, Some(body), &options)
        }
    };
    Ok(result.map_err(|e| e.to_string()))
}

pub fn rfc9421(policy: Policy, v: &Vector) -> Result<Outcome, Unusable> {
    if v.input.get("fields").is_none() {
        return rfc9421_signed(policy, v);
    }
    let to = receiver(&key_pair(text(&v.input, "key_label")?)?);
    // A vector whose point is the time of the receiver.
    if let Some(code) = v.output.get("code").and_then(Value::as_str) {
        if ["stale", "future", "expired"].contains(&code) {
            return Err(unusable("verify_at: no public function takes a time"));
        }
    }
    let empty = Vec::new();
    for earlier in list(&v.input, "prior").unwrap_or(&empty) {
        if let Err(e) = receive(&to, policy, earlier)? {
            return Ok(Outcome::Fail(format!("earlier message refused: {e}")));
        }
    }
    for earlier in list(&v.input, "rejected_first").unwrap_or(&empty) {
        if receive(&to, policy, earlier)?.is_ok() {
            return Ok(Outcome::Fail("earlier message accepted".into()));
        }
    }
    let verdict = receive(&to, policy, &v.input)?;
    Ok(if v.is_reject() {
        refused(verdict)
    } else {
        reproduced(verdict.err().into_iter().collect())
    })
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

fn sign_request(input: &Value) -> Result<Request<()>, Unusable> {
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

/// The vectors that give the parts of a message and its signature.
fn rfc9421_signed(policy: Policy, v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    let key = key_pair(text(&v.input, "key_label")?)?;
    let signer_did = text(&v.input, "keyid")?
        .split('#')
        .next()
        .unwrap_or_default();
    let body = text(&v.input, "body")?.as_bytes();
    let signed = if let Some(asked_input) = v.input.get("request") {
        let asked = sign_request(asked_input)?;
        for (name, member) in [
            ("signature-input", "request_signature_input"),
            ("signature", "request_signature"),
        ] {
            differ(
                &mut out,
                member,
                header(asked.headers(), name),
                text(&v.output, member)?,
            );
        }
        let made = HttpSigner::new(key.clone())
            .with_key_id(text(&v.input, "keyid")?)
            .sign_response_with(
                response(&v.input, &header_lines(&v.input)?)?,
                &asked,
                Some(body),
                &components(&v.input)?,
                &params(&v.input)?,
            )
            .map_err(|e| unusable(format!("sign: {e}")))?;
        let options = policy.options(true).expected_did(signer_did);
        let theirs = response(&v.input, &published(v)?)?;
        let verdict = receiver(&key).verify_response(&theirs, &asked, Some(body), &options);
        note(&mut out, "verify", verdict);
        made.headers().clone()
    } else {
        let made = sign_request(&v.input)?;
        let base = HttpSigner::signature_base(&made, &components(&v.input)?, &params(&v.input)?)
            .map_err(|e| unusable(format!("base: {e}")))?;
        differ(
            &mut out,
            "signature_base",
            &base,
            text(&v.output, "signature_base")?,
        );
        let options = policy.options(false).expected_did(signer_did);
        let theirs = request(&v.input, &published(v)?)?;
        let verdict = receiver(&key).verify_request_with(&theirs, Some(body), &options);
        note(&mut out, "verify", verdict);
        made.headers().clone()
    };
    let mut compared = vec![
        ("content-digest", "content_digest"),
        ("signature-input", "signature_input"),
    ];
    if v.mode == "deterministic" {
        compared.push(("signature", "signature"));
    }
    for (name, member) in compared {
        differ(
            &mut out,
            member,
            header(&signed, name),
            text(&v.output, member)?,
        );
    }
    Ok(reproduced(out))
}
