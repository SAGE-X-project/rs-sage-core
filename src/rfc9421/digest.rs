//! `Content-Digest` (sage-spec `03-rfc9421.md` §1, §5).

use super::fields::{parse_dictionary, Bare, Item, Value};
use super::received::{one_line, CONTENT_DIGEST};
use crate::rejection::{Reason, Rejection};
use base64::{engine::general_purpose, Engine as _};
use http::HeaderMap;
use sha2::{Digest, Sha256};

/// Longest body, in bytes.
const MAX_BODY: usize = 16 * 1024 * 1024;

/// `Content-Digest` header value for a body: `sha-256=:base64:`.
pub fn content_digest(body: &[u8]) -> String {
    format!(
        "sha-256=:{}:",
        general_purpose::STANDARD.encode(Sha256::digest(body))
    )
}

/// Check the value of a `Content-Digest` field against a body of at most
/// 16 MiB. The value has exactly one member, `sha-256`, without parameters. Its
/// base64 text is the one that [`content_digest`] writes for the same digest.
pub fn verify_content_digest(value: &str, body: &[u8]) -> Result<(), Rejection> {
    check_size(body)?;
    let refuse = |detail| Rejection::new(Reason::Digest, detail);
    let members =
        parse_dictionary(value).map_err(|_| refuse("Content-Digest is not a dictionary"))?;
    let digest = match members.as_slice() {
        [member] if member.key == "sha-256" => match &member.value {
            _ if !member.is_canonical() => {
                return Err(refuse("the sha-256 member is not in its one serialisation"))
            }
            Value::Item(Item {
                value: Bare::Bytes(digest),
                params,
            }) if params.is_empty() => digest,
            _ => return Err(refuse("the sha-256 member is not a byte sequence")),
        },
        _ => return Err(refuse("Content-Digest is not one sha-256 member")),
    };
    if digest.as_slice() == Sha256::digest(body).as_slice() {
        Ok(())
    } else {
        Err(refuse("Content-Digest does not match the body"))
    }
}

pub(super) fn check_size(body: &[u8]) -> Result<(), Rejection> {
    check_body_length(body.len())
}

/// Check how many bytes a body has.
pub(crate) fn check_body_length(length: usize) -> Result<(), Rejection> {
    if length > MAX_BODY {
        return Err(Rejection::new(Reason::TooLarge, "the body is over 16 MiB"));
    }
    Ok(())
}

/// Check the `Content-Digest` of a message against its body. Only a message
/// without a body can do without the field.
pub(super) fn check_body(headers: &HeaderMap, body: &[u8]) -> Result<(), Rejection> {
    match one_line(headers, CONTENT_DIGEST)? {
        Some(value) => verify_content_digest(value, body),
        None if body.is_empty() => Ok(()),
        None => Err(Rejection::new(
            Reason::Digest,
            "the message has a body and no Content-Digest",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn check(value: &str, body: &[u8]) -> Result<(), Reason> {
        verify_content_digest(value, body).map_err(|e| e.reason())
    }

    #[test]
    fn a_digest_is_one_sha_256_member_of_the_body() {
        let digest = content_digest(b"{}");
        assert_eq!(
            digest,
            "sha-256=:RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=:"
        );
        assert_eq!(check(&digest, b"{}"), Ok(()));
        for value in [
            content_digest(b"{ }"),
            format!("{digest}, sha-512=:AA==:"),
            format!("sha-512=:AA==:, {digest}"),
            format!("{digest}, {digest}"),
            format!("{digest};a=1"),
            format!("{digest},"),
            digest.replace("sha-256", "sha-512"),
            digest.replace("sha-256", "sha-256a"),
            digest.replace("RBNv", ""),
            // Other spellings of the same 32 bytes.
            digest.replace("4o=", "4o"),
            digest.replace("4o=", "4p="),
            digest.replace(':', "\""),
            "sha-256".into(),
            "sha-256=()".into(),
            "sha-256=::".into(),
            String::new(),
        ] {
            assert_eq!(check(&value, b"{}"), Err(Reason::Digest), "{value}");
        }
    }

    #[test]
    fn a_body_has_at_most_16_mib() {
        let mut body = vec![0; MAX_BODY];
        assert_eq!(check(&content_digest(&body), &body), Ok(()));
        body.push(0);
        assert_eq!(check(&content_digest(&body), &body), Err(Reason::TooLarge));
    }

    #[test]
    fn a_body_needs_a_digest() {
        let mut headers = HeaderMap::new();
        let check =
            |headers: &HeaderMap, body: &[u8]| check_body(headers, body).map_err(|e| e.reason());
        assert_eq!(check(&headers, b""), Ok(()));
        assert_eq!(check(&headers, b"{}"), Err(Reason::Digest));
        let value: HeaderValue = content_digest(b"{}").parse().unwrap();
        headers.insert(CONTENT_DIGEST, value.clone());
        assert_eq!(check(&headers, b"{}"), Ok(()));
        assert_eq!(check(&headers, b""), Err(Reason::Digest));
        headers.append(CONTENT_DIGEST, value);
        assert_eq!(check(&headers, b"{}"), Err(Reason::Duplicate));
    }
}
