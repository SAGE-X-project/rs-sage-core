//! The covered components and the parameters of a signature (sage-spec
//! `03-rfc9421.md` §1, §2).

use super::fields::{is_token_byte, parse_item, Bare, Item, Param, Value};
use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};
use std::fmt;

/// A covered component: a derived component, a header field, or one of those
/// taken from the request that a response answers (`;req`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureComponent {
    /// `@method`
    Method,
    /// `@target-uri`
    TargetUri,
    /// `@authority`
    Authority,
    /// `@scheme`
    Scheme,
    /// `@query`
    Query,
    /// `@status` (responses only)
    Status,
    /// An HTTP header field (name is lower-cased)
    Header(String),
    /// A request component covered by a response signature (`;req`)
    Req(Box<SignatureComponent>),
}

impl SignatureComponent {
    /// The component name without quotes or parameters (`@method`, `date`).
    pub fn name(&self) -> String {
        match self {
            SignatureComponent::Method => "@method".into(),
            SignatureComponent::TargetUri => "@target-uri".into(),
            SignatureComponent::Authority => "@authority".into(),
            SignatureComponent::Scheme => "@scheme".into(),
            SignatureComponent::Query => "@query".into(),
            SignatureComponent::Status => "@status".into(),
            SignatureComponent::Header(name) => name.to_lowercase(),
            SignatureComponent::Req(inner) => inner.name(),
        }
    }

    /// The component identifier as it appears in `Signature-Input` and in
    /// the signature base: the quoted name and `;req` if it has it, for example
    /// `"@method"` or `"@method";req`.
    pub fn identifier(&self) -> String {
        self.to_item().to_string()
    }

    /// Bind this component to the request of a response signature.
    pub fn req(self) -> Self {
        SignatureComponent::Req(Box::new(self))
    }

    /// Whether the component carries the `;req` flag.
    pub fn is_req(&self) -> bool {
        matches!(self, SignatureComponent::Req(_))
    }

    /// Parse an identifier as it appears in `Signature-Input`
    /// (`"@method"`, `"content-digest";req`). Derived components other than
    /// the ones of this type and parameters other than `;req` are refused.
    pub fn parse(identifier: &str) -> Result<Self> {
        parse_item(identifier)
            .and_then(|item| Self::from_item(&item))
            .map_err(|e| Error::InvalidInput(e.detail().into()))
    }

    pub(super) fn from_item(item: &Item) -> std::result::Result<Self, Rejection> {
        let Bare::String(name) = &item.value else {
            return Err(Rejection::new(
                Reason::Malformed,
                "a covered component is not a string",
            ));
        };
        let component = match name.as_str() {
            "@method" => SignatureComponent::Method,
            "@target-uri" => SignatureComponent::TargetUri,
            "@authority" => SignatureComponent::Authority,
            "@scheme" => SignatureComponent::Scheme,
            "@query" => SignatureComponent::Query,
            "@status" => SignatureComponent::Status,
            name if is_field_name(name) => SignatureComponent::Header(name.to_owned()),
            _ => {
                return Err(Rejection::new(
                    Reason::Coverage,
                    "a covered component is not allowed",
                ))
            }
        };
        match item.params.as_slice() {
            [] => Ok(component),
            [Param { key, value }] if key == "req" && *value == Bare::Boolean(true) => {
                Ok(component.req())
            }
            _ => Err(Rejection::new(
                Reason::Coverage,
                "a covered component has a parameter other than req",
            )),
        }
    }

    fn to_item(&self) -> Item {
        match self {
            SignatureComponent::Req(inner) => {
                let mut item = inner.to_item();
                item.params.push(Param {
                    key: "req".into(),
                    value: Bare::Boolean(true),
                });
                item
            }
            other => Item {
                value: Bare::String(other.name()),
                params: Vec::new(),
            },
        }
    }
}

/// Whether `name` is a lower-case field name.
fn is_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| is_token_byte(b) && !b.is_ascii_uppercase())
}

impl fmt::Display for SignatureComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.identifier())
    }
}

/// Signature parameters (`keyid`, `alg`, `created`, `expires`, `nonce`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureParams {
    /// `keyid`: the signer's DID, optionally with `#key-<n>`
    pub key_id: Option<String>,
    /// `alg`
    pub alg: Option<String>,
    /// `created` (Unix seconds)
    pub created: Option<i64>,
    /// `expires` (Unix seconds)
    pub expires: Option<i64>,
    /// `nonce`
    pub nonce: Option<String>,
}

impl SignatureParams {
    /// Read the parameters of a `Signature-Input` member.
    pub(super) fn from_fields(params: &[Param]) -> std::result::Result<Self, Rejection> {
        let text = |value: &Bare| match value {
            Bare::String(text) => Ok(Some(text.clone())),
            _ => Err(Rejection::new(
                Reason::Malformed,
                "a signature parameter is not a string",
            )),
        };
        let time = |value: &Bare| match value {
            Bare::Integer(time @ 0..) => Ok(Some(*time)),
            _ => Err(Rejection::new(
                Reason::Malformed,
                "a signature parameter is not a non-negative integer",
            )),
        };
        let mut out = SignatureParams::default();
        for Param { key, value } in params {
            match key.as_str() {
                "keyid" => out.key_id = text(value)?,
                "alg" => out.alg = text(value)?,
                "nonce" => out.nonce = text(value)?,
                "created" => out.created = time(value)?,
                "expires" => out.expires = time(value)?,
                _ => {
                    return Err(Rejection::new(
                        Reason::Parameters,
                        "a signature parameter is not defined",
                    ))
                }
            }
        }
        Ok(out)
    }

    /// The parameters that are set, in the order of the profile.
    fn to_fields(&self) -> Vec<Param> {
        let text = |value: &Option<String>| value.clone().map(Bare::String);
        [
            ("keyid", text(&self.key_id)),
            ("alg", text(&self.alg)),
            ("created", self.created.map(Bare::Integer)),
            ("expires", self.expires.map(Bare::Integer)),
            ("nonce", text(&self.nonce)),
        ]
        .into_iter()
        .filter_map(|(key, value)| {
            value.map(|value| Param {
                key: key.into(),
                value,
            })
        })
        .collect()
    }
}

impl fmt::Display for SignatureParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields: String = self.to_fields().iter().map(Param::to_string).collect();
        f.write_str(fields.trim_start_matches(';'))
    }
}

/// Format the value of a `Signature-Input` member:
/// `("@method" "@target-uri");keyid="…";alg="…";created=…;nonce="…"`.
pub fn format_signature_input(
    components: &[SignatureComponent],
    params: &SignatureParams,
) -> String {
    let items = components.iter().map(SignatureComponent::to_item).collect();
    Value::List(items, params.to_fields()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        for (component, identifier) in [
            (SignatureComponent::Method, r#""@method""#),
            (SignatureComponent::TargetUri.req(), r#""@target-uri";req"#),
            (SignatureComponent::Authority, r#""@authority""#),
            (SignatureComponent::Scheme, r#""@scheme""#),
            (SignatureComponent::Query, r#""@query""#),
            (SignatureComponent::Status, r#""@status""#),
            (
                SignatureComponent::Header("content-digest".into()).req(),
                r#""content-digest";req"#,
            ),
        ] {
            assert_eq!(component.identifier(), identifier);
            assert_eq!(SignatureComponent::parse(identifier).unwrap(), component);
        }
        let upper = SignatureComponent::Header("Content-Digest".into());
        assert_eq!(upper.identifier(), r#""content-digest""#);
    }

    #[test]
    fn other_components_are_refused() {
        for identifier in [
            r#""@request-target""#,
            r#""@path""#,
            r#""@query-param";name="q""#,
            r#""@signature-params""#,
            r#""@Method""#,
            r#""Date""#,
            r#""""#,
            r#""a b""#,
            r#""date";sf"#,
            r#""date";bs"#,
            r#""date";tr"#,
            r#""date";key="a""#,
            r#""date";req=?0"#,
            r#""date";req;req"#,
            r#""date";req;sf"#,
            r#""date" "#,
            "date",
            "@method",
            "1",
        ] {
            assert!(
                SignatureComponent::parse(identifier).is_err(),
                "{identifier}"
            );
        }
    }

    #[test]
    fn parameters_are_written_in_one_order() {
        let params = SignatureParams {
            key_id: Some(r#"a"b\"#.into()),
            alg: Some("ed25519".into()),
            created: Some(1),
            expires: Some(2),
            nonce: Some("n".into()),
        };
        let components = [
            SignatureComponent::Method,
            SignatureComponent::Header("date".into()).req(),
        ];
        assert_eq!(
            format_signature_input(&components, &params),
            r#"("@method" "date";req);keyid="a\"b\\";alg="ed25519";created=1;expires=2;nonce="n""#
        );
        assert_eq!(
            params.to_string().split(';').next(),
            Some(r#"keyid="a\"b\\""#)
        );
        assert_eq!(
            format_signature_input(&[], &SignatureParams::default()),
            "()"
        );
    }
}
