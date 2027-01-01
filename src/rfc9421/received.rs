//! Step 1 of the verification: reading `Signature-Input` and `Signature`
//! (sage-spec `03-rfc9421.md` §1, §2, §5).

use super::components::{SignatureComponent, SignatureParams};
use super::fields::{parse_dictionary, Bare, Item, Member, Value};
use crate::did::{Did, KeyRef};
use crate::rejection::{Reason, Rejection};
use http::HeaderMap;

/// Longest header section, in bytes.
const MAX_HEADER_SECTION: usize = 64 * 1024;
/// Longest value of `Signature-Input` and of `Signature`, in bytes.
const MAX_SIGNATURE_FIELD: usize = 8 * 1024;
/// Most covered components.
const MAX_COMPONENTS: usize = 32;

pub(super) const SIGNATURE_INPUT: &str = "signature-input";
pub(super) const SIGNATURE: &str = "signature";
pub(super) const CONTENT_DIGEST: &str = "content-digest";
pub(super) const X_SAGE_DID: &str = "x-sage-did";

/// A signature as it was received. Nothing in it is verified.
///
/// A host that cannot read the registry while a message is verified can take
/// the DID from `params().key_id` and read the record before.
#[derive(Debug, Clone)]
pub struct ReceivedSignature {
    label: String,
    components: Vec<SignatureComponent>,
    params: SignatureParams,
    /// The value of `@signature-params`.
    value: String,
    signature: Vec<u8>,
}

impl ReceivedSignature {
    /// Read the only signature of a message, or the one with `label`. Other
    /// labels are ignored only when `label` is given.
    pub fn parse(headers: &HeaderMap, label: Option<&str>) -> Result<Self, Rejection> {
        let (input, signature) = signature_fields(headers)?;
        let input = select(input, label)?;
        let signature = select(signature, label)?;
        if input.key != signature.key {
            return Err(Rejection::new(
                Reason::Malformed,
                "the two signature fields have different labels",
            ));
        }
        let bytes = signature_bytes(&signature)?;
        Self::from_member(input, bytes)
    }

    /// Read the signature input that a signer wrote.
    pub(super) fn from_input(input: &str) -> Result<Self, Rejection> {
        Self::from_member(select(parse_dictionary(input)?, None)?, Vec::new())
    }

    fn from_member(input: Member, signature: Vec<u8>) -> Result<Self, Rejection> {
        let Value::List(items, params) = &input.value else {
            return Err(Rejection::new(
                Reason::Malformed,
                "the signature input is not a list",
            ));
        };
        if input.repeats_parameter() {
            return Err(Rejection::new(Reason::Duplicate, "a parameter is repeated"));
        }
        let params = SignatureParams::from_fields(params)?;
        check_canonical(&input)?;
        if items.len() > MAX_COMPONENTS {
            return Err(Rejection::new(
                Reason::TooLarge,
                "more than 32 components are covered",
            ));
        }
        Ok(ReceivedSignature {
            components: items
                .iter()
                .map(SignatureComponent::from_item)
                .collect::<Result<_, _>>()?,
            params,
            value: input.value.to_string(),
            label: input.key,
            signature,
        })
    }

    /// The label of the signature.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The covered components, in order.
    pub fn components(&self) -> &[SignatureComponent] {
        &self.components
    }

    /// The signature parameters.
    pub fn params(&self) -> &SignatureParams {
        &self.params
    }

    /// Step 3: the signer that `keyid` names. `X-SAGE-DID`, when the message has
    /// it, must name the same DID.
    pub(crate) fn signer(&self, headers: &HeaderMap) -> Result<KeyRef, Rejection> {
        let signer = self
            .params
            .key_id
            .as_deref()
            .and_then(|key_id| KeyRef::parse(key_id).ok())
            .ok_or_else(|| {
                Rejection::new(
                    Reason::Identifier,
                    "keyid is not a did:sage DID with an optional #key-<n>",
                )
            })?;
        let named = one_line(headers, X_SAGE_DID)?.map(Did::parse);
        if named.is_none_or(|did| did.is_ok_and(|did| did == *signer.did())) {
            Ok(signer)
        } else {
            Err(Rejection::new(
                Reason::HeaderMismatch,
                "X-SAGE-DID is not the DID of keyid",
            ))
        }
    }

    pub(super) fn value(&self) -> &str {
        &self.value
    }

    /// The bytes of the signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// The members of `Signature-Input` and of `Signature`, by the rules that hold
/// for every signed message before a label is chosen: the limits on sizes, one
/// line for each of these fields, `Content-Digest` and `X-SAGE-DID`, and the
/// syntax.
pub(super) fn signature_fields(
    headers: &HeaderMap,
) -> Result<(Vec<Member>, Vec<Member>), Rejection> {
    check_section(headers)?;
    let missing = || Rejection::new(Reason::Malformed, "the message has no signature");
    let input = one_line(headers, SIGNATURE_INPUT)?.ok_or_else(missing)?;
    let signature = one_line(headers, SIGNATURE)?.ok_or_else(missing)?;
    for name in [CONTENT_DIGEST, X_SAGE_DID] {
        one_line(headers, name)?;
    }
    if input.len() > MAX_SIGNATURE_FIELD || signature.len() > MAX_SIGNATURE_FIELD {
        return Err(Rejection::new(
            Reason::TooLarge,
            "a signature field is over 8 KiB",
        ));
    }
    Ok((parse_dictionary(input)?, parse_dictionary(signature)?))
}

/// The size of the field lines, `name: value` and a line end each.
fn check_section(headers: &HeaderMap) -> Result<(), Rejection> {
    let size: usize = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 4)
        .sum();
    if size > MAX_HEADER_SECTION {
        return Err(Rejection::new(
            Reason::TooLarge,
            "the header section is over 64 KiB",
        ));
    }
    Ok(())
}

/// The value of a field that may have one line only.
pub(super) fn one_line<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, Rejection> {
    let mut lines = headers.get_all(name).iter();
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(Rejection::new(
            Reason::Duplicate,
            "a field has more than one line",
        ));
    }
    line.to_str()
        .map(Some)
        .map_err(|_| Rejection::new(Reason::Malformed, "a field is not visible ASCII"))
}

/// The one member of a signature field, or the one with `label`.
fn select(mut members: Vec<Member>, label: Option<&str>) -> Result<Member, Rejection> {
    if let Some(label) = label {
        members.retain(|member| member.key == label);
    }
    let member = members
        .pop()
        .ok_or_else(|| Rejection::new(Reason::Malformed, "a signature field has no such label"))?;
    if members.is_empty() {
        Ok(member)
    } else {
        Err(Rejection::new(
            Reason::Duplicate,
            "a signature field has more than one label",
        ))
    }
}

fn signature_bytes(member: &Member) -> Result<Vec<u8>, Rejection> {
    let Value::Item(Item {
        value: Bare::Bytes(bytes),
        params,
    }) = &member.value
    else {
        return Err(Rejection::new(
            Reason::Malformed,
            "the signature is not a byte sequence",
        ));
    };
    if !params.is_empty() {
        return Err(Rejection::new(
            Reason::UnknownMember,
            "the signature has a parameter",
        ));
    }
    check_canonical(member)?;
    Ok(bytes.clone())
}

fn check_canonical(member: &Member) -> Result<(), Rejection> {
    if member.is_canonical() {
        Ok(())
    } else {
        Err(Rejection::new(
            Reason::NonCanonical,
            "a signature field is not in its one serialisation",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderName, HeaderValue};

    const INPUT: &str = r#"sig1=("@method" "date");keyid="did:sage:eth:0xabc#key-1";created=1"#;
    const BYTES: &str = "sig1=:AQID:";

    fn headers<'a>(lines: impl IntoIterator<Item = (&'a str, &'a str)>) -> HeaderMap {
        lines
            .into_iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    HeaderValue::from_bytes(value.as_bytes()).unwrap(),
                )
            })
            .collect()
    }

    fn parse(input: &str, bytes: &str, label: Option<&str>) -> Result<ReceivedSignature, Reason> {
        let headers = headers([(SIGNATURE_INPUT, input), (SIGNATURE, bytes)]);
        ReceivedSignature::parse(&headers, label).map_err(|e| e.reason())
    }

    #[test]
    fn a_signature_is_read() {
        let signature = parse(INPUT, BYTES, None).unwrap();
        assert_eq!(signature.label(), "sig1");
        assert_eq!(
            signature.components(),
            [
                SignatureComponent::Method,
                SignatureComponent::Header("date".into())
            ]
        );
        assert_eq!(signature.params().created, Some(1));
        assert_eq!(signature.params().expires, None);
        assert_eq!(signature.value(), &INPUT["sig1=".len()..]);
        assert_eq!(signature.signature(), [1, 2, 3]);
    }

    #[test]
    fn a_message_has_one_label_unless_the_caller_names_it() {
        let (two, other) = (
            r#"sig1=();created=1, sig2=();created=2"#,
            "sig2=();created=2",
        );
        for (input, bytes, label, want) in [
            (
                two,
                "sig1=:AQ==:, sig2=:Ag==:",
                None,
                Err(Reason::Duplicate),
            ),
            (two, "sig1=:AQ==:", None, Err(Reason::Duplicate)),
            (
                other,
                "sig1=:AQ==:, sig2=:Ag==:",
                None,
                Err(Reason::Duplicate),
            ),
            (
                other,
                "sig2=:Ag==:, sig2=:Ag==:",
                None,
                Err(Reason::Duplicate),
            ),
            (other, "sig1=:AQ==:", None, Err(Reason::Malformed)),
            ("", "sig1=:AQ==:", None, Err(Reason::Malformed)),
            (other, "", None, Err(Reason::Malformed)),
            (two, "sig1=:AQ==:, sig2=:Ag==:", Some("sig2"), Ok(2)),
            (two, "sig2=:Ag==:, sig1=?1", Some("sig2"), Ok(2)),
            (
                r#"sig1=("@path");tag=1, sig2=();created=2"#,
                "sig2=:Ag==:",
                Some("sig2"),
                Ok(2),
            ),
            (
                two,
                "sig2=:Ag==:, sig2=:Ag==:",
                Some("sig2"),
                Err(Reason::Duplicate),
            ),
            (two, "sig1=:AQ==:", Some("sig2"), Err(Reason::Malformed)),
            (two, "sig1=:AQ==:", Some("sig3"), Err(Reason::Malformed)),
            // The other labels are still read.
            (
                two,
                "sig1=(, sig2=:Ag==:",
                Some("sig2"),
                Err(Reason::Malformed),
            ),
        ] {
            let created = parse(input, bytes, label).map(|s| s.params().created.unwrap());
            assert_eq!(created, want, "{input} {bytes} {label:?}");
        }
    }

    #[test]
    fn a_member_has_one_form_and_five_parameters() {
        for (input, want) in [
            (r#"sig1=("date");created=1;keyid="a""#, None),
            (r#"sig1=("date");expires=2;alg="a";nonce="b""#, None),
            (r#"sig1=("date");tag="x""#, Some(Reason::Parameters)),
            (r#"sig1=("date");foo=1"#, Some(Reason::Parameters)),
            (
                r#"sig1=("date");created=1;created=1"#,
                Some(Reason::Duplicate),
            ),
            (r#"sig1=("date";req;req)"#, Some(Reason::Duplicate)),
            (r#"sig1=("date");created="1""#, Some(Reason::Malformed)),
            (r#"sig1=("date");created=1.0"#, Some(Reason::Malformed)),
            (r#"sig1=("date");created=-1"#, Some(Reason::Malformed)),
            (r#"sig1=("date");expires=-1"#, Some(Reason::Malformed)),
            (r#"sig1=("date");keyid=a"#, Some(Reason::Malformed)),
            (r#"sig1=("date");alg=1"#, Some(Reason::Malformed)),
            (r#"sig1=("date");nonce"#, Some(Reason::Malformed)),
            (r#"sig1="date""#, Some(Reason::Malformed)),
            (r#"sig1=(date)"#, Some(Reason::Malformed)),
            (r#"sig1=("@path")"#, Some(Reason::Coverage)),
            (r#"sig1=("date"  "x")"#, Some(Reason::NonCanonical)),
            (r#"sig1=("date"); created=1"#, Some(Reason::NonCanonical)),
            (r#"sig1=("date");created=01"#, Some(Reason::NonCanonical)),
        ] {
            assert_eq!(parse(input, BYTES, None).err(), want, "{input}");
        }
    }

    #[test]
    fn a_signature_is_a_byte_sequence_in_one_form() {
        for (bytes, want) in [
            ("sig1=:AQ==:", None),
            ("sig1=:AQ:", Some(Reason::NonCanonical)),
            ("sig1=:AR==:", Some(Reason::NonCanonical)),
            ("sig1=:AQ==:;a", Some(Reason::UnknownMember)),
            ("sig1=\"AQ==\"", Some(Reason::Malformed)),
            ("sig1=(:AQ==:)", Some(Reason::Malformed)),
            ("sig1", Some(Reason::Malformed)),
        ] {
            assert_eq!(parse(INPUT, bytes, None).err(), want, "{bytes}");
        }
    }

    #[test]
    fn four_fields_have_one_line() {
        let base = [(SIGNATURE_INPUT, INPUT), (SIGNATURE, BYTES)];
        let reason = |lines: &[(&str, &str)]| {
            ReceivedSignature::parse(&headers(lines.iter().copied()), None)
                .err()
                .map(|e| e.reason())
        };
        assert_eq!(reason(&base[..1]), Some(Reason::Malformed));
        assert_eq!(reason(&base[1..]), Some(Reason::Malformed));
        for (name, value) in [
            (SIGNATURE_INPUT, INPUT),
            (SIGNATURE, BYTES),
            (CONTENT_DIGEST, "a"),
            (X_SAGE_DID, "a"),
        ] {
            let mut lines = base.to_vec();
            lines.retain(|line| line.0 != name);
            lines.push((name, value));
            assert_eq!(reason(&lines), None, "{name}");
            lines.push((name, value));
            assert_eq!(reason(&lines), Some(Reason::Duplicate), "{name}");
            lines.pop();
            lines.pop();
            lines.push((name, "é"));
            assert_eq!(reason(&lines), Some(Reason::Malformed), "{name}");
        }
        let twice = [&base[..], &[("date", "a"), ("date", "b")]].concat();
        assert_eq!(reason(&twice), None);
    }

    #[test]
    fn sizes_are_limited() {
        let input = |size: usize| {
            let start = r#"sig1=();nonce=""#;
            format!("{start}{}\"", "a".repeat(size - start.len() - 1))
        };
        assert!(parse(&input(8192), BYTES, None).is_ok());
        assert_eq!(
            parse(&input(8193), BYTES, None).unwrap_err(),
            Reason::TooLarge
        );

        // 6144 bytes are 8192 characters of base64; `sig1=::` takes 7.
        let bytes = |groups: usize| format!("sig1=:{}:", "AQID".repeat(groups));
        assert!(parse(INPUT, &bytes(2046), None).is_ok());
        assert_eq!(
            parse(INPUT, &bytes(2047), None).unwrap_err(),
            Reason::TooLarge
        );

        let components = |count: usize| {
            let names: Vec<String> = (0..count).map(|i| format!("\"x-{i}\"")).collect();
            format!("sig1=({})", names.join(" "))
        };
        assert!(parse(&components(32), BYTES, None).is_ok());
        assert_eq!(
            parse(&components(33), BYTES, None).unwrap_err(),
            Reason::TooLarge
        );

        // `name: value` and a line end for every line.
        let used = SIGNATURE_INPUT.len() + INPUT.len() + SIGNATURE.len() + BYTES.len() + 8;
        let section = |size: usize| {
            let filler = "a".repeat(size - used - 2 * ("x-a".len() + 4));
            let (a, b) = filler.split_at(1000);
            let lines = [
                (SIGNATURE_INPUT, INPUT),
                (SIGNATURE, BYTES),
                ("x-a", a),
                ("x-a", b),
            ];
            ReceivedSignature::parse(&headers(lines), None).map_err(|e| e.reason())
        };
        assert!(section(65536).is_ok());
        assert_eq!(section(65537).unwrap_err(), Reason::TooLarge);
    }

    #[test]
    fn keyid_and_x_sage_did_name_the_signer() {
        let signer = |key_id: &str, named: Option<&str>| {
            let input = format!("sig1=();keyid=\"{key_id}\"");
            let signature = parse(&input, BYTES, None).unwrap();
            let named = headers(named.map(|did| (X_SAGE_DID, did)));
            signature
                .signer(&named)
                .map(|signer| signer.did().to_string())
                .map_err(|e| e.reason())
        };
        let did = "did:sage:ethereum:0xabc";
        for (key_id, named) in [
            ("did:sage:eth:0xabc#key-1", None),
            ("did:sage:eth:0xabc#key-1", Some(did)),
            (did, Some("did:sage:ETH:0xabc")),
        ] {
            assert_eq!(signer(key_id, named).as_deref(), Ok(did));
        }
        for key_id in [
            "",
            "key-1",
            "did:sage:ethereum:a/b",
            "did:sage:ethereum:0xabc#1",
        ] {
            assert_eq!(signer(key_id, None), Err(Reason::Identifier), "{key_id}");
        }
        for named in [
            "",
            "did:sage:ethereum:0xabd",
            "did:sage:solana:0xabc",
            "did:sage:eth:0xabc#key-1",
        ] {
            assert_eq!(
                signer(did, Some(named)),
                Err(Reason::HeaderMismatch),
                "{named}"
            );
        }
        let without = parse("sig1=()", BYTES, None).unwrap();
        assert_eq!(
            without.signer(&HeaderMap::new()).unwrap_err().reason(),
            Reason::Identifier
        );
    }
}
