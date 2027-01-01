//! The reader for received signed JSON (sage-spec `02-jcs.md` §2).
//!
//! ```
//! use sage_crypto_core::jcs::{SignedObject, Value};
//! let object = SignedObject::parse(br#"{"sig":"AA","did":"did:sage:eth:0xabc"}"#).unwrap();
//! assert_eq!(object.canonical_without("sig").unwrap(), br#"{"did":"did:sage:eth:0xabc"}"#);
//! assert!(matches!(object.get("did").unwrap(), Some(Value::String(_))));
//! ```

use super::{parse_within, write_object, Limits, Read, Refusal, Value};
use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};

/// Largest signed JSON text, in bytes.
const MAX_SIGNED_BYTES: usize = 64 * 1024;

const SIGNED: Limits = Limits {
    depth: 16,
    entries: 256,
    signed: true,
};

fn refuse(reason: Reason, what: &'static str) -> Refusal {
    Refusal {
        reason,
        what,
        at: None,
    }
}

fn within_limit(length: usize) -> Read<()> {
    if length > MAX_SIGNED_BYTES {
        return Err(refuse(Reason::TooLarge, "signed JSON exceeds 64 KiB"));
    }
    Ok(())
}

/// A JSON object whose signature is to be verified.
///
/// The signature input and the values to act on come from this one parse:
/// verify over [`SignedObject::canonical_without`] and read the members with
/// [`SignedObject::get`].
#[derive(Debug, Clone, PartialEq)]
pub struct SignedObject {
    members: Vec<(String, Value)>,
}

impl SignedObject {
    /// Parse one JSON object, as received.
    ///
    /// The text is at most 64 KiB of UTF-8 without a byte order mark. Arrays
    /// and objects are nested at most 16 deep and have at most 256 elements
    /// or members. At any depth, numbers are refused, and so are two member
    /// names of one object that are equal or differ only in the case of ASCII
    /// letters.
    pub fn parse(text: &[u8]) -> Result<Self> {
        Ok(Self::read(text)?)
    }

    /// [`SignedObject::parse`] for a message that is refused in one way.
    pub(crate) fn receive(text: &[u8]) -> std::result::Result<Self, Rejection> {
        Ok(Self::read(text)?)
    }

    /// Check how many bytes a text has.
    #[cfg(feature = "wasm")]
    pub(crate) fn check_length(length: usize) -> std::result::Result<(), Rejection> {
        Ok(within_limit(length)?)
    }

    fn read(text: &[u8]) -> Read<Self> {
        within_limit(text.len())?;
        match parse_within(text, SIGNED)? {
            Value::Object(members) => Ok(SignedObject { members }),
            _ => Err(refuse(Reason::Malformed, "signed JSON must be an object")),
        }
    }

    /// The top-level members, in the order of the text.
    pub(crate) fn members(&self) -> &[(String, Value)] {
        &self.members
    }

    /// The top-level member `name`, if the object has it. A member whose name
    /// differs from `name` only in case is an error.
    pub fn get(&self, name: &str) -> Result<Option<&Value>> {
        match self
            .members
            .iter()
            .find(|(member, _)| member.eq_ignore_ascii_case(name))
        {
            Some((member, _)) if member != name => Err(Error::ValidationError(format!(
                "jcs: member {name} is written in another case"
            ))),
            member => Ok(member.map(|(_, value)| value)),
        }
    }

    /// The canonical bytes of the object without its top-level member `name`,
    /// which holds the signature and must be present. Members of nested
    /// objects stay.
    pub fn canonical_without(&self, name: &str) -> Result<Vec<u8>> {
        if self.get(name)?.is_none() {
            return Err(Error::ValidationError(format!(
                "jcs: member {name} is missing"
            )));
        }
        let mut out = String::new();
        let rest = self.members.iter().filter(|(member, _)| member != name);
        write_object(rest.collect(), &mut out)?;
        Ok(out.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: impl AsRef<[u8]>) -> bool {
        SignedObject::parse(text.as_ref()).is_err()
    }

    #[test]
    fn removes_one_top_level_member() {
        let text = br#" {"sig": "AA", "b": {"sig": "BB", "a": [null, true]}, "a": "\u0041"} "#;
        let object = SignedObject::parse(text).unwrap();
        assert_eq!(
            object.canonical_without("sig").unwrap(),
            br#"{"a":"A","b":{"a":[null,true],"sig":"BB"}}"#
        );
        assert_eq!(
            object.canonical_without("b").unwrap(),
            br#"{"a":"A","sig":"AA"}"#
        );
        assert!(object.canonical_without("proof").is_err());
        let only = SignedObject::parse(br#"{"sig":""}"#).unwrap();
        assert_eq!(only.canonical_without("sig").unwrap(), b"{}");
    }

    #[test]
    fn reads_members_by_their_exact_name() {
        let object = SignedObject::parse(br#"{"did":"x","Proof":"y"}"#).unwrap();
        assert_eq!(object.get("did").unwrap(), Some(&Value::String("x".into())));
        assert_eq!(object.get("name").unwrap(), None);
        assert!(object.get("proof").is_err());
        assert!(object.canonical_without("proof").is_err());
    }

    #[test]
    fn refuses_names_that_are_equal_or_differ_in_case() {
        assert!(refused(r#"{"a":"x","a":"x"}"#));
        assert!(refused(r#"{"a":"x","\u0061":"x"}"#));
        assert!(refused(r#"{"did":"x","Did":"x"}"#));
        assert!(refused(r#"{"a":[{"did":"x","b":"","DID":"x"}]}"#));
        // Only ASCII letters are folded, and other objects do not count.
        assert!(!refused(r#"{"é":"x","É":"x","a":{"A":"x"},"b":{"a":"x"}}"#));
    }

    #[test]
    fn refuses_numbers_at_any_depth() {
        for number in ["0", "-1", "1.5", "1e3"] {
            assert!(refused(format!(r#"{{"a":{number}}}"#)));
            assert!(refused(format!(r#"{{"a":[{{"b":{number}}}]}}"#)));
        }
        assert!(!refused(r#"{"a":"1"}"#));
    }

    #[test]
    fn refuses_text_that_is_not_well_formed() {
        for text in [
            &b""[..],
            b"\xef\xbb\xbf{}",
            b"{\"a\":\"\xff\"}",
            b"{\"a\":\"\xed\xa0\x80\"}",
            b"{} {}",
            b"{}\0",
            b"{\"a\":\"x\",}",
            b"{\"a\":\"\n\"}",
            br#"{"a":"\ud800"}"#,
            br#"{"a":"\ud800\u0041"}"#,
            br#"{"a":"\udc00"}"#,
            br#"{"\ud800":"x"}"#,
            br#"{"a":"\u+041"}"#,
            br#"{"a":"\u004"}"#,
            br#"{"a":"\x"}"#,
        ] {
            assert!(refused(text), "{}", String::from_utf8_lossy(text));
        }
        for text in ["[]", "null", "\"a\"", "true"] {
            assert!(refused(text), "{text}");
        }
        assert!(!refused(" \t\r\n{} \t\r\n"));
        assert!(!refused(r#"{"a":"\ud83d\ude02\u00e9\u00E9"}"#));
    }

    #[test]
    fn nesting_is_limited_to_16() {
        let nested = |n: usize| {
            let depth = n - 1;
            format!(r#"{{"a":{}{}}}"#, "[".repeat(depth), "]".repeat(depth))
        };
        assert!(!refused(nested(16)));
        assert!(refused(nested(17)));
        // The limit applies while reading.
        assert!(refused("{\"a\":".repeat(MAX_SIGNED_BYTES / 5)));
    }

    #[test]
    fn objects_and_arrays_have_at_most_256_entries() {
        let array = |n: usize| format!(r#"{{"a":[{}]}}"#, vec!["\"\""; n].join(","));
        let object = |n: usize| {
            let members: Vec<String> = (0..n).map(|i| format!(r#""{i}":"""#)).collect();
            format!(r#"{{"a":{{{}}}}}"#, members.join(","))
        };
        for (most, too_many) in [(array(256), array(257)), (object(256), object(257))] {
            assert!(!refused(most));
            assert!(refused(too_many));
        }
    }

    #[test]
    fn the_text_has_at_most_64_kib() {
        let sized = |n: usize| format!(r#"{{"a":"{}"}}"#, "x".repeat(n - 8));
        assert!(!refused(sized(MAX_SIGNED_BYTES)));
        assert!(refused(sized(MAX_SIGNED_BYTES + 1)));
        assert!(refused(format!("{{}}{}", " ".repeat(MAX_SIGNED_BYTES))));
    }
}
