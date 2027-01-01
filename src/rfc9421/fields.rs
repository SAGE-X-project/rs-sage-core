//! A strict reader and writer of RFC 8941 dictionaries, the syntax of
//! `Signature-Input`, `Signature` and `Content-Digest`.
//!
//! RFC 8941 lets a repeated key replace the earlier one. This reader keeps
//! every member and every parameter, so that the caller can refuse a repeat.

use crate::rejection::{Reason, Rejection};
use base64::alphabet::STANDARD as ALPHABET;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use std::collections::HashSet;
use std::fmt::{Display, Formatter, Result as Written, Write as _};

type Parsed<T> = Result<T, Rejection>;

/// Base64 with its padding.
const PADDED: GeneralPurpose = GeneralPurpose::new(
    &ALPHABET,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);
/// Base64 without padding, which a reader accepts (RFC 8941 §4.2.7).
const UNPADDED: GeneralPurpose = GeneralPurpose::new(
    &ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// A bare item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Bare {
    Integer(i64),
    /// As received; no field of the profile has one.
    Decimal(String),
    String(String),
    Token(String),
    Bytes(Vec<u8>),
    Boolean(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Param {
    pub key: String,
    pub value: Bare,
}

/// A bare item with its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Item {
    pub value: Bare,
    pub params: Vec<Param>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Value {
    Item(Item),
    List(Vec<Item>, Vec<Param>),
}

/// One member of a dictionary.
#[derive(Debug, Clone)]
pub(super) struct Member {
    pub key: String,
    pub value: Value,
    /// The value as received.
    raw: String,
}

impl Member {
    /// Whether the value was received in its one serialisation.
    pub fn is_canonical(&self) -> bool {
        self.raw == self.value.to_string()
    }

    /// Whether a list of parameters names a key twice.
    pub fn repeats_parameter(&self) -> bool {
        let repeats = |params: &[Param]| {
            let mut seen = HashSet::new();
            !params.iter().all(|param| seen.insert(param.key.as_str()))
        };
        match &self.value {
            Value::Item(item) => repeats(&item.params),
            Value::List(items, params) => {
                repeats(params) || items.iter().any(|item| repeats(&item.params))
            }
        }
    }
}

/// Reads a whole field value. Every member is kept, in order.
pub(super) fn parse_dictionary(text: &str) -> Parsed<Vec<Member>> {
    let mut reader = Reader { text, at: 0 };
    reader.skip(|b| b == b' ');
    let mut members = Vec::new();
    while !reader.is_done() {
        members.push(reader.member()?);
        reader.skip(is_space);
        if reader.is_done() {
            break;
        }
        reader.expect(b',')?;
        reader.skip(is_space);
        if reader.is_done() {
            return Err(malformed("a dictionary ends with a comma"));
        }
    }
    Ok(members)
}

/// Reads one item and nothing after it.
pub(super) fn parse_item(text: &str) -> Parsed<Item> {
    let mut reader = Reader { text, at: 0 };
    let item = reader.item()?;
    if reader.is_done() {
        Ok(item)
    } else {
        Err(malformed("text follows the item"))
    }
}

fn malformed(detail: &'static str) -> Rejection {
    Rejection::new(Reason::Malformed, detail)
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn is_done(&self) -> bool {
        self.peek().is_none()
    }

    /// Skips the bytes that `accept` takes and returns them.
    fn skip(&mut self, accept: impl Fn(u8) -> bool) -> &'a str {
        let start = self.at;
        while self.peek().is_some_and(&accept) {
            self.at += 1;
        }
        // `accept` takes ASCII only, so both ends are character boundaries.
        &self.text[start..self.at]
    }

    fn take(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }

    fn expect(&mut self, byte: u8) -> Parsed<()> {
        if self.take(byte) {
            Ok(())
        } else {
            Err(malformed("a separator or a closing character is missing"))
        }
    }

    fn member(&mut self) -> Parsed<Member> {
        let key = self.key()?;
        let has_value = self.take(b'=');
        let start = self.at;
        let value = if !has_value {
            Value::Item(Item {
                value: Bare::Boolean(true),
                params: self.params()?,
            })
        } else if self.take(b'(') {
            let items = self.list()?;
            Value::List(items, self.params()?)
        } else {
            Value::Item(self.item()?)
        };
        Ok(Member {
            key,
            value,
            raw: self.text[start..self.at].to_owned(),
        })
    }

    /// The items of an inner list, after its `(`.
    fn list(&mut self) -> Parsed<Vec<Item>> {
        let mut items = Vec::new();
        loop {
            self.skip(|b| b == b' ');
            if self.take(b')') {
                return Ok(items);
            }
            items.push(self.item()?);
            if !matches!(self.peek(), Some(b' ' | b')')) {
                return Err(malformed("an inner list is not closed or has no space"));
            }
        }
    }

    fn item(&mut self) -> Parsed<Item> {
        Ok(Item {
            value: self.bare()?,
            params: self.params()?,
        })
    }

    fn params(&mut self) -> Parsed<Vec<Param>> {
        let mut params = Vec::new();
        while self.take(b';') {
            self.skip(|b| b == b' ');
            let key = self.key()?;
            let value = if self.take(b'=') {
                self.bare()?
            } else {
                Bare::Boolean(true)
            };
            params.push(Param { key, value });
        }
        Ok(params)
    }

    fn key(&mut self) -> Parsed<String> {
        if !self
            .peek()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'*')
        {
            return Err(malformed("a key is missing or malformed"));
        }
        let is_key = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.*".contains(&b);
        Ok(self.skip(is_key).to_owned())
    }

    fn bare(&mut self) -> Parsed<Bare> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'"') => self.string(),
            Some(b':') => self.bytes(),
            Some(b'?') => self.boolean(),
            Some(b'*' | b'a'..=b'z' | b'A'..=b'Z') => {
                let text = self.skip(|b| is_token_byte(b) || b == b':' || b == b'/');
                Ok(Bare::Token(text.to_owned()))
            }
            _ => Err(malformed("an item is missing or malformed")),
        }
    }

    fn number(&mut self) -> Parsed<Bare> {
        let start = self.at;
        self.take(b'-');
        let whole = self.skip(|b| b.is_ascii_digit()).len();
        if self.take(b'.') {
            let fraction = self.skip(|b| b.is_ascii_digit()).len();
            if !(1..=12).contains(&whole) || !(1..=3).contains(&fraction) {
                return Err(malformed("a decimal is malformed"));
            }
            return Ok(Bare::Decimal(self.text[start..self.at].to_owned()));
        }
        if !(1..=15).contains(&whole) {
            return Err(malformed("an integer has no digits or more than 15"));
        }
        self.text[start..self.at]
            .parse()
            .map(Bare::Integer)
            .map_err(|_| malformed("an integer is malformed"))
    }

    fn string(&mut self) -> Parsed<Bare> {
        self.expect(b'"')?;
        let mut text = String::new();
        loop {
            text.push_str(self.skip(|b| matches!(b, 0x20..=0x7e) && b != b'"' && b != b'\\'));
            if self.take(b'"') {
                return Ok(Bare::String(text));
            }
            self.expect(b'\\')?;
            if self.take(b'"') {
                text.push('"');
            } else {
                self.expect(b'\\')?;
                text.push('\\');
            }
        }
    }

    fn bytes(&mut self) -> Parsed<Bare> {
        self.expect(b':')?;
        let text = self.skip(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
        self.expect(b':')?;
        let engine = if text.contains('=') { PADDED } else { UNPADDED };
        engine
            .decode(text)
            .map(Bare::Bytes)
            .map_err(|_| malformed("a byte sequence is not base64"))
    }

    fn boolean(&mut self) -> Parsed<Bare> {
        self.expect(b'?')?;
        if self.take(b'1') {
            return Ok(Bare::Boolean(true));
        }
        self.expect(b'0').map(|()| Bare::Boolean(false))
    }
}

fn is_space(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// Whether `byte` can be in an RFC 9110 token.
pub(super) fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

// ----- writing -----

impl Display for Bare {
    fn fmt(&self, f: &mut Formatter<'_>) -> Written {
        match self {
            Bare::Integer(value) => write!(f, "{value}"),
            Bare::Decimal(text) | Bare::Token(text) => f.write_str(text),
            Bare::String(text) => {
                f.write_char('"')?;
                for c in text.chars() {
                    if matches!(c, '"' | '\\') {
                        f.write_char('\\')?;
                    }
                    f.write_char(c)?;
                }
                f.write_char('"')
            }
            Bare::Bytes(bytes) => write!(f, ":{}:", PADDED.encode(bytes)),
            Bare::Boolean(value) => write!(f, "?{}", u8::from(*value)),
        }
    }
}

impl Display for Param {
    fn fmt(&self, f: &mut Formatter<'_>) -> Written {
        match &self.value {
            Bare::Boolean(true) => write!(f, ";{}", self.key),
            value => write!(f, ";{}={value}", self.key),
        }
    }
}

impl Display for Item {
    fn fmt(&self, f: &mut Formatter<'_>) -> Written {
        write!(f, "{}", self.value)?;
        self.params.iter().try_for_each(|param| param.fmt(f))
    }
}

impl Display for Value {
    fn fmt(&self, f: &mut Formatter<'_>) -> Written {
        match self {
            Value::Item(item) => item.fmt(f),
            Value::List(items, params) => {
                f.write_char('(')?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_char(' ')?;
                    }
                    item.fmt(f)?;
                }
                f.write_char(')')?;
                params.iter().try_for_each(|param| param.fmt(f))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(text: &str) -> Vec<Member> {
        parse_dictionary(text).unwrap_or_else(|e| panic!("{text}: {}", e.detail()))
    }

    #[test]
    fn a_dictionary_keeps_every_member_in_order() {
        let text = r#"b=1, a=("x";req "y");k="v";n=2,a=:AQID:;p, c;q=?0, d=tok/en:1"#;
        let members = members(text);
        let keys: Vec<&str> = members.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(keys, ["b", "a", "a", "c", "d"]);
        assert_eq!(members[0].value, parse_value(Bare::Integer(1)));
        assert_eq!(members[1].value.to_string(), r#"("x";req "y");k="v";n=2"#);
        assert_eq!(members[2].value.to_string(), ":AQID:;p");
        assert_eq!(
            members[4].value,
            parse_value(Bare::Token("tok/en:1".into()))
        );
        assert!(parse_dictionary("").unwrap().is_empty());
        assert!(parse_dictionary("  ").unwrap().is_empty());
    }

    fn parse_value(value: Bare) -> Value {
        Value::Item(Item {
            value,
            params: Vec::new(),
        })
    }

    #[test]
    fn only_one_serialisation_is_canonical() {
        for (text, canonical) in [
            (r#"a=("x" "y");k="v";n=1"#, true),
            (r#"a=("x"  "y")"#, false),
            (r#"a=( "x")"#, false),
            (r#"a=("x" )"#, false),
            (r#"a=("x"); k=1"#, false),
            (r#"a=("x";req)"#, true),
            (r#"a=("x";req=?1)"#, false),
            ("a=01", false),
            ("a=-0", false),
            ("a=:AQID:", true),
            ("a=:AQ==:", true),
            ("a=:AQ:", false),
            ("a=:AR==:", false),
            (r#"a="q\"b\\""#, true),
        ] {
            assert_eq!(members(text)[0].is_canonical(), canonical, "{text}");
        }
    }

    #[test]
    fn a_repeated_parameter_is_seen() {
        for (text, repeats) in [
            (r#"a=("x");k=1;l=2"#, false),
            (r#"a=("x");k=1;k=1"#, true),
            (r#"a=("x";req;req)"#, true),
            (r#"a=("x";req "y";req)"#, false),
            ("a=1;k;l;k", true),
        ] {
            assert_eq!(members(text)[0].repeats_parameter(), repeats, "{text}");
        }
    }

    #[test]
    fn other_text_is_malformed() {
        for text in [
            "a=1,",
            "a=1 b=2",
            "a=1,,b=2",
            "A=1",
            "1=1",
            "=1",
            "a=",
            "a=(",
            r#"a=("x""#,
            r#"a=("x""y")"#,
            r#"a=("x",)"#,
            r#"a="x"#,
            r#"a="\x""#,
            r#"a="\"#,
            "a=\"\u{7f}\"",
            "a=\"\t\"",
            "a=\"é\"",
            "é=1",
            "a=é",
            "a=:AQID",
            "a=:A:",
            "a=:AQ=:",
            "a=:AQ==AQ==:",
            "a=:A_-=:",
            "a=:AQ ==:",
            "a=?2",
            "a=?",
            "a=-",
            "a=1.",
            "a=.1",
            "a=1.2345",
            "a=1234567890123.1",
            "a=1234567890123456",
            "a=+1",
            "a;=1",
            "a;K=1",
            "a=1;",
            "a=@",
        ] {
            let result = parse_dictionary(text);
            assert_eq!(
                result.map(|_| ()).map_err(|e| e.reason()),
                Err(Reason::Malformed),
                "{text}"
            );
        }
    }

    #[test]
    fn numbers_have_the_range_of_the_standard() {
        for (text, want) in [
            ("a=999999999999999", Bare::Integer(999_999_999_999_999)),
            ("a=-999999999999999", Bare::Integer(-999_999_999_999_999)),
            (
                "a=123456789012.123",
                Bare::Decimal("123456789012.123".into()),
            ),
        ] {
            assert_eq!(members(text)[0].value, parse_value(want));
        }
    }

    #[test]
    fn an_item_stands_alone() {
        assert_eq!(
            parse_item(r#""@method";req"#).unwrap().to_string(),
            r#""@method";req"#
        );
        for text in ["", r#""a" "#, r#""a" "b""#, r#" "a""#] {
            assert!(parse_item(text).is_err(), "{text}");
        }
    }
}
