//! JSON Canonicalization Scheme (RFC 8785) as required by sage-spec
//! `02-jcs.md`: object members sorted by UTF-16 code units, ECMAScript
//! string escaping, ECMAScript `Number::toString` number formatting, no
//! whitespace. The input is parsed by a small JSON reader that keeps
//! number literals verbatim so that canonicalisation never depends on how
//! another library parsed them.

mod signed;

use crate::error::{Error, Result};
use crate::rejection::{Reason, Rejection};

pub use signed::SignedObject;

/// A parsed JSON value with the number literal preserved.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// Number as written in the input
    Number(String),
    /// Decoded string
    String(String),
    /// Array
    Array(Vec<Value>),
    /// Object in input order (duplicate keys are rejected while parsing)
    Object(Vec<(String, Value)>),
}

/// What a parse refuses beyond malformed JSON.
#[derive(Clone, Copy)]
struct Limits {
    /// Deepest nesting of arrays and objects.
    depth: usize,
    /// Most members of an object and elements of an array.
    entries: usize,
    /// The rules for signed JSON: no numbers, no two member names that differ
    /// only in case, and exactly four hex digits after `\u`.
    signed: bool,
}

impl Limits {
    const NONE: Limits = Limits {
        depth: usize::MAX,
        entries: usize::MAX,
        signed: false,
    };
}

/// Why a text was not read.
struct Refusal {
    reason: Reason,
    what: &'static str,
    /// The offset in the text, when there is one.
    at: Option<usize>,
}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        let what = refusal.what;
        Error::ValidationError(match refusal.at {
            Some(at) => format!("jcs: {what} at byte {at}"),
            None => format!("jcs: {what}"),
        })
    }
}

impl From<Refusal> for Rejection {
    fn from(refusal: Refusal) -> Self {
        Rejection::new(refusal.reason, refusal.what)
    }
}

type Read<T> = std::result::Result<T, Refusal>;

/// Canonicalise a JSON document (sage-spec `02-jcs.md` §1). Arrays and objects
/// may be nested 128 deep; deeper input is refused.
///
/// This is the algorithm only: it accepts numbers and has no limit on size or
/// members. Read received signed JSON with [`SignedObject`], and use
/// [`crate::guard010::canonicalize`] for SAGE 0.10.0 JSON.
pub fn canonicalize(input: &[u8]) -> Result<Vec<u8>> {
    canonical_within(
        input,
        Limits {
            depth: 128,
            ..Limits::NONE
        },
    )
}

/// The shared implementation behind [`canonicalize`], without its depth limit.
/// SAGE 0.10.0 modules call it directly and bound the input themselves.
pub(crate) fn canonical(input: &[u8]) -> Result<Vec<u8>> {
    canonical_within(input, Limits::NONE)
}

fn canonical_within(input: &[u8], limits: Limits) -> Result<Vec<u8>> {
    let value = parse_within(input, limits)?;
    let mut out = String::with_capacity(input.len());
    write_value(&value, &mut out)?;
    Ok(out.into_bytes())
}

/// Parse a JSON document into a [`Value`]. The caller bounds the size and the
/// nesting of `text`; [`canonicalize`] and [`SignedObject::parse`] have limits
/// of their own.
pub fn parse(text: &str) -> Result<Value> {
    Ok(parse_within(text.as_bytes(), Limits::NONE)?)
}

fn parse_within(input: &[u8], limits: Limits) -> Read<Value> {
    let text = std::str::from_utf8(input).map_err(|e| Refusal {
        reason: Reason::Malformed,
        what: "invalid UTF-8",
        at: Some(e.valid_up_to()),
    })?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        depth: 0,
        limits,
    };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.err("trailing characters"));
    }
    Ok(v)
}

/// Serialise a [`Value`] in canonical form.
pub fn to_string(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    /// Arrays and objects that are open at `i`.
    depth: usize,
    limits: Limits,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn err(&self, what: &'static str) -> Refusal {
        self.refuse(Reason::Malformed, what)
    }

    fn refuse(&self, reason: Reason, what: &'static str) -> Refusal {
        Refusal {
            reason,
            what,
            at: Some(self.i),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn expect(&mut self, lit: &str) -> Read<()> {
        if self.s[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(self.err("unexpected character"))
        }
    }

    fn value(&mut self) -> Read<Value> {
        match self.peek() {
            Some(b'n') => self.expect("null").map(|_| Value::Null),
            Some(b't') => self.expect("true").map(|_| Value::Bool(true)),
            Some(b'f') => self.expect("false").map(|_| Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'[') => self.array(),
            Some(b'{') => self.object(),
            Some(c) if c == b'-' || c.is_ascii_digit() => {
                if self.limits.signed {
                    return Err(self.err("signed JSON has no numbers"));
                }
                self.number()
            }
            _ => Err(self.err("unexpected character")),
        }
    }

    fn number(&mut self) -> Read<Value> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(c) if c.is_ascii_digit() => self.digits(),
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(self.err("invalid fraction"));
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(self.err("invalid exponent"));
            }
            self.digits();
        }
        Ok(Value::Number(
            std::str::from_utf8(&self.s[start..self.i])
                .unwrap()
                .to_string(),
        ))
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
    }

    fn string(&mut self) -> Read<String> {
        self.expect("\"")?;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek().ok_or_else(|| self.err("bad escape"))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&hi) {
                                self.expect("\\u")
                                    .map_err(|_| self.err("lone high surrogate"))?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("invalid low surrogate"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                hi
                            };
                            out.push(
                                char::from_u32(ch).ok_or_else(|| self.err("invalid code point"))?,
                            );
                        }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                c if c < 0x20 => return Err(self.err("control character in string")),
                _ => {
                    // copy one UTF-8 sequence
                    let len = utf8_len(c).ok_or_else(|| self.err("invalid UTF-8"))?;
                    let piece = std::str::from_utf8(&self.s[self.i..self.i + len])
                        .map_err(|_| self.err("invalid UTF-8"))?;
                    out.push_str(piece);
                    self.i += len;
                }
            }
        }
    }

    fn hex4(&mut self) -> Read<u32> {
        if self.i + 4 > self.s.len() {
            return Err(self.err("short \\u escape"));
        }
        let h =
            std::str::from_utf8(&self.s[self.i..self.i + 4]).map_err(|_| self.err("bad hex"))?;
        // `from_str_radix` also reads a sign.
        if self.limits.signed && h.starts_with('+') {
            return Err(self.err("bad hex"));
        }
        let v = u32::from_str_radix(h, 16).map_err(|_| self.err("bad hex"))?;
        self.i += 4;
        Ok(v)
    }

    /// Steps over the bracket that opens an array or object.
    fn open(&mut self) -> Read<()> {
        if self.depth == self.limits.depth {
            return Err(self.refuse(Reason::TooLarge, "nesting is too deep"));
        }
        self.depth += 1;
        self.i += 1;
        Ok(())
    }

    /// Whether an array or object that has `len` entries may have another.
    fn room(&self, len: usize) -> Read<()> {
        if len == self.limits.entries {
            return Err(self.refuse(Reason::TooLarge, "too many members or elements"));
        }
        Ok(())
    }

    /// Steps over the bracket that closes it.
    fn close(&mut self) {
        self.depth -= 1;
        self.i += 1;
    }

    fn array(&mut self) -> Read<Value> {
        self.open()?;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.close();
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            self.room(items.len())?;
            items.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.close();
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected , or ]")),
            }
        }
    }

    fn object(&mut self) -> Read<Value> {
        self.open()?;
        let mut members: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.close();
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected object key"));
            }
            self.room(members.len())?;
            let key = self.string()?;
            if members.iter().any(|(k, _)| *k == key) {
                return Err(self.refuse(Reason::Duplicate, "duplicate object key"));
            }
            if self.limits.signed && members.iter().any(|(k, _)| k.eq_ignore_ascii_case(&key)) {
                return Err(self.refuse(Reason::Duplicate, "object keys differ only in case"));
            }
            self.ws();
            self.expect(":")?;
            self.ws();
            let v = self.value()?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.close();
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.err("expected , or }")),
            }
        }
    }
}

fn utf8_len(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7F => Some(1),
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

fn write_value(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_to_string(n)?),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => write_object(members.iter().collect(), out)?,
    }
    Ok(())
}

fn write_object(mut members: Vec<&(String, Value)>, out: &mut String) -> Result<()> {
    members.sort_by(|a, b| {
        a.0.encode_utf16()
            .collect::<Vec<u16>>()
            .cmp(&b.0.encode_utf16().collect::<Vec<u16>>())
    });
    out.push('{');
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_string(k, out);
        out.push(':');
        write_value(v, out)?;
    }
    out.push('}');
    Ok(())
}

/// ECMAScript `JSON.stringify` string escaping.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript `Number::toString` applied to a JSON number literal.
pub fn number_to_string(literal: &str) -> Result<String> {
    let x: f64 = literal
        .parse()
        .map_err(|_| Error::ValidationError(format!("jcs: bad number {literal}")))?;
    if !x.is_finite() {
        return Err(Error::ValidationError(format!(
            "jcs: number out of range {literal}"
        )));
    }
    if x == 0.0 {
        return Ok("0".into()); // covers -0
    }
    let neg = x < 0.0;
    let sci = format!("{:e}", x.abs()); // shortest round-trip digits, e.g. "3.333333333333333e8"
    let (mant, exp) = sci.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32; // number of significant digits
    let n = exp + 1; // position of the decimal point relative to the digits
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if k <= n && n <= 21 {
        s.push_str(&digits);
        s.push_str(&"0".repeat((n - k) as usize));
    } else if 0 < n && n <= 21 {
        s.push_str(&digits[..n as usize]);
        s.push('.');
        s.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        s.push_str("0.");
        s.push_str(&"0".repeat((-n) as usize));
        s.push_str(&digits);
    } else {
        s.push_str(&digits[..1]);
        if k > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        let e = n - 1;
        s.push(if e < 0 { '-' } else { '+' });
        s.push_str(&e.abs().to_string());
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8785_appendix_a() {
        let input = r#"{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001], "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", "literals": [null, true, false]}"#;
        let out = canonicalize(input.as_bytes()).unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"
        );
    }

    #[test]
    fn utf16_key_order() {
        let input = r#"{"\u20ac": "Euro Sign", "\r": "Carriage Return", "\u000f": "x", "1": "One", "\ud83d\ude02": "Smiley", "\u0080": "Control", "\u00f6": "Latin", "\n": "Newline", "\ufb31": "Hebrew"}"#;
        let out = String::from_utf8(canonicalize(input.as_bytes()).unwrap()).unwrap();
        let keys: Vec<&str> = out
            .trim_matches(|c| c == '{' || c == '}')
            .split(',')
            .map(|kv| kv.split(':').next().unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "\"\\n\"",
                "\"\\r\"",
                "\"\\u000f\"",
                "\"1\"",
                "\"\u{80}\"",
                "\"\u{f6}\"",
                "\"\u{20ac}\"",
                "\"\u{1f602}\"",
                "\"\u{fb31}\""
            ]
        );
    }

    #[test]
    fn numbers() {
        for (lit, want) in [
            ("10", "10"),
            ("-0", "0"),
            ("1e21", "1e+21"),
            ("1.0", "1"),
            ("0.1", "0.1"),
            ("100000000000000000000", "100000000000000000000"),
            ("123456789012345680000", "123456789012345680000"),
            ("-1.5e-7", "-1.5e-7"),
            ("1e-7", "1e-7"),
            ("0.000001", "0.000001"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
            ("9007199254740993", "9007199254740992"),
        ] {
            assert_eq!(number_to_string(lit).unwrap(), want, "{lit}");
        }
        assert!(number_to_string("1e400").is_err());
    }

    #[test]
    fn nesting_is_limited_to_128() {
        let arrays = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        let objects = |n: usize| format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n));
        let mixed = |n: usize| format!("{}1{}", r#"[{"a":"#.repeat(n / 2), "}]".repeat(n / 2));
        for (deepest, too_deep) in [
            (arrays(128), arrays(129)),
            (objects(128), objects(129)),
            (mixed(128), mixed(130)),
        ] {
            assert_eq!(
                canonicalize(deepest.as_bytes()).unwrap(),
                deepest.as_bytes()
            );
            assert!(canonicalize(too_deep.as_bytes()).is_err());
        }
        // Siblings do not add up.
        let wide = format!("[{}]", vec![arrays(127); 3].join(","));
        assert_eq!(canonicalize(wide.as_bytes()).unwrap(), wide.as_bytes());
        // Unclosed input is refused at the limit too.
        assert!(canonicalize("[".repeat(100_000).as_bytes()).is_err());
    }

    #[test]
    fn the_rules_for_signed_json_do_not_apply_to_other_json() {
        let long = format!("[{}]", vec!["1"; 1000].join(","));
        for text in [r#"{"A":1,"a":{"b":-0.5}}"#, &long] {
            assert_eq!(canonicalize(text.as_bytes()).unwrap(), text.as_bytes());
            assert_eq!(to_string(&parse(text).unwrap()).unwrap(), text);
            assert!(SignedObject::parse(text.as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_duplicates_and_garbage() {
        assert!(canonicalize(br#"{"a":1,"a":2}"#).is_err());
        assert!(canonicalize(br#"{"a":1,}"#).is_err());
        assert!(canonicalize(b"[1] x").is_err());
        assert!(canonicalize(br#""\ud800""#).is_err());
    }
}
