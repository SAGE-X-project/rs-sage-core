//! The grammar and the canonical form of `did:sage` (sage-spec
//! `06-did-sage.md` §1, §2).
//!
//! ```
//! use sage_crypto_core::did::Did;
//! let did = Did::parse("did:sage:ETH:0xabc:7").unwrap();
//! assert_eq!(did.to_string(), "did:sage:ethereum:0xabc:7");
//! assert_eq!(did, Did::parse("did:sage:ethereum:0xabc:7").unwrap());
//! ```

use super::{parse_chain, Chain};
use crate::error::{Error, Result};

/// Longest DID, in bytes as sent.
const MAX_DID_BYTES: usize = 256;
/// Longest `keyid` (DID and fragment), in bytes as sent.
const MAX_KEY_REF_BYTES: usize = 289;

const METHOD: &str = "did:sage:";

/// A parsed `did:sage:<chain>:<identifier>`.
///
/// It holds the canonical form and is compared in it: the chain name may be
/// an alias or in another case, the identifier is exact. `to_string` gives
/// the canonical form. Byte strings that embed a DID, such as the proof of
/// possession challenge, use the text as sent instead.
///
/// The limit of 256 bytes is for the DID as sent. The canonical form of one with
/// an alias can have up to five bytes more; compare it and look it up, but do
/// not send it: [`Did::parse`] refuses it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Did {
    chain: Chain,
    identifier: String,
}

impl Did {
    /// Parse a DID of at most 256 bytes. The identifier is one or more
    /// segments of letters, digits, `-`, `.`, `_` and `~`, separated by `:`.
    /// A DID URL (`DID#fragment`) is not a DID.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_DID_BYTES {
            return Err(too_long());
        }
        Self::read(text)
    }

    /// Read the DID that a host gives, which can be the canonical form of any
    /// DID that [`Did::parse`] reads.
    #[cfg(any(feature = "ffi", feature = "wasm", test))]
    pub(crate) fn from_host(text: &str) -> Result<Self> {
        let did = Self::read(text)?;
        // Both aliases have three letters.
        let with_alias = METHOD.len() + "eth:".len() + did.identifier.len();
        let is_canonical = with_alias <= MAX_DID_BYTES && did.to_string() == text;
        if text.len() <= MAX_DID_BYTES || is_canonical {
            Ok(did)
        } else {
            Err(too_long())
        }
    }

    fn read(text: &str) -> Result<Self> {
        let (chain, identifier) = text
            .strip_prefix(METHOD)
            .and_then(|rest| rest.split_once(':'))
            .ok_or_else(|| {
                Error::InvalidInput("DID must be did:sage:<chain>:<identifier>".into())
            })?;
        // `parse_chain` trims whitespace, which a DID may not contain.
        if !chain.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(Error::InvalidInput("malformed DID chain".into()));
        }
        if !identifier.split(':').all(is_segment) {
            return Err(Error::InvalidInput("malformed DID identifier".into()));
        }
        Ok(Did {
            chain: parse_chain(chain)?,
            identifier: identifier.to_owned(),
        })
    }

    /// The chain.
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// Everything after `did:sage:<chain>:`, unchanged.
    pub fn identifier(&self) -> &str {
        &self.identifier
    }
}

fn too_long() -> Error {
    Error::InvalidInput("DID exceeds 256 bytes".into())
}

impl std::fmt::Display for Did {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{METHOD}{}:{}", self.chain, self.identifier)
    }
}

impl std::str::FromStr for Did {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Did::parse(text)
    }
}

fn is_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// A `keyid`: a DID, optionally followed by `#key-<n>` (sage-spec
/// `03-rfc9421.md` §2).
///
/// The fragment does not select a key, so two references to one signer are
/// compared by their [`KeyRef::did`].
#[derive(Debug, Clone)]
pub struct KeyRef {
    did: Did,
    fragment: Option<String>,
}

impl KeyRef {
    /// Parse a `keyid` of at most 289 bytes; `n` is a decimal integer without
    /// leading zeros.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_KEY_REF_BYTES {
            return Err(Error::InvalidInput("keyid exceeds 289 bytes".into()));
        }
        let (did, fragment) = match text.split_once('#') {
            Some((did, fragment)) => (did, Some(fragment)),
            None => (text, None),
        };
        if !fragment.is_none_or(is_key_fragment) {
            return Err(Error::InvalidInput("keyid fragment must be key-<n>".into()));
        }
        Ok(KeyRef {
            did: Did::parse(did)?,
            fragment: fragment.map(str::to_owned),
        })
    }

    /// The DID of the signer.
    pub fn did(&self) -> &Did {
        &self.did
    }

    /// `key-<n>`, when the `keyid` has it.
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }
}

fn is_key_fragment(fragment: &str) -> bool {
    let Some(number) = fragment.strip_prefix("key-") else {
        return false;
    };
    number.bytes().all(|b| b.is_ascii_digit())
        && (number == "0" || !(number.is_empty() || number.starts_with('0')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_did_has_a_chain_and_an_identifier() {
        for (text, chain, identifier, canonical) in [
            (
                "did:sage:ethereum:0xabc",
                Chain::Ethereum,
                "0xabc",
                "did:sage:ethereum:0xabc",
            ),
            (
                "did:sage:eth:0xAbC:42",
                Chain::Ethereum,
                "0xAbC:42",
                "did:sage:ethereum:0xAbC:42",
            ),
            (
                "did:sage:SOL:aZ9-._~",
                Chain::Solana,
                "aZ9-._~",
                "did:sage:solana:aZ9-._~",
            ),
        ] {
            let did = Did::parse(text).unwrap();
            assert_eq!((did.chain(), did.identifier()), (chain, identifier));
            assert_eq!(did.to_string(), canonical);
            assert_eq!(canonical.parse::<Did>().unwrap(), did);
        }
    }

    #[test]
    fn dids_compare_in_canonical_form() {
        let parse = |text| Did::parse(text).unwrap();
        let did = parse("did:sage:ethereum:0xabc");
        assert_eq!(did, parse("did:sage:Eth:0xabc"));
        assert_ne!(did, parse("did:sage:ethereum:0xABC"));
        assert_ne!(did, parse("did:sage:solana:0xabc"));
        assert_ne!(did, parse("did:sage:ethereum:0xabc:1"));
    }

    #[test]
    fn other_text_is_not_a_did() {
        for text in [
            "",
            "did:sage",
            "did:sage:",
            "did:sage:ethereum",
            "did:sage::0xabc",
            "did:sage:polkadot:abc",
            "did:sage: ethereum:0xabc",
            "did:sage:ethereum :0xabc",
            "DID:sage:ethereum:0xabc",
            "did:SAGE:ethereum:0xabc",
            "did:web:example.com:a",
            " did:sage:ethereum:0xabc",
            // segments
            "did:sage:ethereum:",
            "did:sage:ethereum::",
            "did:sage:ethereum:a::b",
            "did:sage:ethereum:a:",
            // characters
            "did:sage:ethereum:a%62",
            "did:sage:ethereum:a#key-1",
            "did:sage:ethereum:a?b",
            "did:sage:ethereum:a/b",
            "did:sage:ethereum:a|b",
            "did:sage:ethereum:a b",
            "did:sage:ethereum:a\n",
            "did:sage:ethereum:a\0",
            "did:sage:ethereum:é",
            "did:sage:ethereum:a+b",
        ] {
            assert!(Did::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_did_has_at_most_256_bytes_as_sent() {
        let sized = |chain: &str, size: usize| {
            let start = format!("did:sage:{chain}:");
            format!("{start}{}", "a".repeat(size - start.len()))
        };
        assert!(Did::parse(&sized("ethereum", 256)).is_ok());
        assert!(Did::parse(&sized("ethereum", 257)).is_err());
        // The canonical form of an alias may be longer. A host may give it.
        for (alias, chain, longest) in [("eth", "ethereum", 261), ("sol", "solana", 259)] {
            let did = Did::parse(&sized(alias, 256)).unwrap();
            assert_eq!(did.to_string(), sized(chain, longest));
            assert!(Did::parse(&did.to_string()).is_err());
            assert_eq!(Did::from_host(&did.to_string()).unwrap(), did);
            assert!(Did::from_host(&sized(chain, longest + 1)).is_err());
            assert!(Did::from_host(&sized(&chain.to_uppercase(), 257)).is_err());
            assert!(Did::from_host(&sized(alias, 256)).is_ok());
            assert!(Did::from_host(&sized(alias, 257)).is_err());
        }
        assert!(Did::from_host("key-1").is_err());
    }

    #[test]
    fn a_key_ref_is_a_did_with_an_optional_key_number() {
        let did = "did:sage:eth:0xabc";
        for (fragment, want) in [
            ("", None),
            ("#key-0", Some("key-0")),
            ("#key-1", Some("key-1")),
            ("#key-20", Some("key-20")),
        ] {
            let parsed = KeyRef::parse(&format!("{did}{fragment}")).unwrap();
            assert_eq!(parsed.did(), &Did::parse(did).unwrap());
            assert_eq!(parsed.fragment(), want);
        }
        for fragment in [
            "#",
            "#1",
            "#key",
            "#key-",
            "#key-01",
            "#key-00",
            "#key-+1",
            "#key-1a",
            "#key-1#key-1",
            "#KEY-1",
            "?key-1",
        ] {
            assert!(
                KeyRef::parse(&format!("{did}{fragment}")).is_err(),
                "{fragment}"
            );
        }
        assert!(KeyRef::parse("did:sage:ethereum:a/b#key-1").is_err());
        assert!(KeyRef::parse("#key-1").is_err());
    }

    #[test]
    fn a_key_ref_has_at_most_289_bytes() {
        let start = "did:sage:ethereum:";
        let did = format!("{start}{}", "a".repeat(MAX_DID_BYTES - start.len()));
        let sized = |size: usize| format!("{did}#key-{}", "1".repeat(size - did.len() - 5));
        assert!(KeyRef::parse(&sized(289)).is_ok());
        assert!(KeyRef::parse(&sized(290)).is_err());
        assert!(KeyRef::parse(&format!("{did}a#key-1")).is_err());
    }
}
