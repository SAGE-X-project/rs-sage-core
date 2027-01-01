//! SAGE Crypto Core Library
//!
//! This library provides core cryptographic functionality for SAGE,
//! including Ed25519 and Secp256k1 signatures, key management,
//! and RFC 9421 HTTP Message Signatures support.
//!
//! # Status
//!
//! The modules [`crypto`], [`jcs`], [`rfc9421`] and [`did`] are being brought to
//! the Verifier level of SAGE 0.9.0-draft.1.1. Until the README states that
//! level, do not use this crate as the only check in front of a protected
//! resource.

#![warn(missing_docs)]
#![cfg_attr(not(feature = "ffi"), deny(unsafe_code))]

mod clock;
pub mod core;
pub mod crypto;
pub mod error;
pub mod execution010;
pub mod formats;
pub mod guard010;
pub mod jcs;
pub mod rfc9421;

pub mod did;
pub mod didsource010;
pub mod hpke;
pub mod registry010;
pub mod session;
pub mod validation;

#[cfg(feature = "ffi")]
pub mod ffi;

#[cfg(feature = "wasm")]
pub mod wasm;

// Re-export main types
pub use core::{
    Message, MessageBuilder, VerificationOptions, VerificationResult, VerificationService,
};
pub use crypto::{KeyPair, KeyType, PrivateKey, PublicKey, Signature};
pub use error::{Error, Result};
pub use formats::{KeyExporter, KeyFormat, KeyImporter};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    }
}
