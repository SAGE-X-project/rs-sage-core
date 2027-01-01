//! WebAssembly bindings for browser and Node.js integration
//!
//! Every object holds memory of the module until its `free()` is called. No
//! function frees its arguments; the one that made an object frees it.

use crate::crypto::{KeyPair, KeyType, PublicKey, Signature};
use crate::crypto::{Signer, Verifier};
use crate::error::Error;
use crate::rejection::Rejection;
use arguments::{bytes, bytes_within, text};
use js_sys::{JsString, Uint8Array};
use wasm_bindgen::prelude::*;

mod arguments;
pub mod check;
pub mod formats;
pub mod http;
pub mod keypair;
pub mod signature;
pub mod spec;
pub mod utils;

pub use check::*;
pub use formats::*;
pub use http::*;
pub use keypair::*;
pub use signature::*;
pub use spec::*;
pub use utils::*;

/// Initialize the WASM module
#[wasm_bindgen(start)]
pub fn init() {
    // Set panic hook for better error messages in browser
    #[cfg(feature = "console_error_panic_hook")]
    console_error_panic_hook::set_once();
}

/// Get the version string
#[wasm_bindgen]
pub fn version() -> String {
    crate::VERSION.to_string()
}

/// Key type enum for WASM
#[wasm_bindgen]
#[derive(Debug, Clone, Copy)]
pub enum WasmKeyType {
    /// Ed25519 key type for EdDSA signatures
    Ed25519 = 0,
    /// Secp256k1 key type for ECDSA signatures
    Secp256k1 = 1,
    /// P-256 (secp256r1) key type for ECDSA signatures
    P256 = 2,
}

impl From<WasmKeyType> for KeyType {
    fn from(key_type: WasmKeyType) -> Self {
        match key_type {
            WasmKeyType::Ed25519 => KeyType::Ed25519,
            WasmKeyType::Secp256k1 => KeyType::Secp256k1,
            WasmKeyType::P256 => KeyType::P256,
        }
    }
}

impl From<KeyType> for WasmKeyType {
    fn from(key_type: KeyType) -> Self {
        match key_type {
            KeyType::Ed25519 => WasmKeyType::Ed25519,
            KeyType::Secp256k1 => WasmKeyType::Secp256k1,
            KeyType::P256 => WasmKeyType::P256,
        }
    }
}

/// Error type for WASM
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct WasmError {
    message: String,
    refused: Option<Rejection>,
}

#[wasm_bindgen]
impl WasmError {
    /// Get the error message
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// Why a check refused what a peer sent, for the local log, such as
    /// `stale`. Undefined for every other error.
    #[wasm_bindgen(getter)]
    pub fn reason(&self) -> Option<String> {
        self.refused
            .as_ref()
            .map(|refused| refused.reason().to_string())
    }

    /// The `reason` in words, for the local log.
    #[wasm_bindgen(getter)]
    pub fn detail(&self) -> Option<String> {
        self.refused.as_ref().map(|refused| refused.detail().into())
    }
}

impl WasmError {
    fn new(message: impl Into<String>) -> Self {
        WasmError {
            message: message.into(),
            refused: None,
        }
    }
}

impl From<Error> for WasmError {
    fn from(err: Error) -> Self {
        WasmError {
            message: err.to_string(),
            refused: match err {
                Error::Rejected(refused) => Some(refused),
                _ => None,
            },
        }
    }
}

impl From<Rejection> for WasmError {
    fn from(refused: Rejection) -> Self {
        Error::from(refused).into()
    }
}

/// A whole number that is not negative. A missing argument is `NaN` here.
pub(crate) fn whole(value: f64, what: &str) -> WasmResult<u64> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    if value.fract() == 0.0 && (0.0..=MAX_SAFE).contains(&value) {
        Ok(value as u64)
    } else {
        Err(WasmError::new(format!("{what} is not a whole number")))
    }
}

/// Result type for WASM
pub type WasmResult<T> = Result<T, WasmError>;
