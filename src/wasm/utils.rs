//! WASM utility functions

use super::*;
use sha2::{Digest, Sha256};

/// Generate random bytes
#[wasm_bindgen(js_name = generateRandomBytes)]
pub fn generate_random_bytes(length: usize) -> Vec<u8> {
    use rand::Rng;
    let mut rng = rand::rng();
    let mut bytes = vec![0u8; length];
    rng.fill_bytes(&mut bytes);
    bytes
}

/// Generate a random hex string
#[wasm_bindgen(js_name = generateRandomHex)]
pub fn generate_random_hex(length: usize) -> String {
    hex::encode(generate_random_bytes(length))
}

/// Convert hex string to bytes
#[wasm_bindgen(js_name = hexToBytes)]
pub fn hex_to_bytes(hex: &str) -> WasmResult<Vec<u8>> {
    hex::decode(hex).map_err(|e| WasmError::new(format!("Invalid hex: {e}")))
}

/// Convert bytes to hex string
#[wasm_bindgen(js_name = bytesToHex)]
pub fn bytes_to_hex(bytes: &Uint8Array) -> WasmResult<String> {
    Ok(hex::encode(super::bytes(bytes, "bytes")?))
}

/// Hash data with SHA256
#[wasm_bindgen(js_name = sha256)]
pub fn sha256(data: &Uint8Array) -> WasmResult<Vec<u8>> {
    Ok(Sha256::digest(bytes(data, "data")?).to_vec())
}

/// Hash string with SHA256
#[wasm_bindgen(js_name = sha256String)]
pub fn sha256_string(data: &JsString) -> WasmResult<String> {
    Ok(hex::encode(Sha256::digest(text(data, "data")?)))
}
