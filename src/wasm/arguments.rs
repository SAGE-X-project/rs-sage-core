//! The arguments of the exported functions. JavaScript can pass a value of any
//! type, whatever the type declarations say; one of another type is a fault of
//! the host and throws an error without a `reason`.

use super::*;
use js_sys::{ArrayBuffer, JsString, Reflect, Symbol, Uint8Array};
use wasm_bindgen::JsValue;

/// The bytes of a `Uint8Array`, which a Node `Buffer` is as well.
pub(super) fn bytes(value: &Uint8Array, what: &str) -> WasmResult<Vec<u8>> {
    is_bytes(value, what)?;
    Ok(value.to_vec())
}

/// The bytes of a `Uint8Array` when `check` accepts how many there are. Else
/// nothing is copied.
pub(super) fn bytes_within(
    value: &Uint8Array,
    what: &str,
    check: fn(usize) -> Result<(), Rejection>,
) -> WasmResult<Result<Vec<u8>, Rejection>> {
    is_bytes(value, what)?;
    Ok(check(value.length() as usize).map(|()| value.to_vec()))
}

fn is_bytes(value: &JsValue, what: &str) -> WasmResult<()> {
    // `instanceof` is false for an array of another realm, such as a frame.
    let is_bytes = ArrayBuffer::is_view(value)
        && Reflect::get(value, &Symbol::to_string_tag())
            .is_ok_and(|tag| tag.as_string().as_deref() == Some("Uint8Array"));
    if is_bytes {
        Ok(())
    } else {
        Err(WasmError::new(format!("{what} is not a Uint8Array")))
    }
}

/// The text of a string without lone surrogates, which have no UTF-8.
pub(super) fn text(value: &JsString, what: &str) -> WasmResult<String> {
    let text = value
        .is_string()
        .then(|| String::from(value))
        // A lone surrogate becomes this character.
        .filter(|text| !text.contains(char::REPLACEMENT_CHARACTER) || value.is_valid_utf16());
    text.ok_or_else(|| WasmError::new(format!("{what} is not a string of Unicode characters")))
}
