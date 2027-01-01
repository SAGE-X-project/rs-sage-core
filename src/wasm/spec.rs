//! WASM bindings for JCS, `did:sage`, proofs of possession and session records.
// Stable WASM surface keeps the legacy functions; deprecated items are used on purpose.
#![allow(deprecated)]

use super::*;
use crate::bindings;
use crate::jcs::SignedObject;
use crate::session::{SecureSession, Session, SessionConfig};

/// Canonicalise JSON (RFC 8785).
#[wasm_bindgen(js_name = jcsCanonicalize)]
pub fn jcs_canonicalize(json: &JsString) -> WasmResult<String> {
    canonical(&text(json, "the JSON")?)
}

fn canonical(json: &str) -> WasmResult<String> {
    utf8(crate::jcs::canonicalize(json.as_bytes())?)
}

fn utf8(text: Vec<u8>) -> WasmResult<String> {
    String::from_utf8(text).map_err(|e| WasmError::new(e.to_string()))
}

/// The canonical text of received signed JSON without its top-level member
/// `signatureMember`, which holds the signature and must be present: the text
/// that the signature is over.
///
/// `json` has the bytes as they were received, such as
/// `new Uint8Array(await response.arrayBuffer())`. Do not use `text()`, which
/// drops a byte order mark and replaces what is not UTF-8.
///
/// It reads the JSON by the rules for signed JSON (sage-spec 02 §2): at most 64
/// KiB, 16 levels and 256 members or elements, no numbers, and no two names
/// that differ only in case. Other JSON throws an error with a `reason`. Agent
/// cards have `verifyAgentCard`.
#[wasm_bindgen(js_name = jcsCanonicalizeSigned)]
pub fn jcs_canonicalize_signed(json: &Uint8Array, signature_member: &str) -> WasmResult<String> {
    let json = bytes_within(json, "the JSON", SignedObject::check_length)??;
    utf8(bindings::signed_bytes(&json, signature_member)?)
}

/// Parse `did:sage:<chain>:<identifier>`; returns `{"chain":…,"identifier":…}` as
/// JSON. Other text throws an error with the `reason` `identifier`.
#[wasm_bindgen(js_name = parseDid)]
pub fn parse_did(did: &str) -> WasmResult<String> {
    let did = bindings::received_did(did.as_bytes())?;
    Ok(format!(
        "{{\"chain\":\"{}\",\"identifier\":{}}}",
        did.chain().as_str(),
        serde_json::Value::from(did.identifier())
    ))
}

/// Build `did:sage:<chain>:<identifier>` (`chain` accepts aliases).
#[wasm_bindgen(js_name = generateDid)]
pub fn generate_did(chain: &str, identifier: &str) -> WasmResult<String> {
    Ok(crate::did::generate_did(
        crate::did::parse_chain(chain)?,
        identifier,
    ))
}

/// Key proof of possession of `keypair` for `did`.
#[wasm_bindgen(js_name = generateKeyPop)]
pub fn generate_key_pop(did: &str, keypair: &WasmKeyPair) -> WasmResult<Vec<u8>> {
    crate::did::generate_key_pop(did, &keypair.inner).map_err(Into::into)
}

/// Verify a key proof of possession. `did` and `keyData` are exactly as stored. A
/// proof that is not valid, for whatever cause, throws an error with the `reason`
/// `key_not_eligible`.
#[wasm_bindgen(js_name = verifyKeyPop)]
pub fn verify_key_pop(
    did: &str,
    key_type: WasmKeyType,
    key_data: &Uint8Array,
    proof: &Uint8Array,
) -> WasmResult<()> {
    let (key, proof) = (bytes(key_data, "the key")?, bytes(proof, "the proof")?);
    bindings::check_key_pop(did.as_bytes(), key_type.into(), &key, &proof)?;
    Ok(())
}

/// Session id for a seed and label.
#[wasm_bindgen(js_name = sessionIdFromSeed)]
pub fn session_id_from_seed(seed: &Uint8Array, label: &str) -> WasmResult<String> {
    crate::session::compute_session_id(&bytes(seed, "the seed")?, label).map_err(Into::into)
}

/// A session over the sage-spec record format.
#[wasm_bindgen]
pub struct WasmSession {
    inner: SecureSession,
}

#[wasm_bindgen]
impl WasmSession {
    /// Create a session. `role` is 1 for the initiator, 0 for the responder
    /// and -1 for a session without a role; `rekeyInterval` 0 disables rotation.
    #[wasm_bindgen(constructor)]
    pub fn new(
        session_id: &str,
        seed: &Uint8Array,
        role: f64,
        rekey_interval: u64,
    ) -> WasmResult<WasmSession> {
        Self::from_seed(session_id, &bytes(seed, "the seed")?, role, rekey_interval)
    }

    /// Encrypt a record (outbound for role sessions); `aad` may be empty.
    pub fn encrypt(&self, plaintext: &Uint8Array, aad: &Uint8Array) -> WasmResult<Vec<u8>> {
        self.seal(&bytes(plaintext, "the plaintext")?, &bytes(aad, "aad")?)
    }

    /// Decrypt a record (inbound for role sessions); `aad` may be empty. A record
    /// that does not open throws an error with a `reason`.
    pub fn decrypt(&self, record: &Uint8Array, aad: &Uint8Array) -> WasmResult<Vec<u8>> {
        self.open(&bytes(record, "the record")?, &bytes(aad, "aad")?)
    }

    /// Records sent plus received.
    #[wasm_bindgen(getter, js_name = messageCount)]
    pub fn message_count(&self) -> usize {
        self.inner.get_message_count()
    }

    /// Session id
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.inner.get_id().to_string()
    }
}

impl WasmSession {
    fn from_seed(
        session_id: &str,
        seed: &[u8],
        role: f64,
        rekey_interval: u64,
    ) -> WasmResult<WasmSession> {
        let config = SessionConfig {
            rekey_interval,
            max_messages: 0,
            ..Default::default()
        };
        let inner = match role {
            1.0 => SecureSession::with_role(session_id.to_string(), seed, true, config)?,
            0.0 => SecureSession::with_role(session_id.to_string(), seed, false, config)?,
            -1.0 => SecureSession::new(session_id.to_string(), seed, config)?,
            // Also a missing one, which is not a number here.
            _ => return Err(WasmError::new("role is not 1, 0 or -1")),
        };
        Ok(WasmSession { inner })
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> WasmResult<Vec<u8>> {
        let sealed = if self.inner.is_initiator().is_some() {
            self.inner.encrypt_with_aad_outbound(plaintext, aad)
        } else {
            self.inner.encrypt_with_aad(plaintext, aad)
        };
        Ok(sealed?)
    }

    fn open(&self, record: &[u8], aad: &[u8]) -> WasmResult<Vec<u8>> {
        let opened = if self.inner.is_initiator().is_some() {
            self.inner.decrypt_with_aad_inbound(record, aad)
        } else {
            self.inner.decrypt_with_aad(record, aad)
        };
        Ok(opened.map_err(bindings::unopened)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_and_did_helpers() {
        assert_eq!(
            canonical(r#"{"b":1,"a":[2, 1.0]}"#).unwrap(),
            r#"{"a":[2,1],"b":1}"#
        );
        assert!(canonical("{").is_err());
        let did = generate_did("eth", "0xabc").unwrap();
        assert_eq!(did, "did:sage:ethereum:0xabc");
        assert_eq!(
            parse_did(&did).unwrap(),
            r#"{"chain":"ethereum","identifier":"0xabc"}"#
        );
        assert!(parse_did("did:web:x").is_err());
    }

    #[test]
    fn pop_round_trip() {
        let kp = WasmKeyPair::generate_secp256k1().unwrap();
        let did = "did:sage:ethereum:0x1";
        let proof = generate_key_pop(did, &kp).unwrap();
        let pk = kp.get_public_key();
        let verify = |did: &str| {
            bindings::check_key_pop(did.as_bytes(), KeyType::Secp256k1, &pk.to_bytes(), &proof)
        };
        verify(did).unwrap();
        assert!(verify("did:sage:ethereum:0x2").is_err());
    }

    #[test]
    fn a_session_has_a_role_that_is_known() {
        for (role, known) in [
            (1.0, true),
            (0.0, true),
            (-1.0, true),
            (2.0, false),
            (-2.0, false),
            (0.5, false),
            (f64::NAN, false),
        ] {
            let session = WasmSession::from_seed("sid", &[7; 32], role, 0);
            assert_eq!(session.is_ok(), known, "{role}");
        }
    }

    #[test]
    fn session_round_trip_between_roles() {
        let seed = [7u8; 32];
        let id = crate::session::compute_session_id(&seed, "sage/hpke+e2e v1").unwrap();
        let client = WasmSession::from_seed(&id, &seed, 1.0, 0).unwrap();
        let server = WasmSession::from_seed(&id, &seed, 0.0, 0).unwrap();
        let rec = client.seal(b"hi", b"aad").unwrap();
        assert_eq!(server.open(&rec, b"aad").unwrap(), b"hi");
        assert!(server.open(&rec, b"other").is_err());
        assert_eq!(client.message_count(), 1);
        assert_eq!(client.id(), id);
        let plain = WasmSession::from_seed(&id, &seed, -1.0, 0).unwrap();
        let rec = plain.seal(b"x", &[]).unwrap();
        assert_eq!(plain.open(&rec, &[]).unwrap(), b"x");
    }
}
