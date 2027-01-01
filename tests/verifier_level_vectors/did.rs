//! The suite `did`, with the card vectors.

use crate::http_signatures::receiver;
use crate::input::{bytes, key_pair, list, text, time, unusable, Unusable};
use crate::{differ, note, refused, reproduced, Outcome, Vector, Verdict};
use http::Request;
use sage_crypto_core::crypto::KeyType;
use sage_crypto_core::did::{self, A2AAgentCard, CardMetadata};
use sage_crypto_core::rfc9421::{HttpSigner, VerifyOptions};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn did(v: &Vector) -> Result<Outcome, Unusable> {
    match v.name.as_str() {
        "parse" => did_parse(v),
        "chain-aliases" => did_chains(v),
        "canonical-compare" => did_compare(v),
        "pop-ed25519" | "pop-secp256k1" => did_proof(v),
        "a2a-card-proof-ed25519" => Ok(reproduced(
            card(text(&v.output, "card_json")?)
                .err()
                .into_iter()
                .collect(),
        )),
        "a2a-card-proof-secp256k1" => did_card_signed(v),
        // Refused when the proof of possession is verified (06 §4).
        "pop-wrong-did" | "pop-wrong-key" | "pop-secp256k1-high-s" | "pop-signed-raw-challenge" => {
            record_proofs(&v.input["record"]).map(refused)
        }
        // Refused when the card is compared with the resolved record (07 §3).
        "card-key-not-registered" | "card-agent-inactive" | "card-endpoint-differs" => Err(
            unusable("record: no public function takes a registry record"),
        ),
        _ if v.input.get("did").is_some() && v.is_reject() => {
            let parsed = did::parse_did(text(&v.input, "did")?);
            Ok(refused(parsed.map(|_| ()).map_err(|e| e.to_string())))
        }
        _ if v.input.get("card_json").is_some() && v.is_reject() => {
            Ok(refused(card(text(&v.input, "card_json")?)))
        }
        _ if v.input.get("record").is_some() => Err(unusable(
            "record: no public function takes a registry record",
        )),
        _ => Err(unusable("unknown vector")),
    }
}

/// The check of a received card: parse it and verify its proof.
fn card(json: &str) -> Verdict {
    let card = A2AAgentCard::from_json(json.as_bytes()).map_err(|e| e.to_string())?;
    card.verify_proof().map_err(|e| e.to_string())
}

/// The proofs of the signing keys of a record; accepted if one verifies.
fn record_proofs(record: &Value) -> Result<Verdict, Unusable> {
    let did = text(record, "did")?;
    let mut reasons = Vec::new();
    for entry in list(record, "keys")? {
        let kind = match time(entry, "type")? {
            0 => KeyType::Secp256k1,
            1 => KeyType::Ed25519,
            _ => continue,
        };
        let (key, proof) = (bytes(entry, "key_data")?, bytes(entry, "signature")?);
        match did::verify_key_pop(did, kind, &key, &proof) {
            Ok(()) => return Ok(Ok(())),
            Err(e) => reasons.push(e.to_string()),
        }
    }
    Ok(Err(reasons.join("; ")))
}

fn did_parse(v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    for entry in list(&v.output, "parsed")? {
        let input = text(entry, "did")?;
        match did::parse_did(input) {
            Ok((chain, identifier)) => {
                differ(&mut out, input, chain.as_str(), text(entry, "chain")?);
                differ(&mut out, input, &identifier, text(entry, "identifier")?);
            }
            Err(e) => out.push(format!("{input}: {e}")),
        }
    }
    for input in list(&v.output, "rejected")? {
        if did::parse_did(input.as_str().unwrap_or_default()).is_ok() {
            out.push(format!("accepted {input}"));
        }
    }
    Ok(reproduced(out))
}

fn did_chains(v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    let chains = v.output["chains"]
        .as_object()
        .ok_or_else(|| unusable("no member chains"))?;
    for (name, want) in chains {
        let got = did::parse_chain(name)
            .map(|c| c.as_str())
            .unwrap_or("error");
        differ(&mut out, name, got, want.as_str().unwrap_or_default());
    }
    let made = did::generate_did(did::Chain::Ethereum, "0xabc");
    differ(&mut out, "generated", &made, text(&v.output, "generated")?);
    Ok(reproduced(out))
}

/// The canonical forms, and the comparison of `ExpectedDID` with `keyid`.
fn did_compare(v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    let (a, b) = (text(&v.input, "a")?, text(&v.input, "b")?);
    for (input, member) in [(a, "canonical_a"), (b, "canonical_b")] {
        let canonical = did::parse_did(input)
            .map(|(chain, identifier)| did::generate_did(chain, &identifier))
            .unwrap_or_default();
        differ(&mut out, member, &canonical, text(&v.output, member)?);
    }
    let key = key_pair("sage-spec/vectors/ed25519/agent-a")?;
    let message = Request::builder()
        .method("POST")
        .uri("https://agent-b.example/mcp")
        .body(())
        .map_err(|e| unusable(e.to_string()))?;
    let signed = HttpSigner::new(key.clone())
        .with_key_id(b)
        .sign_request(message, None)
        .map_err(|e| unusable(e.to_string()))?;
    let options = VerifyOptions::strict_request().expected_did(a);
    let verdict = receiver(&key).verify_request_with(&signed, None, &options);
    note(&mut out, "comparison of the expected DID", verdict);
    Ok(reproduced(out))
}

fn did_proof(v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    let label = text(&v.input, "seed_label").or_else(|_| text(&v.input, "scalar_label"))?;
    let key = key_pair(label)?;
    let did = text(&v.input, "did")?;
    let key_data = key.public_key_bytes();
    differ(
        &mut out,
        "key_data",
        &hex::encode(&key_data),
        text(&v.output, "key_data")?,
    );
    let challenge = did::pop_challenge(did, &key_data);
    differ(
        &mut out,
        "challenge",
        &challenge,
        text(&v.output, "challenge")?,
    );
    let made = did::generate_key_pop(did, &key).map_err(|e| unusable(e.to_string()))?;
    differ(
        &mut out,
        "proof",
        &hex::encode(made),
        text(&v.output, "proof")?,
    );
    let verdict = did::verify_key_pop(
        did,
        key.key_type(),
        &bytes(&v.output, "key_data")?,
        &bytes(&v.output, "proof")?,
    );
    note(&mut out, "verify", verdict);
    Ok(reproduced(out))
}

/// The card of an agent without capabilities in its record (07 §1), signed.
/// The description is not in the input; it is read from the published card.
fn did_card_signed(v: &Vector) -> Result<Outcome, Unusable> {
    let mut out = Vec::new();
    let want = text(&v.output, "card_json")?;
    let want_card: Value = serde_json::from_str(want).map_err(|e| unusable(e.to_string()))?;
    let key = key_pair(text(&v.input, "scalar_label")?)?;
    let kem: [u8; 32] = Sha256::digest(text(&v.input, "kem_label")?.as_bytes()).into();
    let kem = x25519_dalek::x25519(kem, x25519_dalek::X25519_BASEPOINT_BYTES);
    let mut made = A2AAgentCard::from_metadata(&CardMetadata {
        did: text(&v.input, "did")?.into(),
        name: text(&v.input, "name")?.into(),
        description: text(&want_card, "description")?.into(),
        endpoint: text(&v.input, "endpoint")?.into(),
        keys: vec![
            (Some(KeyType::Secp256k1), key.public_key_bytes()),
            (None, kem.to_vec()),
        ],
        capabilities: Vec::new(),
        created: text(&v.input, "created")?.into(),
        updated: text(&v.input, "created")?.into(),
    });
    made.sign(&key, 1).map_err(|e| unusable(e.to_string()))?;
    let input = made
        .canonical_bytes()
        .map_err(|e| unusable(e.to_string()))?;
    let input = String::from_utf8_lossy(&input).into_owned();
    differ(
        &mut out,
        "signing_input",
        &input,
        text(&v.output, "signing_input")?,
    );
    if let Some(proof) = &mut made.proof {
        proof.created = text(&v.input, "proof_created")?.into();
    }
    let json = made.to_json().map_err(|e| unusable(e.to_string()))?;
    let json = sage_crypto_core::jcs::canonicalize(&json).map_err(|e| unusable(e.to_string()))?;
    differ(&mut out, "card_json", &String::from_utf8_lossy(&json), want);
    note(&mut out, "verify", card(want));
    Ok(reproduced(out))
}
