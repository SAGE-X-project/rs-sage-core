//! The suite `did`, with the card vectors.

use crate::{bytes, c, complete, expect, key, record_of, text};
use sage_crypto_core::ffi::SageKeyType;
use serde_json::{json, Value};

pub fn check(v: &Value) -> Result<(), String> {
    let (input, output) = (&v["input"], &v["output"]);
    match text(v, "name") {
        "parse" => parse(output),
        "chain-aliases" => chains(output),
        "canonical-compare" => {
            for (did, canonical) in [("a", "canonical_a"), ("b", "canonical_b")] {
                let got = c::canonical_did(text(input, did));
                same(got.as_deref(), Some(text(output, canonical)))?;
            }
            Ok(())
        }
        "pop-ed25519" | "pop-secp256k1" => proof(input, output),
        "a2a-card-proof-ed25519" | "a2a-card-proof-secp256k1" => card(v),
        _ if input.get("card_json").is_some() => {
            let record = complete(&input["record"]);
            let now = input["verify_at"].as_i64().unwrap();
            expect(v, c::check_card(text(input, "card_json"), &record, now))
        }
        _ if input.get("record").is_some() => record(v),
        _ => match c::canonical_did(text(input, "did")) {
            None => Ok(()),
            Some(_) => Err("accepted".into()),
        },
    }
}

fn same<T: PartialEq + std::fmt::Debug>(got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("got {got:?}, want {want:?}"))
    }
}

fn parse(output: &Value) -> Result<(), String> {
    for entry in output["parsed"].as_array().unwrap() {
        let (chain, identifier) = (text(entry, "chain"), text(entry, "identifier"));
        let got = c::canonical_did(text(entry, "did"));
        same(got, Some(format!("did:sage:{chain}:{identifier}")))?;
    }
    for did in output["rejected"].as_array().unwrap() {
        same(c::canonical_did(did.as_str().unwrap()), None)?;
    }
    Ok(())
}

fn chains(output: &Value) -> Result<(), String> {
    for (name, chain) in output["chains"].as_object().unwrap() {
        // C has no function for a name alone, and a DID has no spaces.
        let got = c::canonical_did(&format!("did:sage:{}:0xabc", name.trim()));
        same(
            got,
            Some(format!("did:sage:{}:0xabc", chain.as_str().unwrap())),
        )?;
    }
    let made = c::canonical_did("did:sage:eth:0xabc");
    same(made.as_deref(), Some(text(output, "generated")))
}

/// The challenge is not given out; the proof over it is the published one.
fn proof(input: &Value, output: &Value) -> Result<(), String> {
    let label = input.get("seed_label").or(input.get("scalar_label"));
    let (key, did) = (key(label.unwrap().as_str().unwrap()), text(input, "did"));
    let (key_data, proof) = (bytes(output, "key_data"), bytes(output, "proof"));
    same(key.public_key_bytes(), key_data.clone())?;
    same(c::prove(did, &key), proof.clone())?;
    same(c::proves(did, &key, &key_data, &proof), true)
}

fn record(v: &Value) -> Result<(), String> {
    let keys = c::evaluate(&complete(&v["input"]["record"]), 1);
    if let Ok(keys) = &keys {
        let kind = match keys.signing_key_type {
            SageKeyType::Secp256k1 => 0,
            _ => 1,
        };
        if v["mode"] != "reject" {
            same(Some(kind), v["output"]["signing_key_type"].as_i64())?;
            let got = hex::encode(&keys.signing_key[..keys.signing_key_len]);
            same(got.as_str(), text(&v["output"], "signing_key"))?;
        }
    }
    expect(v, keys.map(|_| ()))
}

/// The published cards, with a record that lists their keys. C does not make
/// cards, so the signature is made over the canonical card.
fn card(v: &Value) -> Result<(), String> {
    let (input, json) = (&v["input"], text(&v["output"], "card_json"));
    let label = input.get("seed_label").or(input.get("scalar_label"));
    let key = key(label.unwrap().as_str().unwrap());
    let card: Value = serde_json::from_str(json).unwrap();
    let mut record = record_of(text(input, "did"), &key);
    record["endpoint"] = input["endpoint"].clone();
    record["keys"].as_array_mut().unwrap().push(json!({
        "type": 2, "key_data": card["publicKey"][1]["publicKeyHex"], "signature": "",
        "verified": false, "created_at": 0,
    }));
    let now = 1_788_609_600; // 2026-09-05T12:00:00Z
    let signed = c::canonical_without(json, "proof");
    if let Some(want) = v["output"].get("signing_input") {
        same(signed.as_str(), want.as_str().unwrap())?;
        let signature = bs58::encode(c::sign(&key, &signed)).into_string();
        same(signature.as_str(), text(&card["proof"], "proofValue"))?;
    }
    expect(v, c::check_card(json, &record, now))
}
