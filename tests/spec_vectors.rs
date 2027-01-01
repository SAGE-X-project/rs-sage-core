//! Runs the sage-spec 1.0.0-draft.1 test vectors
//! (https://github.com/SAGE-X-project/sage-spec) against this crate. The
//! vectors directory is found through `SAGE_SPEC_VECTORS`, else
//! `.sage-spec/vectors` (CI checkout), else `../sage-spec/vectors` (sibling
//! checkout). Suites the crate does not implement yet are listed in `NOT_YET`
//! and reported, not failed.
//!
//! `tests/verifier_level_vectors` runs the 0.9.0-draft.1.1 vectors. A suite
//! that passes there is removed here.
// The sage-spec 1.0.0-draft.1 vectors are defined by the legacy APIs.
#![allow(deprecated)]

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
struct File {
    suite: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    input: serde_json::Value,
    output: serde_json::Value,
}

/// Suites and vectors this crate does not implement yet (F-03 steps 3-7).
const NOT_YET: &[&str] = &[];

fn vectors_dir() -> PathBuf {
    if let Ok(d) = std::env::var("SAGE_SPEC_VECTORS") {
        return PathBuf::from(d);
    }
    for c in [".sage-spec/vectors", "../sage-spec/vectors"] {
        let p = PathBuf::from(c);
        if p.join("jcs.json").exists() {
            return p;
        }
    }
    panic!("sage-spec vectors not found: set SAGE_SPEC_VECTORS or check out sage-spec next to this repository");
}

fn load(suite: &str) -> File {
    let path = vectors_dir().join(format!("{suite}.json"));
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let f: File = serde_json::from_slice(&data).unwrap();
    assert_eq!(f.suite, suite);
    f
}

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_else(|| panic!("missing string field {key}"))
}

fn seed_from_label(label: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.finalize().into()
}

fn hex_field(v: &serde_json::Value, key: &str) -> Vec<u8> {
    hex::decode(str_field(v, key)).unwrap_or_else(|e| panic!("{key}: {e}"))
}

fn session_seed_and_id(v: &serde_json::Value) -> (Vec<u8>, String) {
    use sage_crypto_core::session::{compute_session_id, derive_session_seed, SessionParams};
    let params = SessionParams {
        context_id: str_field(v, "context_id").to_string(),
        self_eph: hex_field(v, "eph_a"),
        peer_eph: hex_field(v, "eph_b"),
        label: str_field(v, "label").to_string(),
    };
    let seed = derive_session_seed(&hex_field(v, "shared_secret"), &params).unwrap();
    let sid = compute_session_id(&seed, &params.label).unwrap();
    (seed, sid)
}

fn session_config(v: &serde_json::Value) -> sage_crypto_core::session::SessionConfig {
    sage_crypto_core::session::SessionConfig {
        rekey_interval: v["rekey_interval"].as_u64().unwrap_or(0),
        max_messages: 0,
        ..Default::default()
    }
}

#[test]
fn session_suite() {
    use sage_crypto_core::session::{SecureSession, Session};
    let f = load("session");
    let mut failures: Vec<String> = Vec::new();
    for v in &f.vectors {
        let mut detail: Vec<String> = Vec::new();
        match v.name.as_str() {
            "seed-and-id" => {
                let (seed, sid) = session_seed_and_id(&v.input);
                if hex::encode(&seed) != str_field(&v.output, "seed") {
                    detail.push("seed".into());
                }
                if sid != str_field(&v.output, "session_id") {
                    detail.push(format!("session_id {sid}"));
                }
            }
            "encrypt-decrypt" => {
                let (seed, sid) = session_seed_and_id(&v.input);
                let s = SecureSession::new(sid, &seed, session_config(&v.input)).unwrap();
                let want = str_field(&v.input, "plaintext").as_bytes();
                for key in ["seq0", "seq256"] {
                    match s.decrypt(&hex_field(&v.output, key)) {
                        Ok(pt) if pt == want => {}
                        Ok(_) => detail.push(format!("{key}: plaintext mismatch")),
                        Err(e) => detail.push(format!("{key}: {e}")),
                    }
                }
                if s.decrypt(&hex_field(&v.output, "seq0")).is_ok() {
                    detail.push("replay of seq0 accepted".into());
                }
                // our own records must be readable by a fresh Go-shaped peer
                let peer =
                    SecureSession::new(s.get_id().to_string(), &seed, session_config(&v.input))
                        .unwrap();
                let own = s.encrypt(want).unwrap();
                if peer.decrypt(&own).unwrap_or_default() != want {
                    detail.push("own record".into());
                }
            }
            "directional-with-aad" => {
                let (seed, sid) = session_seed_and_id(&v.input);
                let resp =
                    SecureSession::with_role(sid, &seed, false, session_config(&v.input)).unwrap();
                let want = str_field(&v.input, "plaintext").as_bytes();
                match resp.decrypt_inbound(&hex_field(&v.output, "c2s")) {
                    Ok(pt) if pt == want => {}
                    Ok(_) => detail.push("c2s: plaintext mismatch".into()),
                    Err(e) => detail.push(format!("c2s: {e}")),
                }
                match resp.decrypt_with_aad(
                    &hex_field(&v.output, "with_aad"),
                    str_field(&v.output, "aad").as_bytes(),
                ) {
                    Ok(pt) if pt == want => {}
                    Ok(_) => detail.push("with_aad: plaintext mismatch".into()),
                    Err(e) => detail.push(format!("with_aad: {e}")),
                }
            }
            other => detail.push(format!("{other}: unknown vector")),
        }
        if detail.is_empty() {
            println!("pass session/{}", v.name);
        } else {
            failures.push(format!("{}: {}", v.name, detail.join(", ")));
        }
    }
    assert!(
        failures.is_empty(),
        "session vectors failed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn hpke_suite() {
    use sage_crypto_core::hpke::{
        combine_secrets, derive_traffic_keys, kem_open, make_ack_tag, DefaultInfoBuilder,
        InfoBuilder,
    };
    let f = load("hpke");
    let mut failures: Vec<String> = Vec::new();
    for v in &f.vectors {
        let mut detail: Vec<String> = Vec::new();
        match v.name.as_str() {
            "info-and-export-context" => {
                let info = DefaultInfoBuilder.build_info(
                    str_field(&v.input, "context_id"),
                    str_field(&v.input, "init_did"),
                    str_field(&v.input, "resp_did"),
                );
                let ectx =
                    DefaultInfoBuilder.build_export_context(str_field(&v.input, "context_id"));
                if info != str_field(&v.output, "info").as_bytes() {
                    detail.push("info".into());
                }
                if ectx != str_field(&v.output, "export_context").as_bytes() {
                    detail.push("export_context".into());
                }
                if hex::encode(sage_crypto_core::hpke::sha256_hash(&info))
                    != str_field(&v.output, "info_sha256")
                {
                    detail.push("info_sha256".into());
                }
            }
            "x25519-e2e-shared-secret" => {
                let a = seed_from_label(str_field(&v.input, "init_label"));
                let b = seed_from_label(str_field(&v.input, "resp_label"));
                let pa = x25519_dalek::x25519(a, x25519_dalek::X25519_BASEPOINT_BYTES);
                let pb = x25519_dalek::x25519(b, x25519_dalek::X25519_BASEPOINT_BYTES);
                if pa.to_vec() != hex_field(&v.output, "init_public") {
                    detail.push("init_public".into());
                }
                if pb.to_vec() != hex_field(&v.output, "resp_public") {
                    detail.push("resp_public".into());
                }
                if x25519_dalek::x25519(a, pb).to_vec() != hex_field(&v.output, "shared_secret") {
                    detail.push("shared_secret".into());
                }
            }
            "combine-secrets" => {
                let ectx =
                    DefaultInfoBuilder.build_export_context(str_field(&v.input, "context_id"));
                let seed = combine_secrets(
                    &hex_field(&v.input, "exporter_hpke"),
                    &hex_field(&v.input, "ss_e2e"),
                    &ectx,
                )
                .unwrap();
                if hex::encode(&*seed) != str_field(&v.output, "seed") {
                    detail.push("seed".into());
                }
            }
            "traffic-keys" => {
                let tk = derive_traffic_keys(&hex_field(&v.input, "seed")).unwrap();
                for (name, got) in [
                    ("c2s_key", tk.c2s_key.to_vec()),
                    ("c2s_iv", tk.c2s_iv.to_vec()),
                    ("s2c_key", tk.s2c_key.to_vec()),
                    ("s2c_iv", tk.s2c_iv.to_vec()),
                    ("channel_binding", tk.channel_binding.to_vec()),
                ] {
                    if got != hex_field(&v.output, name) {
                        detail.push(name.into());
                    }
                }
            }
            "ack-tag" => {
                let ctx = str_field(&v.input, "context_id");
                let info = DefaultInfoBuilder.build_info(
                    ctx,
                    str_field(&v.input, "init_did"),
                    str_field(&v.input, "resp_did"),
                );
                let ectx = DefaultInfoBuilder.build_export_context(ctx);
                let (enc, eph_c, eph_s) = (
                    hex_field(&v.input, "enc"),
                    hex_field(&v.input, "eph_c"),
                    hex_field(&v.input, "eph_s"),
                );
                let tag = make_ack_tag(
                    &hex_field(&v.input, "seed"),
                    ctx,
                    str_field(&v.input, "nonce"),
                    str_field(&v.input, "kid"),
                    &[
                        &info,
                        &ectx,
                        &enc,
                        &eph_c,
                        &eph_s,
                        str_field(&v.input, "init_did").as_bytes(),
                        str_field(&v.input, "resp_did").as_bytes(),
                    ],
                )
                .unwrap();
                if hex::encode(&tag) != str_field(&v.output, "ack_tag") {
                    detail.push("ack_tag".into());
                }
            }
            "hpke-export-roundtrip" => {
                let sk = seed_from_label(str_field(&v.input, "resp_label"));
                let ctx = str_field(&v.input, "context_id");
                let info = DefaultInfoBuilder.build_info(
                    ctx,
                    str_field(&v.input, "init_did"),
                    str_field(&v.input, "resp_did"),
                );
                let ectx = DefaultInfoBuilder.build_export_context(ctx);
                if x25519_dalek::x25519(sk, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec()
                    != hex_field(&v.output, "resp_public")
                {
                    detail.push("resp_public".into());
                }
                match kem_open(&sk, &hex_field(&v.output, "enc"), &info, &ectx) {
                    Ok(exp) if *exp == hex_field(&v.output, "exporter") => {}
                    Ok(_) => detail.push("exporter mismatch".into()),
                    Err(e) => detail.push(format!("kem_open: {e}")),
                }
            }
            other => detail.push(format!("{other}: unknown vector")),
        }
        if detail.is_empty() {
            println!("pass hpke/{}", v.name);
        } else {
            failures.push(format!("{}: {}", v.name, detail.join(", ")));
        }
    }
    assert!(
        failures.is_empty(),
        "hpke vectors failed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn did_suite() {
    use sage_crypto_core::crypto::{KeyPair, KeyType};
    use sage_crypto_core::did::{
        generate_did, generate_key_pop, parse_chain, parse_did, pop_challenge, verify_key_pop,
        A2AAgentCard, Chain,
    };
    let f = load("did");
    let mut failures: Vec<String> = Vec::new();
    for v in &f.vectors {
        let mut detail: Vec<String> = Vec::new();
        match v.name.as_str() {
            "parse" => {
                for entry in v.output["parsed"].as_array().unwrap() {
                    match parse_did(str_field(entry, "did")) {
                        Ok((chain, id)) => {
                            if chain.as_str() != str_field(entry, "chain")
                                || id != str_field(entry, "identifier")
                            {
                                detail.push(format!("{}: {chain}/{id}", str_field(entry, "did")));
                            }
                        }
                        Err(e) => detail.push(format!("{}: {e}", str_field(entry, "did"))),
                    }
                }
                for bad in v.output["rejected"].as_array().unwrap() {
                    if parse_did(bad.as_str().unwrap()).is_ok() {
                        detail.push(format!("accepted {bad}"));
                    }
                }
            }
            "chain-aliases" => {
                for (name, want) in v.output["chains"].as_object().unwrap() {
                    match parse_chain(name) {
                        Ok(c) if c.as_str() == want.as_str().unwrap() => {}
                        other => detail.push(format!("{name:?}: {other:?}")),
                    }
                }
                if generate_did(Chain::Ethereum, "0xabc") != str_field(&v.output, "generated") {
                    detail.push("generated".into());
                }
            }
            "pop-ed25519" | "pop-secp256k1" => {
                let (kt, label) = if v.name == "pop-ed25519" {
                    (KeyType::Ed25519, "seed_label")
                } else {
                    (KeyType::Secp256k1, "scalar_label")
                };
                let kp = KeyPair::from_private_key_bytes(
                    kt,
                    &seed_from_label(str_field(&v.input, label)),
                )
                .unwrap();
                let did = str_field(&v.input, "did");
                if kp.public_key_bytes() != hex_field(&v.output, "key_data") {
                    detail.push("key_data".into());
                }
                if pop_challenge(did, &kp.public_key_bytes()) != str_field(&v.output, "challenge") {
                    detail.push("challenge".into());
                }
                let proof = generate_key_pop(did, &kp).unwrap();
                if proof != hex_field(&v.output, "proof") {
                    detail.push(format!("proof {}", hex::encode(&proof)));
                }
                if let Err(e) = verify_key_pop(
                    did,
                    kt,
                    &hex_field(&v.output, "key_data"),
                    &hex_field(&v.output, "proof"),
                ) {
                    detail.push(format!("verify Go proof: {e}"));
                }
            }
            "a2a-card-proof-ed25519" => {
                match A2AAgentCard::from_json(str_field(&v.output, "card_json").as_bytes()) {
                    Ok(card) => {
                        if card.id != str_field(&v.input, "did") {
                            detail.push("id".into());
                        }
                        if let Err(e) = card.verify_proof() {
                            detail.push(format!("verify: {e}"));
                        }
                        // tampering must be detected
                        let mut t = card.clone();
                        t.name.push('x');
                        if t.verify_proof().is_ok() {
                            detail.push("tampered card verified".into());
                        }
                    }
                    Err(e) => detail.push(format!("parse: {e}")),
                }
            }
            other => detail.push(format!("{other}: unknown vector")),
        }
        if detail.is_empty() {
            println!("pass did/{}", v.name);
        } else {
            failures.push(format!("{}: {}", v.name, detail.join(", ")));
        }
    }
    assert!(
        failures.is_empty(),
        "did vectors failed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn unimplemented_suites_are_listed() {
    for suite in NOT_YET {
        let f = load(suite);
        println!(
            "skip {suite}: {} vectors not run yet (F-03)",
            f.vectors.len()
        );
    }
}
