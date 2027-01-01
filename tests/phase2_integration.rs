//! Phase 2 Integration Tests
//!
//! Tests the DID module with HTTP message signatures:
//! DID generation → registration → signing → resolution → verification

use http::Request;
use sage_crypto_core::crypto::{CryptoManager, MemoryKeyStorage};
use sage_crypto_core::did::{
    generate_did_from_pubkey, generate_key_pop, DIDDocument, DIDExt, DIDResolver, Did, KeyEntry,
    MemoryDIDResolver, Record, RecordResolver, ResolvedRecord, VerificationMethod,
    VerificationReference,
};
use sage_crypto_core::rfc9421::{Expect, HttpSigner, HttpVerifier, VerifierSettings};
use sage_crypto_core::{Clock, KeyPair, KeyType, Result, SystemClock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A request with a body, signed under `keyid = did`.
fn signed_request(keypair: &KeyPair, did: &str, body: &[u8]) -> Request<()> {
    let request = Request::builder()
        .method("POST")
        .uri("https://agent.example/message")
        .header("content-type", "application/json")
        .header("x-sage-did", did)
        .body(())
        .unwrap();
    HttpSigner::new(keypair.clone())
        .with_key_id(did)
        .sign_request(request, Some(body))
        .unwrap()
}

/// The record of an agent with one key, as the registry would give it, and the
/// time: an hour earlier when it is read for the first time.
struct Host {
    record: Record,
    started: AtomicBool,
}

impl RecordResolver for Host {
    fn resolve(&self, _: &Did) -> Result<ResolvedRecord> {
        let read_at = SystemClock.now()?.as_secs() as i64;
        Ok(ResolvedRecord {
            record: self.record.clone(),
            read_at,
        })
    }
}

impl Clock for Host {
    fn now(&self) -> Result<Duration> {
        let now = SystemClock.now()?;
        let started = self.started.swap(true, Ordering::SeqCst);
        Ok(now - Duration::from_secs(if started { 0 } else { 3600 }))
    }
}

/// Verifies the request as one of `did`, whose record lists `keypair`.
fn verifies(keypair: &KeyPair, did: &str, request: &Request<()>, body: &[u8]) -> bool {
    let key_type = match keypair.key_type() {
        KeyType::Secp256k1 => KeyEntry::SECP256K1,
        _ => KeyEntry::ED25519,
    };
    let host = Arc::new(Host {
        record: Record {
            did: did.into(),
            is_active: true,
            keys: vec![KeyEntry {
                key_type,
                key_data: keypair.public_key_bytes(),
                signature: generate_key_pop(did, keypair).unwrap(),
                ..KeyEntry::default()
            }],
            ..Record::default()
        },
        started: AtomicBool::new(false),
    });
    let settings = VerifierSettings {
        clock: host.clone(),
        ..VerifierSettings::default()
    };
    let expect = Expect::from_signer(Did::parse(did).unwrap());
    HttpVerifier::new(host, settings)
        .unwrap()
        .verify_request(request, body, &expect)
        .is_ok()
}

/// Test end-to-end flow with DID integration
#[test]
fn test_end_to_end_with_did() {
    for kind in [KeyType::Ed25519, KeyType::Secp256k1] {
        // 1. Generate keypair
        let storage = Arc::new(MemoryKeyStorage::new());
        let manager = CryptoManager::new(storage);
        let keypair = manager.generate_keypair(kind).unwrap();

        // 2. Generate DID from public key
        let did = generate_did_from_pubkey(keypair.public_key()).unwrap();
        assert!(did.as_str().starts_with("did:sage:"));

        // 3. Create DID Document with verification method
        let mut did_doc = DIDDocument::new(did.clone());
        let vm = VerificationMethod::from_public_key(&did, "key-1", keypair.public_key());
        let vm_id = vm.id.clone();
        did_doc.add_verification_method(vm);
        did_doc.add_authentication(VerificationReference::Reference(vm_id));

        // 4. Register DID Document in resolver
        let resolver = MemoryDIDResolver::new();
        resolver.register(did.clone(), did_doc).unwrap();

        // 5. Sign a request
        let body = b"Phase 2 integration test";
        let request = signed_request(&keypair, did.as_str(), body);

        // 6. Resolve DID Document
        let resolution_result = resolver.resolve(&did).unwrap();
        assert!(resolution_result.document.is_some());

        // 7. Verify the request
        assert!(verifies(&keypair, did.as_str(), &request, body));
    }
}

/// Test chain-based DID with verification
#[test]
fn test_chain_did_integration() {
    let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();

    // Generate chain-based DID
    let did = generate_did_from_pubkey(keypair.public_key()).unwrap();
    assert!(did.as_str().starts_with("did:sage:"));
    assert!(!did.identifier().is_empty());

    let mut did_doc = DIDDocument::new(did.clone());
    let vm = VerificationMethod::from_public_key(&did, "key-1", keypair.public_key());
    did_doc.add_verification_method(vm);

    let resolver = MemoryDIDResolver::new();
    resolver.register(did.clone(), did_doc.clone()).unwrap();

    // Verify document can be resolved
    let resolution = resolver.resolve(&did).unwrap();
    assert!(resolution.document.is_some());
    assert_eq!(resolution.document.unwrap().id, did.to_string());
}

/// Test signature verification failure with wrong key
#[test]
fn test_verification_failure_wrong_key() {
    let keypair1 = KeyPair::generate(KeyType::Ed25519).unwrap();
    let keypair2 = KeyPair::generate(KeyType::Ed25519).unwrap();
    let did = generate_did_from_pubkey(keypair1.public_key()).unwrap();

    let request = signed_request(&keypair1, did.as_str(), b"Test message");

    assert!(verifies(&keypair1, did.as_str(), &request, b"Test message"));
    assert!(!verifies(
        &keypair2,
        did.as_str(),
        &request,
        b"Test message"
    ));
}

/// Test DID Document serialization and deserialization
#[test]
fn test_did_document_json_roundtrip() {
    let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
    let did = generate_did_from_pubkey(keypair.public_key()).unwrap();

    let mut did_doc = DIDDocument::new(did.clone());
    let vm = VerificationMethod::from_public_key(&did, "key-1", keypair.public_key());
    did_doc.add_verification_method(vm);
    did_doc.add_authentication(VerificationReference::Reference(format!("{did}#key-1")));

    // Serialize to JSON
    let json = serde_json::to_string_pretty(&did_doc).unwrap();
    assert!(json.contains("\"id\""));
    assert!(json.contains("\"verificationMethod\""));
    assert!(json.contains("\"authentication\""));

    // Deserialize back
    let deserialized: DIDDocument = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.id, did_doc.id);
    assert_eq!(
        deserialized.verification_method.len(),
        did_doc.verification_method.len()
    );
    assert_eq!(
        deserialized.authentication.len(),
        did_doc.authentication.len()
    );
}

/// Test multiple agents with different DIDs
#[test]
fn test_multiple_agents_different_dids() {
    let storage = Arc::new(MemoryKeyStorage::new());
    let manager = CryptoManager::new(storage);
    let resolver = MemoryDIDResolver::new();

    // Create 3 different agents
    for i in 0..3 {
        let keypair = manager.generate_keypair(KeyType::Ed25519).unwrap();
        let did = generate_did_from_pubkey(keypair.public_key()).unwrap();

        let mut did_doc = DIDDocument::new(did.clone());
        let vm = VerificationMethod::from_public_key(&did, "key-1", keypair.public_key());
        did_doc.add_verification_method(vm);

        resolver.register(did.clone(), did_doc).unwrap();

        // Each agent signs a request, which verifies under its own DID
        let body = format!("Message from agent {i}").into_bytes();
        let request = signed_request(&keypair, did.as_str(), &body);
        assert!(verifies(&keypair, did.as_str(), &request, &body));
    }

    // Verify all DIDs are registered
    assert_eq!(resolver.len(), 3);
}

/// Test DID resolution failure
#[test]
fn test_did_resolution_not_found() {
    let keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
    let did = generate_did_from_pubkey(keypair.public_key()).unwrap();

    let resolver = MemoryDIDResolver::new();

    // Try to resolve non-existent DID
    let result = resolver.resolve(&did).unwrap();
    assert!(result.document.is_none());

    // Check metadata contains error
    let metadata = result.metadata.unwrap();
    let error = metadata.get("error").and_then(|v| v.as_str());
    assert!(error.is_some());
    assert!(error.unwrap().contains("not found"));
}

/// Test verification method type correctness
#[test]
fn test_verification_method_types() {
    // Ed25519
    let ed_keypair = KeyPair::generate(KeyType::Ed25519).unwrap();
    let ed_did = generate_did_from_pubkey(ed_keypair.public_key()).unwrap();
    let ed_vm = VerificationMethod::from_public_key(&ed_did, "key-1", ed_keypair.public_key());
    assert_eq!(ed_vm.method_type, "Ed25519VerificationKey2020");

    // Secp256k1
    let secp_keypair = KeyPair::generate(KeyType::Secp256k1).unwrap();
    let secp_did = generate_did_from_pubkey(secp_keypair.public_key()).unwrap();
    let secp_vm =
        VerificationMethod::from_public_key(&secp_did, "key-1", secp_keypair.public_key());
    assert_eq!(secp_vm.method_type, "EcdsaSecp256k1VerificationKey2019");
}
