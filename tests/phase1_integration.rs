//! Phase 1 Integration Tests
//!
//! Tests the key lifecycle: CryptoManager with the KeyStorage backends
//! (Memory and File), and signing with a key that was stored and loaded.

use sage_crypto_core::crypto::{CryptoManager, FileKeyStorage, MemoryKeyStorage, Signer, Verifier};
use sage_crypto_core::KeyType;
use std::sync::Arc;
use tempfile::TempDir;

/// Test KeyStorage persistence with FileKeyStorage
#[test]
fn test_file_key_storage_integration() {
    let temp_dir = TempDir::new().unwrap();
    let key_id = "test-persistent-key";

    // Store a key using FileKeyStorage
    let keypair = {
        let storage = Arc::new(FileKeyStorage::new(temp_dir.path()).unwrap());
        let manager = CryptoManager::new(storage);
        let kp = manager.generate_keypair(KeyType::Ed25519).unwrap();
        manager.store_keypair(key_id, &kp).unwrap();
        kp
    };

    // Load the key in a new manager instance (simulating restart)
    let loaded_keypair = {
        let storage = Arc::new(FileKeyStorage::new(temp_dir.path()).unwrap());
        let manager = CryptoManager::new(storage);
        manager.load_keypair(key_id).unwrap()
    };

    // Verify loaded keypair matches original
    assert_eq!(
        loaded_keypair.public_key().key_id(),
        keypair.public_key().key_id()
    );

    // Sign with the loaded keypair, verify with the original public key
    let signature = loaded_keypair.sign(b"Persistence test").unwrap();
    keypair
        .public_key()
        .verify(b"Persistence test", &signature)
        .unwrap();
}

/// Test MemoryKeyStorage integration
#[test]
fn test_memory_key_storage_integration() {
    let storage = Arc::new(MemoryKeyStorage::new());
    let manager = CryptoManager::new(storage);

    // Generate and store multiple keys
    let key1 = manager.generate_keypair(KeyType::Ed25519).unwrap();
    let key2 = manager.generate_keypair(KeyType::Secp256k1).unwrap();

    manager.store_keypair("key1", &key1).unwrap();
    manager.store_keypair("key2", &key2).unwrap();

    // List stored keys
    let keys = manager.list_keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&"key1".to_string()));
    assert!(keys.contains(&"key2".to_string()));

    // Load and use keys
    for (key_id, original) in [("key1", &key1), ("key2", &key2)] {
        let loaded = manager.load_keypair(key_id).unwrap();
        let signature = loaded.sign(b"memory").unwrap();
        original.public_key().verify(b"memory", &signature).unwrap();
    }
}

/// Test CryptoManager key deletion
#[test]
fn test_crypto_manager_key_deletion() {
    let storage = Arc::new(MemoryKeyStorage::new());
    let manager = CryptoManager::new(storage);
    let key_id = "deletable-key";

    // Generate and store key
    let keypair = manager.generate_keypair(KeyType::Ed25519).unwrap();
    manager.store_keypair(key_id, &keypair).unwrap();

    // Verify key exists
    assert!(manager.list_keys().unwrap().contains(&key_id.to_string()));

    // Delete key
    manager.delete_keypair(key_id).unwrap();

    // Verify key no longer exists
    assert!(!manager.list_keys().unwrap().contains(&key_id.to_string()));

    // Loading deleted key should fail
    assert!(manager.load_keypair(key_id).is_err());
}
