//! Shared test utilities for FHE integration tests.
//!
//! # Performance Note
//!
//! TFHE key generation is expensive (~5-10 seconds). This module caches keys
//! using `OnceLock` to generate them only once per test session.
//!
//! **Tips for fast tests:**
//! - Use `get_public_key()` for encryption-only tests (no key registration needed)
//! - Use `get_test_keys()` only when you need to verify/decrypt results
//! - The first test that calls these functions will be slow; subsequent tests are fast
//! - Run with `cargo test -- --test-threads=1` to ensure key caching works optimally
#![allow(dead_code)]

use std::sync::OnceLock;
use tfhe::{generate_keys, ClientKey, CompressedPublicKey, CompressedServerKey, ConfigBuilder};

/// Test key material cached for reuse across tests.
/// This avoids regenerating expensive TFHE keys for each test.
struct TestKeyMaterial {
    /// Serialized client key for decryption
    client_key_bytes: Vec<u8>,
    /// Serialized compressed public key for encryption
    public_key_bytes: Vec<u8>,
    /// Serialized compressed server key for registration
    server_key_bytes: Vec<u8>,
}

/// Global cache for test keys - initialized once per test session.
static TEST_KEYS: OnceLock<TestKeyMaterial> = OnceLock::new();

/// Track whether we've registered the cached server key with the global keystore.
static REGISTERED_KEY_ID: OnceLock<String> = OnceLock::new();

/// Initialize TFHE keys for testing.
///
/// Keys are generated once and cached for the entire test session.
/// This significantly speeds up test execution since key generation
/// is the most expensive operation (~5-10 seconds).
fn init_test_keys() -> &'static TestKeyMaterial {
    TEST_KEYS.get_or_init(|| {
        let config = ConfigBuilder::default().build();
        let (client_key, _server_key) = generate_keys(config);
        let public_key = CompressedPublicKey::new(&client_key);
        let server_key = CompressedServerKey::new(&client_key);

        let public_key_bytes = fhe_service::crypto::encode_tfhe_binary(&public_key).unwrap();
        let client_key_bytes = fhe_service::crypto::encode_tfhe_binary(&client_key).unwrap();
        let server_key_bytes = fhe_service::crypto::encode_tfhe_binary(&server_key).unwrap();

        TestKeyMaterial {
            client_key_bytes,
            public_key_bytes,
            server_key_bytes,
        }
    })
}

/// Get test keys for FHE operations that require verification/decryption.
///
/// Returns:
/// - `ClientKey`: For decrypting results (needed for roundtrip tests)
/// - `CompressedPublicKey`: Public key for encryption
/// - `String`: Key ID after registering with the global key store
///
/// # Performance
/// First call generates keys (~5-10s), subsequent calls return cached values.
///
/// # Note
/// The server key is registered with the global keystore on first call.
/// The same key_id is returned for all subsequent calls within the test session.
pub fn get_test_keys() -> (ClientKey, CompressedPublicKey, String) {
    // Initialize the FHE service's key store
    fhe_service::test_support::init_test_env();
    fhe_service::crypto::init_keys().expect("Failed to initialize FHE keys for tests");

    let material = init_test_keys();

    // Deserialize client key
    let client_key: ClientKey =
        fhe_service::crypto::decode_tfhe_binary(&material.client_key_bytes).unwrap();

    let public_key: CompressedPublicKey =
        fhe_service::crypto::decode_tfhe_binary(&material.public_key_bytes).unwrap();

    // Register server + public key once and cache the key_id
    let key_id = REGISTERED_KEY_ID
        .get_or_init(|| {
            let server_key: CompressedServerKey =
                fhe_service::crypto::decode_tfhe_binary(&material.server_key_bytes).unwrap();
            fhe_service::crypto::get_key_store()
                .register_key(uuid::Uuid::new_v4(), public_key.clone(), server_key)
                .expect("Failed to register test keys")
        })
        .clone();

    (client_key, public_key, key_id)
}

/// Get public key only (for encryption tests that don't need decryption).
///
/// This is faster than `get_test_keys()` if you only need to test encryption,
/// as it doesn't register the server key with the global keystore.
///
/// # Performance
/// First call generates keys (~5-10s), subsequent calls return cached value.
pub fn get_public_key() -> CompressedPublicKey {
    let material = init_test_keys();
    fhe_service::crypto::decode_tfhe_binary(&material.public_key_bytes).unwrap()
}

/// Get the serialized server key for registration tests.
pub fn get_server_key_bytes() -> Vec<u8> {
    let material = init_test_keys();
    material.server_key_bytes.clone()
}

/// Get the serialized public key for registration tests.
pub fn get_public_key_bytes() -> Vec<u8> {
    let material = init_test_keys();
    material.public_key_bytes.clone()
}

/// Get the cached registered key id.
pub fn get_registered_key_id() -> String {
    let (_, _, key_id) = get_test_keys();
    key_id
}
