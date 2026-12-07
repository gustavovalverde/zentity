use std::sync::OnceLock;
use tfhe::{generate_keys, ClientKey, CompressedPublicKey, CompressedServerKey, ConfigBuilder};

use crate::crypto::{get_key_store, init_keys};
use crate::test_support;

struct TestKeyMaterial {
    client_key_bytes: Vec<u8>,
    public_key_bytes: Vec<u8>,
    key_id: String,
}

static TEST_KEYS: OnceLock<TestKeyMaterial> = OnceLock::new();

pub fn get_test_keys() -> (ClientKey, CompressedPublicKey, String) {
    let material = TEST_KEYS.get_or_init(|| {
        test_support::init_test_env();
        init_keys().expect("Failed to initialize FHE keys for tests");

        let config = ConfigBuilder::default().build();
        let (client_key, _server_key) = generate_keys(config);
        let public_key = CompressedPublicKey::new(&client_key);
        let server_key = CompressedServerKey::new(&client_key);
        let key_id = get_key_store()
            .register_key(uuid::Uuid::new_v4(), public_key.clone(), server_key)
            .expect("Failed to register FHE keys for tests");

        let public_key_bytes = super::encode_tfhe_binary(&public_key).unwrap();
        let client_key_bytes = super::encode_tfhe_binary(&client_key).unwrap();

        TestKeyMaterial {
            client_key_bytes,
            public_key_bytes,
            key_id,
        }
    });

    let client_key: ClientKey = super::decode_tfhe_binary(&material.client_key_bytes).unwrap();
    let public_key: CompressedPublicKey =
        super::decode_tfhe_binary(&material.public_key_bytes).unwrap();

    (client_key, public_key, material.key_id.clone())
}
