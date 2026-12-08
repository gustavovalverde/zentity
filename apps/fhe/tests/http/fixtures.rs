//! HTTP request/response fixtures for FHE service tests.
//!
//! Provides helper functions to build valid and invalid request bodies
//! for testing various scenarios.
#![allow(dead_code)]

use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub const REGISTRATION_TOKEN: &str = "local-http-test-internal-bearer-token";

// ============================================================================
// Key Registration Fixtures
// ============================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterKeyRequest {
    pub key_id: String,
    pub reservation_expires_at: u64,
    pub bundle_fingerprint: String,
    pub reservation: String,
    #[serde(with = "serde_bytes")]
    pub server_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
}

impl RegisterKeyRequest {
    pub fn sign_reservation(&mut self) {
        self.sign_with("test-fhe-reservation-secret-distinct-from-auth");
    }

    pub fn sign_with(&mut self, secret: &str) {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(
            format!(
                "zentity-fhe-registration-v1\n{}\n{}\n{}",
                self.key_id, self.reservation_expires_at, self.bundle_fingerprint
            )
            .as_bytes(),
        );
        self.reservation = hex::encode(mac.finalize().into_bytes());
    }
}

/// Build a valid key registration request body.
pub fn register_key_request(server_key: &[u8], public_key: &[u8]) -> RegisterKeyRequest {
    let key_id = uuid::Uuid::new_v4().to_string();
    let reservation_expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let mut digest = Sha256::new();
    digest.update(Sha256::digest(public_key));
    digest.update(Sha256::digest(server_key));
    let bundle_fingerprint = hex::encode(digest.finalize());
    let mut request = RegisterKeyRequest {
        key_id,
        reservation_expires_at,
        bundle_fingerprint,
        reservation: String::new(),
        server_key: server_key.to_vec(),
        public_key: public_key.to_vec(),
    };
    request.sign_reservation();
    request
}

// ============================================================================
// DOB Days Fixtures
// ============================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyAgeFromDobRequest {
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    pub current_days: u32,
    pub min_age: u16,
    pub key_id: String,
}

pub fn verify_age_from_dob_request(
    ciphertext: &[u8],
    current_days: u32,
    min_age: u16,
    key_id: &str,
) -> VerifyAgeFromDobRequest {
    VerifyAgeFromDobRequest {
        ciphertext: ciphertext.to_vec(),
        current_days,
        min_age,
        key_id: key_id.to_string(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyLivenessThresholdRequest {
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    pub threshold: f64,
    pub key_id: String,
}

/// Build a valid liveness threshold verification request.
pub fn verify_liveness_threshold_request(
    ciphertext: &[u8],
    threshold: f64,
    key_id: &str,
) -> VerifyLivenessThresholdRequest {
    VerifyLivenessThresholdRequest {
        ciphertext: ciphertext.to_vec(),
        threshold,
        key_id: key_id.to_string(),
    }
}

// ============================================================================
// Batch Fixtures
// ============================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmptyBatchRequest {
    pub key_id: String,
}

/// Build an empty batch request (no encryption fields set) to trigger InvalidInput.
pub fn empty_batch_request(key_id: &str) -> EmptyBatchRequest {
    EmptyBatchRequest {
        key_id: key_id.to_string(),
    }
}

// ============================================================================
// Malformed Request Fixtures (for negative tests)
// ============================================================================

/// Empty JSON object (missing all required fields).
pub fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

/// Malformed JSON string (for parse error tests).
pub fn malformed_json() -> &'static str {
    r#"{ "this is": "not valid json"#
}

/// Build a verify request with an invalid/non-existent key ID.
pub fn with_invalid_key_id(ciphertext: &[u8]) -> VerifyAgeFromDobRequest {
    VerifyAgeFromDobRequest {
        ciphertext: ciphertext.to_vec(),
        current_days: 45_650,
        min_age: 18,
        key_id: "00000000-0000-0000-0000-000000000000".to_string(),
    }
}

/// Build a verify request with corrupted ciphertext.
pub fn with_corrupted_ciphertext(key_id: &str) -> VerifyAgeFromDobRequest {
    VerifyAgeFromDobRequest {
        ciphertext: b"this is not a valid ciphertext".to_vec(),
        current_days: 45_650,
        min_age: 18,
        key_id: key_id.to_string(),
    }
}

// ============================================================================
// Boundary Value Fixtures
// ============================================================================

/// DOB days boundary values
pub mod dob_days_boundaries {
    pub const MIN_DAYS: u32 = 0; // 1900-01-01
    pub const TYPICAL_DAYS: u32 = 40_000; // ~2009
    pub const MAX_DAYS: u32 = 150_000; // ~2310
}

/// Country code boundary values
pub mod country_code_boundaries {
    pub const MIN_CODE: u16 = 0;
    pub const MAX_CODE: u16 = 999;
    pub const OVER_MAX_CODE: u16 = 1000;
    pub const USA: u16 = 840;
    pub const GERMANY: u16 = 276;
}

/// Compliance level boundary values
pub mod compliance_boundaries {
    pub const MIN_LEVEL: u8 = 0;
    pub const MAX_LEVEL: u8 = 10;
    pub const OVER_MAX_LEVEL: u8 = 11;
    pub const TYPICAL_LEVEL: u8 = 5;
}

/// Liveness score boundary values
pub mod liveness_boundaries {
    pub const MIN_SCORE: f64 = 0.0;
    pub const MAX_SCORE: f64 = 1.0;
    pub const OVER_MAX_SCORE: f64 = 1.5;
    pub const NEGATIVE_SCORE: f64 = -0.1;
    pub const TYPICAL_SCORE: f64 = 0.85;
    pub const PRECISION_SCORE: f64 = 0.8542;
    pub const TYPICAL_THRESHOLD: f64 = 0.8;
}
