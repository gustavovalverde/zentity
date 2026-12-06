//! Key registration endpoints.

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::info_span;
use uuid::Uuid;

use super::run_cpu_bound;
use crate::crypto;
use crate::error::FheError;
use crate::transport::MsgPack;

const MAX_RESERVATION_SECS: u64 = 15 * 60;
const MIN_KEY_BYTES: usize = 16;
const MAX_PUBLIC_KEY_BYTES: usize = 16 * 1024 * 1024; // 16 MB
const MAX_SERVER_KEY_BYTES: usize = 80 * 1024 * 1024; // 80 MB; tfhe 1.8 compressed server keys are ~60 MB

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterKeyRequest {
    key_id: String,
    bundle_fingerprint: String,
    reservation_expires_at: u64,
    reservation: String,
    /// Compressed server key (tfhe safe_serialize format)
    #[serde(with = "serde_bytes")]
    server_key: Vec<u8>,
    /// Compressed public key (tfhe safe_serialize format)
    #[serde(with = "serde_bytes")]
    public_key: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterKeyResponse {
    key_id: String,
}

fn validate_key_sizes(public_key_bytes: usize, server_key_bytes: usize) -> Result<(), FheError> {
    if public_key_bytes < MIN_KEY_BYTES || server_key_bytes < MIN_KEY_BYTES {
        return Err(FheError::InvalidInput(
            "FHE key payload is too small".to_string(),
        ));
    }

    if public_key_bytes > MAX_PUBLIC_KEY_BYTES {
        return Err(FheError::InvalidInput(format!(
            "Public key exceeds {} bytes",
            MAX_PUBLIC_KEY_BYTES
        )));
    }

    if server_key_bytes > MAX_SERVER_KEY_BYTES {
        return Err(FheError::InvalidInput(format!(
            "Server key exceeds {} bytes",
            MAX_SERVER_KEY_BYTES
        )));
    }

    Ok(())
}

fn validate_expiration(expires_at: u64) -> Result<(), FheError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| FheError::InvalidReservation)?
        .as_secs();
    if expires_at <= now || expires_at - now > MAX_RESERVATION_SECS {
        return Err(FheError::InvalidReservation);
    }
    Ok(())
}

fn validate_reservation(headers: &HeaderMap, payload: &RegisterKeyRequest) -> Result<(), FheError> {
    validate_expiration(payload.reservation_expires_at)?;
    let token = headers
        .get("x-zentity-internal-token")
        .filter(|header| !header.is_empty())
        .ok_or(FheError::InvalidReservation)?;
    let signature = hex::decode(&payload.reservation).map_err(|_| FheError::InvalidReservation)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes())
        .map_err(|_| FheError::InvalidReservation)?;
    mac.update(
        format!(
            "zentity-fhe-registration-v1\n{}\n{}\n{}",
            payload.key_id, payload.reservation_expires_at, payload.bundle_fingerprint
        )
        .as_bytes(),
    );
    mac.verify_slice(&signature)
        .map_err(|_| FheError::InvalidReservation)
}

fn validate_bundle(payload: &RegisterKeyRequest) -> Result<(), FheError> {
    let mut digest = Sha256::new();
    digest.update(Sha256::digest(&payload.public_key));
    digest.update(Sha256::digest(&payload.server_key));
    if hex::encode(digest.finalize()) != payload.bundle_fingerprint {
        return Err(FheError::InvalidInput(
            "FHE key bundle does not match the reservation".to_string(),
        ));
    }
    Ok(())
}

#[tracing::instrument(skip_all, fields(decode_ms = tracing::field::Empty))]
pub async fn register_key(
    headers: HeaderMap,
    MsgPack(payload): MsgPack<RegisterKeyRequest>,
) -> Result<MsgPack<RegisterKeyResponse>, FheError> {
    let key_id = parse_key_id(&payload.key_id)?;
    let server_key_bytes = payload.server_key.len();
    let public_key_bytes = payload.public_key.len();
    validate_key_sizes(public_key_bytes, server_key_bytes)?;
    validate_reservation(&headers, &payload)?;
    let RegisterKeyRequest {
        reservation_expires_at,
        ..
    } = payload;

    let (key_id, decode_ms) = run_cpu_bound(move || {
        validate_bundle(&payload)?;
        let decode_start = Instant::now();
        let server_key = info_span!("fhe.decode_server_key", bytes = server_key_bytes)
            .in_scope(|| crypto::decode_compressed_server_key(&payload.server_key))?;

        let public_key = info_span!("fhe.decode_public_key", bytes = public_key_bytes)
            .in_scope(|| crypto::decode_compressed_public_key(&payload.public_key))?;

        let decode_ms = decode_start.elapsed().as_millis();

        validate_expiration(reservation_expires_at)?;
        let key_id = info_span!("fhe.register_key").in_scope(|| {
            let key_store = crypto::get_key_store();
            key_store.register_key(key_id, public_key, server_key)
        })?;

        Ok((key_id, decode_ms))
    })
    .await?;
    tracing::Span::current().record("decode_ms", tracing::field::display(decode_ms));

    Ok(MsgPack(RegisterKeyResponse { key_id }))
}

fn parse_key_id(key_id: &str) -> Result<Uuid, FheError> {
    key_id
        .parse()
        .map_err(|_| FheError::InvalidInput("Invalid FHE registration ID".to_string()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetireKeyRequest {
    key_id: String,
}

pub async fn retire_key(
    MsgPack(payload): MsgPack<RetireKeyRequest>,
) -> Result<MsgPack<RegisterKeyResponse>, FheError> {
    let key_id = parse_key_id(&payload.key_id)?;
    run_cpu_bound(move || crypto::get_key_store().retire_key(key_id)).await?;
    Ok(MsgPack(RegisterKeyResponse {
        key_id: key_id.to_string(),
    }))
}
