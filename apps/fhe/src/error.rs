//! Error types for FHE operations

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum FheError {
    #[error("Invalid or expired FHE registration reservation")]
    InvalidReservation,

    #[error("Key not found: {0}")]
    KeyNotFound(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Msgpack decode error: {0}")]
    MsgpackDecode(#[from] rmp_serde::decode::Error),

    #[error("Msgpack encode error: {0}")]
    MsgpackEncode(#[from] rmp_serde::encode::Error),

    #[error("TFHE error: {0}")]
    Tfhe(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl IntoResponse for FheError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            FheError::InvalidReservation => (StatusCode::UNAUTHORIZED, self.to_string()),
            FheError::KeyNotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            FheError::InvalidInput(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FheError::MsgpackDecode(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FheError::MsgpackEncode(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
            FheError::Tfhe(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            FheError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
        };

        let body = Json(json!({
            "error": message
        }));

        (status, body).into_response()
    }
}
