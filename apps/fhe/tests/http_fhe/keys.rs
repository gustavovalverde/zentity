//! Key registration endpoint HTTP tests.
//!
//! Tests the /keys/register endpoint with various valid and invalid inputs.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde::Deserialize;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{common, http};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterKeyResponse {
    key_id: String,
}

// ============================================================================
// Happy Path Tests
// ============================================================================

#[tokio::test]
async fn refuses_a_signed_reservation_issued_more_than_ten_minutes_ahead() {
    let app = http::test_app();
    let mut body = http::fixtures::register_key_request(
        &common::get_server_key_bytes(),
        &common::get_public_key_bytes(),
    );
    body.reservation_expires_at += 180;
    body.sign_reservation();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header("content-type", "application/msgpack")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_a_reservation_signed_with_the_internal_bearer_token() {
    let app = http::test_app_with_auth(http::fixtures::REGISTRATION_TOKEN);
    let mut body = http::fixtures::register_key_request(
        &common::get_server_key_bytes(),
        &common::get_public_key_bytes(),
    );
    body.sign_with(http::fixtures::REGISTRATION_TOKEN);
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header("content-type", "application/msgpack")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_a_registration_with_an_expired_reservation() {
    let app = http::test_app();
    let mut body = http::fixtures::register_key_request(
        &common::get_server_key_bytes(),
        &common::get_public_key_bytes(),
    );
    body.reservation_expires_at = 1;
    body.sign_reservation();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_key_bytes_that_do_not_match_the_signed_bundle() {
    let app = http::test_app();
    let mut body = http::fixtures::register_key_request(
        &common::get_server_key_bytes(),
        &common::get_public_key_bytes(),
    );
    body.server_key[0] ^= 1;
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header("content-type", "application/msgpack")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        http::parse_json_body(response).await["error"],
        "Invalid input: FHE key bundle does not match the reservation"
    );
}

/// Register and retire a key through the service using the vault's ID.
#[tokio::test]
async fn register_and_retire_use_the_reserved_id() {
    let app = http::test_app();
    let server_key = common::get_server_key_bytes();
    let public_key = common::get_public_key_bytes();
    let body = http::fixtures::register_key_request(&server_key, &public_key);
    let registration_request = || {
        Request::builder()
            .method("POST")
            .uri("/keys/register")
            .header(
                "x-zentity-internal-token",
                http::fixtures::REGISTRATION_TOKEN,
            )
            .header("content-type", "application/msgpack")
            .body(Body::from(http::msgpack_body(&body)))
            .unwrap()
    };

    let response = app.clone().oneshot(registration_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let registered: RegisterKeyResponse = http::parse_msgpack_body(response).await;
    assert_eq!(registered.key_id, body.key_id);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/retire")
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&serde_json::json!({
                    "keyId": &body.key_id,
                }))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let retired: RegisterKeyResponse = http::parse_msgpack_body(response).await;
    assert_eq!(retired.key_id, body.key_id);

    let response = app.oneshot(registration_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Multiple key registrations return unique UUIDs.
#[tokio::test]
async fn register_key_unique_ids() {
    let server_key = common::get_server_key_bytes();
    let public_key = common::get_public_key_bytes();
    let mut key_ids = Vec::new();

    for _ in 0..3 {
        let app = http::test_app();
        let body = http::fixtures::register_key_request(&server_key, &public_key);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/keys/register")
                    .header(
                        "x-zentity-internal-token",
                        http::fixtures::REGISTRATION_TOKEN,
                    )
                    .header("content-type", "application/msgpack")
                    .body(Body::from(http::msgpack_body(&body)))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body: RegisterKeyResponse = http::parse_msgpack_body(response).await;
        key_ids.push(body.key_id);
    }

    let unique_count = key_ids
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len();
    assert_eq!(unique_count, key_ids.len(), "All key IDs should be unique");
}

// ============================================================================
// Invalid Key Byte Tests
// ============================================================================

/// Invalid server key bytes return 400.
#[tokio::test]
async fn register_key_invalid_bytes() {
    let app = http::test_app();

    let body =
        http::fixtures::register_key_request(b"not-valid-key", &common::get_public_key_bytes());

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Invalid key content returns 400.
#[tokio::test]
async fn register_key_invalid_content() {
    let app = http::test_app();

    let body =
        http::fixtures::register_key_request(b"hello world", &common::get_public_key_bytes());

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Empty server key bytes return 400.
#[tokio::test]
async fn register_key_empty_string() {
    let app = http::test_app();

    let body = http::fixtures::register_key_request(&[], &common::get_public_key_bytes());

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ============================================================================
// Missing/Malformed Request Body Tests
// ============================================================================

/// Missing serverKey field returns 400.
#[tokio::test]
async fn register_key_missing_field() {
    let app = http::test_app();

    let body = serde_json::json!({
        "keyId": Uuid::new_v4().to_string(),
        "publicKey": common::get_public_key_bytes()
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        response.status() == StatusCode::BAD_REQUEST
            || response.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "Expected 400 or 422, got {}",
        response.status()
    );
}

/// Null serverKey field returns 400/422.
#[tokio::test]
async fn register_key_null_field() {
    let app = http::test_app();

    let body = serde_json::json!({
        "keyId": Uuid::new_v4().to_string(),
        "serverKey": null,
        "publicKey": common::get_public_key_bytes()
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        response.status() == StatusCode::BAD_REQUEST
            || response.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "Expected 400 or 422, got {}",
        response.status()
    );
}

/// Wrong type for serverKey returns 400/422.
#[tokio::test]
async fn register_key_wrong_type() {
    let app = http::test_app();

    let body = serde_json::json!({
        "keyId": Uuid::new_v4().to_string(),
        "serverKey": 12345,
        "publicKey": common::get_public_key_bytes()
    });

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        response.status() == StatusCode::BAD_REQUEST
            || response.status() == StatusCode::UNPROCESSABLE_ENTITY,
        "Expected 400 or 422, got {}",
        response.status()
    );
}

/// Malformed JSON returns 400.
#[tokio::test]
async fn register_key_malformed_json() {
    let app = http::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::fixtures::malformed_json()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Empty body returns 400.
#[tokio::test]
async fn register_key_empty_body() {
    let app = http::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Invalid msgpack payload returns 400.
#[tokio::test]
async fn register_key_invalid_msgpack() {
    let app = http::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "text/plain")
                .body(Body::from("not-msgpack"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Missing content type with invalid payload returns 400.
#[tokio::test]
async fn register_key_missing_content_type() {
    let app = http::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .body(Body::from("not-msgpack"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// GET method returns 405.
#[tokio::test]
async fn register_key_rejects_get() {
    let app = http::test_app();

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

/// Keys registered via HTTP can be used for encryption end-to-end.
#[tokio::test]
async fn register_then_encrypt_batch_succeeds() {
    let server_key = common::get_server_key_bytes();
    let public_key = common::get_public_key_bytes();

    // Register keys
    let register_app = http::test_app();
    let body = http::fixtures::register_key_request(&server_key, &public_key);
    let register_response = register_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(register_response.status(), StatusCode::OK);

    let register_body: RegisterKeyResponse = http::parse_msgpack_body(register_response).await;
    let key_id = register_body.key_id;

    // Use the registered key for encryption via encrypt-batch
    let encrypt_app = http::test_app();
    let encrypt_body = serde_json::json!({
        "keyId": key_id,
        "dobDays": 7300
    });
    let encrypt_response = encrypt_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/encrypt-batch")
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&encrypt_body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        encrypt_response.status(),
        StatusCode::OK,
        "Encryption should succeed with deferred-validation registered keys"
    );
}

// ============================================================================
// Error Response Format Tests
// ============================================================================

/// Error response has correct JSON format.
#[tokio::test]
async fn register_key_error_format() {
    let app = http::test_app();

    let body =
        http::fixtures::register_key_request(b"invalid-key", &common::get_public_key_bytes());

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/keys/register")
                .header(
                    "x-zentity-internal-token",
                    http::fixtures::REGISTRATION_TOKEN,
                )
                .header("content-type", "application/msgpack")
                .body(Body::from(http::msgpack_body(&body)))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let json = http::parse_json_body(response).await;
    assert!(
        json["error"].is_string(),
        "Error response should have 'error' field"
    );
}
