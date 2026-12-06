# FHE Service

Fully Homomorphic Encryption (FHE) service used for privacy-preserving compliance checks.

## What this service does

- Encrypts sensitive attributes with **client-owned keys**
- Runs homomorphic checks (age, compliance, liveness) **without decryption**
- Returns ciphertext results that only the user can decrypt

This service is called by `apps/web` and never sees plaintext user data.

## Key model

1. The browser generates TFHE keys.
2. Public + server keys are registered with the service.
3. The service returns a `key_id` used for all FHE computations.

**Result:** the server can compute on ciphertexts but cannot decrypt them.

## Transport

All POST endpoints accept **MessagePack** payloads (`application/msgpack`), optionally gzipped with `Content-Encoding: gzip`; other content encodings return `415`. Responses are MessagePack as well and are gzipped when the client accepts gzip. Compression is handled by `tower-http` layers in `src/app.rs`.

## Endpoints

- `GET /health` - service health
- `GET /build-info` - build metadata
- `POST /keys/register` registers public and server keys under the supplied UUID `keyId`. Retries with that ID return the first registration.
- `POST /keys/retire` removes both keys for a `keyId` and blocks delayed registration under that ID for 24 hours. Key writes prune expired retirement records.
- `POST /encrypt-batch` - encrypt any non-empty subset of `dobDays`, `countryCode`, `complianceLevel`, and `livenessScore`
- `POST /verify-age-from-dob` - check an encrypted `dobDays` against a minimum age
- `POST /verify-liveness-threshold` - check an encrypted liveness score against a threshold

## Persistence

Public and server keys are persisted in **ReDB** at `$FHE_KEYS_DIR/keystore.redb` (default: `/var/lib/zentity/fhe/keystore.redb`). This enables restart recovery and horizontal scaling without re-registering keys.

## TFHE version

Keys and ciphertexts cross the wire in tfhe's versioned `safe_serialization` format, which the browser client writes with `safe_serialize` and this service reads with `safe_deserialize`. Keep the `tfhe` version here in step with `tfhe` and `node-tfhe` in `apps/web/package.json`. Key stores written in the earlier plain-bincode format cannot be read: delete `keystore.redb` (and re-register keys) after upgrading.

## Run locally

Use the same `INTERNAL_SERVICE_TOKEN` that `pnpm setup` writes to
`apps/web/.env` when starting the service with `cargo run`.

For standalone development without a web app, run the service on loopback.

```bash
HOST=127.0.0.1 FHE_ALLOW_UNAUTHENTICATED_LOCAL=true cargo run
```

The default port is 5001. Production always requires a token.

## Configuration

- `PORT` - service port (default: `5001`)
- `FHE_KEYS_DIR` - ReDB directory for persisted keys
- `FHE_BODY_LIMIT_MB` - max request body size after decompression (default: `96`; must exceed the largest registered server key, about 60 MB with tfhe 1.8)
- `INTERNAL_SERVICE_TOKEN` - shared token required for protected routes
- `FHE_ALLOW_UNAUTHENTICATED_LOCAL` - opt out on a loopback address in development
- `INTERNAL_SERVICE_TOKEN_REQUIRED` - require a token even when the local opt-out is set
