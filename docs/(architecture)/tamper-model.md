---
title: Tamper Model
description: Integrity controls, threat modeling, and tamper-evidence mechanisms
---

Zentity treats the browser as a hostile environment and the server as a trusted-but-minimized authority, placing cryptographic verification at every boundary where a forged value could alter an identity decision. This document maps each integrity control to the trust assumption it enforces, organized by the class of attack each cluster mitigates.

## Deployment Modes

The integrity model applies to both deployment modes. What changes between them is which component serves as the final authority.

| Aspect | Web2 (Off-chain) | Web3 (On-chain) |
|--------|------------------|-----------------|
| **Proof verification** | Backend verifies ZK proofs | Backend for ZK proofs; on-chain InputVerifier for FHE inputs |
| **FHE inputs** | Server-derived + server-side encryption | Zama InputVerifier on-chain (wallet-encrypted inputs) |
| **Nonce issuance** | Server-issued nonces for ZK proofs | Same ZK challenge flow (not used for attestation/transfer) |
| **Attestation authority** | Server database records | IdentityRegistry contract for encrypted attestations; Zentity validity pipeline for Base mirror delivery |
| **Public compliance mirror** | Not applicable | Base `IdentityRegistryMirror` exposes only active mirrored attestation state and numeric compliance level |
| **Replay resistance** | Single-use nonces in DB (ZK proofs) | On-chain state + InputVerifier proofs |

In Web3 mode, the blockchain enforces immutability and ACL permissions. In Web2 mode, the server is the sole authority. The Base mirror is a public derivative of Zentity's validity model, so its integrity depends on registrar authorization and retryable delivery, not on encrypted computation.

## Trust Boundaries

Three components participate in the verification pipeline, each with a different trust posture:

- **Browser (hostile)**: Users can modify UI code, API calls, and client-side logic. Any value computed in the browser can be forged.
- **Server (trusted for integrity)**: The server is the verification authority but should minimize access to plaintext.
- **Blockchain (integrity via consensus)**: Provides immutability, but all inputs must be independently verifiable through proofs or signatures.
- **Base mirror (public derivative)**: Provides public payment-time reads only. It must not become an identity database or expose richer predicates without a new privacy review.

The browser generates ZK proofs (private inputs remain local), encrypts data for the confidential chain and TFHE, and decrypts data intended for the user. The browser must not be trusted for liveness score calculation, face match scoring, document OCR extraction, compliance decisions, or VP token authenticity. These must be verified by the backend or by on-chain cryptographic checks.

## Integrity Principles

Every control in this document derives from these principles:

1. Never trust client claims without cryptographic verification.
2. All client-generated proofs must be verified server-side or on-chain.
3. Bind proofs to server nonces to prevent replay attacks.
4. Use server-signed claims when a trusted measurement is required (e.g., liveness score).
5. Persist an evidence pack (`policy_hash` + `proof_set_hash`) for auditability.
6. Sign verifiable credentials with issuer keys; validate holder binding on presentation.
7. Verify every DPoP proof (RFC 9449 §4.3) before trusting its key, and reject a replayed proof by its `jti`.
8. Cryptographically verify KB-JWT holder binding in SD-JWT VP tokens: take the holder key from the credential's `cnf.jwk`, then signature-verify the KB-JWT with it before accepting disclosed claims.

## Structural Overview

The controls cluster into five groups based on the class of attack they mitigate. Each group protects a different stage in the identity pipeline.

```mermaid
flowchart TB
    subgraph proof["Proof & Measurement Integrity"]
        direction TB
        zk["ZK Proof Hardening"]
        claim["Claim Signing"]
        liveness["Liveness-to-Face-Match Binding"]
        fhe_input["FHE Input Validation"]
        evidence["Evidence Pack"]
        oid4vp["OID4VP Response Integrity"]
        nfc["ZKPassport NFC Trust Boundary"]
    end

    subgraph key["Key & Ciphertext Integrity"]
        direction TB
        ct["Ciphertext HMAC Binding"]
        pk["FHE Public Key Fingerprint"]
        blob["Secret Blob Client Hash"]
        jwks["JWKS Encryption at Rest"]
        jarm["JARM Response Encryption"]
    end

    subgraph identity["Identity Binding"]
        direction TB
        sybil["Sybil Prevention"]
        consent["Consent Scope HMAC"]
    end

    subgraph session["Session & Token Integrity"]
        direction TB
        dpop["DPoP Token Binding"]
        opaque["OPAQUE Password Integrity"]
        s2s["Service-to-Service Auth"]
    end

    subgraph agent["Agent & Notification Safety"]
        direction TB
        ciba_bind["CIBA Request Binding"]
        ciba_logout["Session Logout Race Prevention"]
        push["Push Notification Safety"]
    end

    proof --> key
    key --> identity
    identity --> session
    session --> agent
```

---

The sections below follow this structure. Each begins with the shared threat pattern, then details the individual controls.

## Proof and Measurement Integrity

Every control in this section addresses the same class of attack: a hostile browser submitting forged values where a server-signed measurement or a cryptographic proof is required. They differ in what is being forged (a ZK proof, a liveness score, a face match, an FHE ciphertext, or a VP token) and which verification mechanism catches the forgery.

### ZK Proof Hardening

- Each proof includes a server-issued nonce as a public input.
- Nonces are single-use and short-lived.
- Proof verification rejects stale or reused nonces.
- Verification validates public input length against the verification key before cryptographic checks.
- Proof metadata stores circuit and verification key hashes for audit and registry alignment (see [ZK Architecture](<../(protocols)/zk-architecture.md>)).

### Claim Signing

- The backend signs claim hashes for high-risk values (liveness score, face match score, OCR-derived attributes).
- The client creates ZK proofs over signed claim hashes using Poseidon2 binding.
- The server verifies the signature before accepting any proof. No raw PII is stored in claim payloads.

### Liveness-to-Face-Match Binding

- When liveness completes, the backend stores a SHA-256 hash of the verified selfie frame on the verification draft.
- Face match verification requires a draft ID, verifies draft ownership, and checks the submitted selfie hash against the stored liveness hash before running face detection.
- This blocks selfie substitution attacks where a client reuses a valid liveness session with a different selfie.

### FHE Input Validation

- Web3: rely on Zama input proofs and on-chain InputVerifier.
- Web2: FHE inputs are derived server-side from verified data; the backend does not accept client-encrypted values as truth.

### Evidence Pack

- Compute proof and policy hashes for each verified proof set.
- Persist evidence to support audits and relying-party verification.
- See [Attestation & Privacy Architecture](attestation-privacy-architecture.md).

### OID4VP Response Integrity

- VP responses use `response_mode: direct_post.jwt`, where the wallet encrypts the response JWE to an ephemeral ECDH-ES P-256 key, preventing interception in transit.
- The `x509_hash:` Client Identifier is enforced through full x5c chain validation: the leaf certificate's SHA-256 thumbprint must match the identifier in `client_id`, certificate validity periods are checked, and the leaf must be signed by the CA.
- A response is checked against the stored VP session its `state` names. The nonce, DCQL query, and expected KB-JWT audience come from that session, so a wallet cannot substitute its own.
- KB-JWT signature verification is two-phase: first the issuer signature is verified against the Zentity JWKS, then the KB-JWT is verified against the holder public key the credential carries as `cnf.jwk`.

### ZKPassport NFC Trust Boundary

When using the NFC chip verification path:

- **Proof generation**: Proofs are generated by the ZKPassport SDK on the user's mobile device and verified server-side. The server does not generate or modify proofs.
- **Nullifier uniqueness**: The unique identifier (nullifier) is checked for uniqueness across all accounts before accepting a verification, preventing cross-account replay where the same physical passport is registered under multiple identities.
- **Stable nullifier scope**: The ZKPassport `scope` is stable for Zentity's NFC identity-verification flow. This keeps `chipNullifier` stable for duplicate detection. Freshness and replay protection use session-bound `custom_data`, not a randomized scope.
- **One-time proof session binding**: The server creates an `identity_verification_sessions` row before launching the mobile request. The row stores the expected query profile hash, stable proof scope, one-time proof binding, expiry, and consumption state. The submitted ZKPassport result must include `bind.custom_data` equal to that proof binding. Missing, expired, consumed, wrong-profile, or wrong-binding sessions are rejected before proof verification.
- **Synthetic liveness**: A liveness score of 1.0 is assigned server-side because NFC chip challenge-response proves physical possession of the document. No face match or gesture-based liveness is performed.
- **Dev mode**: Development and test environments accept proofs without full cryptographic checks. Production enforces strict verification; this relaxation must never be enabled in production.
- **Vault-only re-verification**: When a chip-verified user's profile secret storage failed (dialog dismissed, credential expired), they can re-submit the same passport to retrieve disclosed PII for vault storage. The re-verify path enforces three constraints: proofs are re-verified, the nullifier must match the existing verification's unique identifier (prevents different-passport substitution), and no new verification record, signed claim, or FHE encryption is created (existing artifacts are reused).

---

The previous section addressed forgery of values that enter the system. The next section addresses substitution and extraction of values already stored.

## Key and Ciphertext Integrity

Every control in this section addresses storage-level attacks: an adversary with database access who substitutes, extracts, or corrupts stored cryptographic material. They differ in what is protected (FHE ciphertexts, FHE public keys, encrypted secret blobs, JWKS private keys, or JARM encryption keys) and the binding mechanism that detects tampering.

### FHE Ciphertext HMAC Binding

**Threat:** Ciphertext swap, where an attacker with DB access replaces one user's FHE ciphertext with another's. For example, an attacker could swap a minor's encrypted DOB with an adult's.

**Control:** Every ciphertext is bound to its owner and attribute type via HMAC:

```text
key = HKDF-SHA256(CIPHERTEXT_HMAC_SECRET, info="zentity:ciphertext-hmac:v1")
tag = HMAC-SHA256(key, encodeAad([userId, attributeType]) || ciphertext)
```

The tag is verified with timing-safe comparison on every read. A tampered or substituted ciphertext is rejected before it can be used for any computation. The `encodeAad` function uses length-prefixed encoding to prevent concatenation collisions.

### FHE Public Key Fingerprint

**Threat:** A malicious server replaces the stored FHE public key with one it controls, so all subsequent FHE computations use the attacker's key.

**Control:** A SHA-256 fingerprint of the public key is computed client-side at keygen time and stored in the secret's metadata. On every load, the fingerprint is recomputed and compared against the stored value. A mismatch throws before the key can be used. The public key itself lives inside the AES-GCM encrypted blob (tamper-proof via AAD), so the fingerprint is a second-layer check that catches metadata-level substitution.

### Secret Blob Client Hash

**Threat:** A malicious server replaces the encrypted secret blob and updates the server-computed hash in tandem, making the substitution undetectable.

**Control:** The blob SHA-256 hash is computed client-side before upload and stored via a separate endpoint. On download, the client verifies the blob against this client-asserted hash. The enrollment/complete endpoint cross-validates the client hash against the server's upload record to catch buggy clients. AES-GCM authenticated encryption remains the primary integrity boundary; the client hash is defense-in-depth.

A stored secret is never rewritten in place. The upload endpoint refuses a secret id that any account already stores, and `secrets.storeSecret` refuses to write the vault root under its existing id: a new vault key is stored under a new id, through the vault root replacement rule, and a new credential is added with `secrets.addWrapper`.

### JWKS Private Key Encryption at Rest

**Threat:** An attacker with DB read access extracts JWKS private keys and forges tokens (id_tokens, access tokens, logout tokens).

**Control:** `KEY_ENCRYPTION_KEY` (required, min 32 chars) encrypts every JWKS private key with AES-256-GCM before storage, and a stored key that is not an encrypted envelope is refused, so a plaintext row written to the table is never used for signing. The KEK is derived via SHA-256 to normalize any input to 32 bytes. Without the KEK, extracted ciphertext is unusable.

### JARM Response Encryption Key

**Threat:** OID4VP presentation responses intercepted in transit or extracted from server storage, exposing holder credentials.

**Control:** JARM responses are encrypted with ECDH-ES using a P-256 key that is lazy-created on first VP session and persisted encrypted. Keys rotate every 90 days; expired keys are retained for a grace period so in-flight VP responses can still be decrypted. The private key component follows the same AES-256-GCM envelope encryption as other JWKS keys.

---

The previous sections addressed data integrity at the proof and storage layers. The next section addresses identity-level attacks that exploit the binding between a user and their verified attributes.

## Identity Binding

The controls in this section prevent two categories of attack: duplicate identity registration (Sybil) and unauthorized privilege escalation through consent manipulation. Both exploit the binding between a user account and the claims associated with it.

### Credential Binding Commitment Admission

**Threat:** A signed-in user registers an arbitrary `base_commitment` and later uses it to satisfy identity-binding proof checks without proving that the commitment came from the credential that protects their FHE key material.

**Control:** Identity-binding commitments are stored in `credential_binding_commitments`, not on `secret_wrappers`. The only admission path is `credentialBindings.register`, which requires a fresh confirmation of the same credential and an existing FHE key wrapper for the same user, secret, credential ID, and KEK source. A passkey or password confirms through a sign-in, and a passkey also through its registration. The browser proves possession of the recovery key with a derived verifier in the registration request. The server checks its hash against the current vault wrapper. The recovery factor rule guards writes to that wrapper on an account with a passkey. The binding secret derives from the vault key, so every credential of one vault registers the same commitment. Removing a credential from the vault, or resetting the password, revokes its commitment. The ZK verifier reads active credential binding commitments from this table when validating the circuit's public `base_commitment`.

Secret wrappers remain key-custody records only. They should not grow proof-admission fields.

### Sybil and Duplicate Identity Prevention

**Threat:** Same identity document registered under multiple accounts (Sybil attack).

**Control (OCR path):** An HMAC-SHA256 dedup key derived from document number, issuer country, and date of birth is stored on the verification record with a unique index. Duplicate registration fails at the database constraint level.

**Control (NFC path):** The ZKPassport nullifier (unique identifier) is checked for uniqueness across all accounts before accepting the verification.

**Control (RP disclosure stability):** The per-RP `sybil_nullifier` is derived from a user-scoped seed stored on `identity_bundles.nullifier_seed`, not from "the latest verification." The seed is itself HMAC-derived at credential write time (`HMAC-SHA256(DEDUP_HMAC_SECRET, raw_key || source)`) so no raw ZKPassport chip identifier reaches the bundle. It is written once from the first verified credential, survives later credential additions, and is cleared only on full identity revocation. This prevents relying parties from seeing the nullifier rotate when a user upgrades or adds credentials while still allowing re-verification after revocation to establish a new unlinkable seed.

### Consent Scope HMAC

**Threat:** DB-level scope escalation, where an attacker widens a consent record's scope list to gain access to claims the user never approved.

**Control:** Consent scope HMAC stored alongside the consent record:

```text
key = HKDF-SHA256(BETTER_AUTH_SECRET, info="zentity:consent-hmac:v1")
tag = HMAC-SHA256(key, encodeAad([CONSENT_HMAC_CONTEXT, userId, clientId, referenceId, sortedScopes]))
```

Scopes are sorted before HMAC computation to make the tag order-independent. The authorization flow verifies the HMAC before auto-skip logic runs. If the HMAC is invalid or missing, the consent record is deleted, forcing the user to re-consent.

---

The previous sections assumed a single user acting on their own behalf. The remaining sections address integrity at the session and delegation layers, where multiple parties (tokens, services, agents) interact.

## Session and Token Integrity

The controls in this section prevent session-level attacks: token replay, credential interception, and unauthorized service-to-service communication. They share a common mechanism (cryptographic binding of a token or credential to a specific context) but differ in what is bound (a DPoP proof to a keypair, an OPAQUE exchange to a server identity, or a service request to an authentication token).

### DPoP Token Binding

- DPoP access tokens are bound to an ephemeral ES256 keypair; all credential endpoint requests require a valid DPoP proof.
- Every endpoint that accepts a DPoP proof verifies its signature, `htm`, `htu`, and `iat` window before using its key. This includes the token endpoint, userinfo, Zentity's protected resources, the first-party Authorization Challenge Endpoint, and the step-up `auth_session` a CIBA token poll opens for a first-party client. An unverified `DPoP` header never supplies a key thumbprint.
- Each proof's `jti` is reserved in the database for the proof's lifetime. A replayed proof is rejected on every server instance.
- Resource requests also require the proof key to match the token's `cnf.jkt` and the proof's `ath` to match the presented token.
- A DPoP-bound first-party `auth_session` records its key as `dpop_jkt` on the authorization code it issues. The token endpoint refuses to redeem that code without a proof from the same key, so a leaked code cannot be exchanged by another client.
- Every proof must also carry a nonce Zentity issued in the last 300 seconds (RFC 9449 §8, §9), so a client cannot use a proof it signed ahead of time. A proof without a current nonce is refused with `use_dpop_nonce` before its `jti` is reserved or any grant is consumed, and the response carries the nonce to retry with. Nonces are an HMAC over their issue time keyed from the auth secret, so every instance accepts them without shared state.

### OPAQUE Password Integrity

- The server never receives plaintext passwords; it stores OPAQUE registration records.
- Clients verify the server's static public key (pinned in production) to prevent MITM.
- Login state is encrypted and time-limited to reduce replay risk.
- OPAQUE endpoints are rate-limited to slow online guessing.

### Passkey Enrollment and Account Recovery

**Threat:** An agent or attacker that knows the password, controls the mailbox, or holds a stolen session adds a passkey it controls, which then passes the user-verification step-up for payments and purchases. The same actor could change what recovers the account (the email, the password, the recovery key) and keep control after the user removes its session.

**Control:** On an account that holds a passkey, `recovery-factors.ts` allows a new passkey, or a change to a recovery factor, only from a session that holds one of these:

- a user-verified passkey sign-in in the last 5 minutes;
- an account recovery in the last 10 minutes: one recovery code (an email link, or the recovery key) and one more proof (the password, a wallet, or the other recovery code);
- an email link alone, on an account with no password, wallet, or recovery key.

A password that a mailbox alone set never counts, so a mailbox stays one factor: `account.passwordSetMethod` records how each password was set, and neither a reset by email nor an email link on an account with nothing else makes a password that confirms a recovery. A reset by email also cannot add a password to an account that holds a passkey. A wallet, and a password set before that record existed, count only once they are 7 days old. The password and the wallet each prove themselves inside the current session (`/password/opaque/verify/*`, `/wallet/siwe/verify/*`), so either pairs with an email link. For the same reason, an email link alone cannot plant a recovery key or remove the password or wallet on an account that has them. The recovery key is checked against the SHA-256 of a verifier stored on its vault wrapper. The verifier is a custody fact of that wrapper, removed with it, and is not used for identity binding. One recovery adds one passkey and spends the recovery key's verifier. The last passkey can be removed only from an account recovery, so removing passkeys cannot take the account out of the rule. Every added passkey, used recovery key, and recovery factor change is announced by email to the account's address and by web push.

**Residuals:**

- A fresh session can still add the first passkey to an account that has none (NIST SP 800-63B-4 allows binding at the account's current assurance). The user is notified.
- A factor bound before the first passkey, such as a recovery key or email set from a password session, stays usable.
- An account with a placeholder email and no push subscription gets no notice.
- An account whose only factors are a passkey and a wallet with a placeholder email has no recovery once the passkey is lost, unless it saved a recovery key.
- An account whose owner lost every passkey, forgot the password, and has no recovery key or wallet cannot be recovered in the product. A password reset by email signs in again but never confirms a recovery, because the mailbox that reset it may not be the owner's.

### Service-to-Service Authentication

- Internal services (FHE, OCR) require authenticated requests in production.
- Public endpoints are explicitly audited and limited.

---

The final section addresses integrity in delegated authorization, where an agent acts on behalf of a user through CIBA and push notifications.

## Agent and Notification Safety

The controls in this section prevent attacks on the backchannel authorization flow, where timing windows and notification channels create opportunities for interception and replay. They share a common concern (preventing unauthorized token acquisition through a delegated channel) but differ in the attack vector: request interception, logout race conditions, or notification spoofing.

### CIBA Request Binding and Replay Protection

**Threat:** An attacker intercepts or guesses an `auth_req_id` and redeems it at the token endpoint, or replays a previously approved request.

**Controls:**

- The `auth_req_id` is generated with cryptographic entropy and stored only as a SHA-256 hash. Approval links and the decision endpoint address the request by a separate request id, so the `auth_req_id` never appears in a URL, email, or push payload.
- **Approval path**: approvals and denials go through `POST /api/auth/ciba/decision`. It requires a session read from the database, not the cookie cache, passes Better Auth's origin check, and enforces any `acr_values` before the decision is recorded.
- **Release handle triple binding**: the release handle is sealed with AES-GCM and bound to `(userId, authReqId, clientId)`. A handle from one request cannot be used for another.
- **Ephemeral TTL**: Release handles expire after 5 minutes, matching the CIBA request lifetime.
- **Single-use redemption**: the token grant consumes the approved request in one atomic operation before issuing tokens. Only one poll can succeed per request; a concurrent poll that loses the race gets `invalid_grant`.
- **Expired/denied requests**: Polling against an expired or denied request returns an error (`expired_token` or `access_denied`), not a pending status.

### Session Logout Race Prevention

When a user terminates their session, pending CIBA requests are revoked server-side (status set to `denied`). This prevents a race condition where an agent polls for a CIBA token after the user has logged out; without this control, an agent could obtain tokens for a session that no longer exists.

The Authorization Challenge Endpoint also deletes sessions: one it created for a sign-in whose authorization code then cannot be issued, and one whose `auth_session` received too many wrong answers. Neither is the user logging out, so those deletions leave pending CIBA requests alone. These deletions also delete the authentication context recorded for the session, unless a token, agent session, CIBA request, or credential binding still refers to it. The provider already treats tokens whose session ended as inactive.

### Push Notification Safety

**Threat:** Notification spoofing, unauthorized vault unlock via push, or stale notification exploitation.

**Controls:**

- **VAPID signing + payload encryption**: Push messages are VAPID-signed (RFC 8292) and payload-encrypted per RFC 8291 using the subscription's P-256DH and auth keys. The push service cannot read the payload.
- **Vault unlock restriction**: When a CIBA request includes identity scopes, the push notification shows only a "Deny" inline action. Vault unlock requires a full browser context, as the service worker cannot trigger a passkey PRF prompt or OPAQUE password dialog. The user must navigate to the approval page to unlock their vault.
- **Inline approval only for describable requests**: a notification offers Approve only when the payload's `inlineApprove` is true, which the server sets when every requested scope is one whose server label the notification body lists (`Shares: ...`). Any other request, including every payment and identity request, offers Review and Deny. The decision endpoint refuses a notification approval (`channel` `push`, or none) of any other request with `review_required`, so a service worker installed before this rule cannot approve one either; its refused tap opens the approval page.
- **Notification lifetime**: the push TTL is the request's remaining lifetime, so the push service drops a notification once its request has expired.
- **Expired request fallback**: If a user taps a notification after the request has expired or been rejected, the service worker falls back to opening the approval page, which shows the expired state in the UI.
- **Push subscription ownership**: Subscriptions are stored per-user. When a user switches accounts, stale subscriptions from the previous user are not inherited; the subscription endpoint is unique per browser and device.

## Verification Decision Flow

The end-to-end verification pipeline enforces the controls above in sequence:

1. Backend performs OCR, liveness, and face match.
2. Backend binds face match input to the verified liveness selfie hash.
3. Backend signs derived attributes and thresholds.
4. Client generates ZK proofs using those values.
5. Backend verifies proofs and signatures.
6. Backend updates evidence pack (policy_hash + proof_set_hash).
7. Backend issues attestation.
8. Validity delivery writes or revokes the Base mirror when a public compliance predicate is configured.

Privacy, integrity, and auditability reinforce each other at every step: the client retains sensitive inputs so proofs reveal only eligibility, the server verifies all claims with proofs and signatures, and signed claims combined with evidence pack hashes enable durable audits.
