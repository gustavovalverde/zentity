---
title: FHE Key Lifecycle
description: Client-side key generation, credential wrapping, and server-side evaluation key management
---

Zentity's FHE key lifecycle implements credential-gated key custody: the server stores encrypted key material but cannot decrypt it, because the decryption key is derived from a credential that only the user possesses. This document traces how FHE keys are created, wrapped, stored, and used, with the credential type (passkey PRF, OPAQUE export key, or recovery key) as the axis of variation.

A wallet signs the user in. Before first FHE enrollment, a wallet-only account adds a PRF-capable passkey or a recovery key to open the vault.

This release requires a storage reset in development and production. Production contains test accounts. Before deploying, reset the database, vault blob storage, and FHE service ReDB key store, then apply the current database schema. Set up fresh accounts and complete verification again. Wallet-wrapped vaults and identity bindings derived from individual credentials are retired.

For local development, stop the web server and move `apps/web/.data/dev.db`, its accompanying `-wal` and `-shm` files, and the configured vault blob directory aside. Run `pnpm db:push:dev` from `apps/web` to initialize the new database.

## Key Protection Architecture

### Encryption Hierarchy

FHE keys are protected by a two-layer encryption scheme. A Data Encryption Key (DEK) encrypts the FHE key bundle using AES-256-GCM, and a Key Encryption Key (KEK) wraps the DEK. The KEK is derived via HKDF-SHA256 from credential material that exists only on the client.

```mermaid
flowchart TB
  Bundle["FHE Key Bundle\nclientKey + publicKey + serverKey (evaluation key about 60 MB compressed)"]
  DEK["DEK (Data Encryption Key)\nAES-256-GCM encrypts the bundle"]
  KEK["KEK (Key Encryption Key)\nWraps the DEK, derived from credential"]

  Bundle -->|"encrypted by"| DEK
  DEK -->|"wrapped by"| KEK

  subgraph Credentials["Credential Material (client-side only)"]
    PRF["Passkey PRF\nWebAuthn extension"]
    OPAQUE["OPAQUE Export Key\nPAKE protocol"]
    Recovery["Recovery Key\n24 words, 256-bit entropy"]
  end

  KEK -->|"derived via HKDF"| PRF
  KEK -->|"derived via HKDF"| OPAQUE
  KEK -->|"derived via HKDF"| Recovery
```

### Credential-to-KEK Derivation

Each credential type derives a KEK through a different mechanism, but all use HKDF-SHA256 as the final derivation step.

| Credential | Source Material | Derivation |
|------------|-----------------|------------|
| **Passkey** | WebAuthn PRF extension output (32 bytes) | HKDF-SHA256 |
| **OPAQUE** | PAKE protocol export key (64 bytes) | HKDF-SHA256 |
| **Recovery key** | Browser-generated entropy (32 bytes), shown once as 24 words | HKDF-SHA256 |

Each derivation accepts only its own input length, so a 65-byte wallet signature is refused rather than turned into a key.

The DEK is wrapped with the KEK using AES-256-GCM with authenticated additional data (AAD) binding the secret to a specific user and credential.

---

The encryption hierarchy describes how keys are protected at rest. The next sections trace when this hierarchy is exercised across the user lifecycle.

## Lifecycle Phases

The FHE key bundle passes through distinct phases. What varies across phases is whether the full bundle is needed (client-side decryption) or just the server-side key reference (server-side computation).

| Operation | FHE Keys Needed? | Credential Material Needed? |
|-----------|------------------|----------------------------|
| **Sign-up** | No | No |
| **Sign-in** | No | Sometimes (cached for later access) |
| **Verification preflight** | Yes (generate + wrap) | Yes (to create wrapper) |
| **Dashboard view** | No | No |
| **Identity verification (server-side encryption)** | No (uses key reference) | No |
| **FHE computation** | Yes (decrypt results) | Yes (to unwrap DEK) |
| **OAuth to RP** | No | No |
| **Credential management** | Yes (re-wrap DEK) | Yes (to unwrap then re-wrap) |

The FHE service stores the registered public key and server key, addressed by a key identifier. Most server-side operations during verification use only this identifier and do not require unwrapping the local key bundle.

### Account Creation

Sign-up is lightweight and does not generate FHE keys. The user creates an account (passkey, OPAQUE, or wallet), a session is established, and an identity bundle stub is created without an FHE key reference. FHE enrollment is deferred to a dedicated verification preflight step.

### Sign-in

Sign-in creates a session but does not unwrap FHE keys. Credential material may be cached in memory for later use if the user needs to access FHE-encrypted data during the session. Passkey PRF output is typically obtained later via a WebAuthn PRF prompt rather than automatically during sign-in.

### Client-Side Decryption

Local FHE keys are required when the browser needs to decrypt FHE outputs (e.g., decrypting a boolean result). This triggers secret loading, which checks the credential cache and prompts the user if the cache has expired (passkey) or asks for the password (OPAQUE) or the recovery key words again.

### Verification Preflight

Before document upload, users complete FHE enrollment. The browser can generate FHE keys in advance. After the user confirms a vault credential, the browser encrypts the keys, saves the wrapped vault root, and registers the vault binding. The web service then registers the public and server keys with the FHE service and saves the returned key identifier in the identity bundle. Document upload opens after enrollment succeeds.

### Server-Side FHE Encryption

During identity verification, server-side FHE encryption uses the stored key identifier and calls the FHE service directly. This does not require unwrapping the local FHE key bundle in the browser.

---

The lifecycle phases show when credential material is consumed. The next section examines how each credential type differs in availability and re-obtainability.

## Credential Material Availability

All three credential types derive a KEK, but they differ in when the source material is available and whether it can be re-obtained after the initial ceremony.

| Credential | How verification obtains it | Verification credential cache |
|------------|-----------------------------|-------------------------------|
| **Passkey PRF** | A WebAuthn prompt evaluates PRF for a connected passkey. | Up to 10 minutes in browser memory |
| **OPAQUE export key** | The password verification ceremony derives the export key. | Up to 10 minutes in browser memory |
| **Recovery key** | The user enters the 24 words. | Up to 10 minutes in browser memory |

The verification ceremony caches credential material until proof generation completes. A 10-minute fallback clears unused material, after which the user confirms their passkey, enters their password, or enters their recovery key again. A separate cache keeps the decrypted FHE bundle in browser memory for 15 minutes.

### Wallet-Only Accounts

A wallet proves who is signing in, through Sign-In with Ethereum, but its signatures never derive a KEK. Three properties rule signatures out as key material:

- ECDSA permits many valid signatures for one message, and wallets do not promise to repeat the same bytes.
- An EIP-712 signature does not name the origin that requested it. Any site can ask the wallet for the same signature.
- A signature is not secret once a page has seen it.

A wallet-only account therefore has no credential that opens the vault until it adds one.

The verification preflight asks a wallet-only user to choose one of these before FHE keys are registered:

- **Add a passkey**: registers a PRF-capable passkey, which becomes the first vault credential.
- **Create a recovery key** confirms the linked wallet in the current session if the last sign-in or confirmation was more than five minutes ago. It then shows the 24 recovery words once. The words wrap the vault key after the user confirms that they saved them.

---

The credential availability constraints above influence when FHE enrollment can occur. The next section examines the design decision to defer enrollment and the UX implications.

## Deferred Enrollment

FHE enrollment is deferred to verification preflight because: sign-up remains quick and familiar, users understand why encryption is required before verification, and any vault credential (passkey, password step-up, or recovery key) can be used on demand.

### Credential-Specific Behavior

All credential types support deferred preflight, but the UX differs:

- **Passkey (PRF)**: Prompts for a WebAuthn PRF assertion during preflight; stores `prfSalt` with the wrapper so PRF output can be re-obtained later.
- **Recovery key**: For a wallet-only account, shows a new recovery key during preflight, caches it until the enrollment finishes, and stores a `recovery_key` wrapper with the SHA-256 of its verifier.
- **OPAQUE (password)**: Preflight includes a password step-up. The export key only exists during the OPAQUE ceremony, so the user enters their password at preflight time.

All three credential types use the same unified enrollment path during the deferred preflight.

### Failure Modes and Mitigations

- **User cancels credential prompt**: Safe cancel; verification remains unopened.
- **Device doesn't support PRF**: Detected early; user steered to another credential type.
- **TFHE WASM keygen slow or fails**: Explicit progress step with retry; avoids duplicate work if keys already exist.
- **Network failure during setup**: Verification waits for key storage and service registration. If registration fails after the recovery-key vault is saved, enter the same 24 words to resume setup.
- **OPAQUE cache expiry mid-verification**: Another password step-up may be needed; scoped and clearly explained.

### Atomicity Requirement

Verification starts after the vault root exists and the identity bundle references its registered FHE key ID. The root, first wrapper, binding commitment, and public bundle fingerprint commit together. A recovery-key enrollment also needs a fresh session.

Registration compares the fingerprint with the submitted public and evaluation keys. The web server signs a reservation for the root's key ID, fingerprint, and expiration using a dedicated signing secret shared by the web and FHE services. The reservation lasts 10 minutes. The FHE service verifies it before writing keys and keeps each retirement record for 24 hours, longer than the lifetime of a reservation.

Creating the vault requires a browser session and passes the recovery-factor check. Wrapper changes use the same check in a browser session. Password reset with a valid email link and proof of the connected recovery key can replace the password wrapper without signing in first. The browser signs the write, owner, and expected root and credential versions with an Ed25519 key derived from the vault key using HKDF. The signature covers the ciphertext reference, wrapper, binding commitment, bundle fingerprint, and metadata that the request saves. The server stores only the public verification key and verifies the signature and both versions before changing the wrapper set. Removing a connected sign-in credential and its wrapper commits together, and ordinary wrapper changes must leave an unlocking method.

Password rotation commits the new OPAQUE record, its server-generated version, and any replacement wrapper together. The version changes even if the registration record is identical. An email-only password reset changes sign-in and leaves encrypted data locked if the old password was its only usable wrapper. A connected passkey can open the vault and authorize an authenticated password change. The recovery key can open the vault and supply proof for a new password wrapper. Every password change consumes outstanding reset links and ends other sessions in the password transaction. Session deletion denies pending CIBA requests and sends OIDC back-channel logout notifications after commit. A password set through a reset link keeps mailbox provenance even if a passkey confirmed the change.

When a recovery key authorizes passkey replacement, the verified passkey, its PRF wrapper, and the spend of the specific recovery verifier commit together. The recovery words can still open the vault after the verifier is spent.

## OAuth Flows

When a user authenticates to a Relying Party (RP) via OAuth, no step requires FHE key unwrapping. The RP receives identity claims from the user's already-verified identity bundle, not raw FHE-encrypted data. Custom auth methods (passkey, OPAQUE, SIWE) continue the OAuth flow explicitly after authentication, since they do not natively integrate with the OAuth provider plugin.

## Security Properties

### Server Cannot Decrypt

The server stores the encrypted FHE key bundle (ciphertext), the wrapped DEK, and the PRF salt (for passkey users). The server does not have the passkey PRF output (derived client-side), the OPAQUE export key (derived in PAKE, never transmitted), or the recovery key (generated and shown in the browser). The server cannot derive the KEK, cannot unwrap the DEK, and therefore cannot decrypt FHE keys.

### Replay Protection

DEK wrapping uses Authenticated Additional Data (AAD) binding the wrapped key to a specific secret ID, credential ID, and user ID. This prevents a wrapped DEK from being used with different secrets or users.

### FHE Ciphertext Integrity

Every FHE ciphertext stored in encrypted attributes includes an HMAC-SHA256 tag binding the ciphertext to its owner and attribute type. The tag is verified with timing-safe comparison on every read, preventing ciphertext swap attacks where an attacker substitutes one user's encrypted data with another's.

### FHE Public Bundle Fingerprint

The browser hashes the ordered SHA-256 digests of the public and evaluation keys. The server records the result on the vault root at creation. The browser checks it after opening the saved bundle. The web route and FHE service independently check it during key registration. See [Tamper Model](<../(architecture)/tamper-model.md#fhe-public-bundle-fingerprint>).

### Server-Side FHE Input Validation

The server never accepts client-encrypted values as FHE truth. FHE inputs are derived server-side from verified data (signed OCR claims, liveness scores). This prevents a hostile browser from submitting pre-computed ciphertexts that encode false attributes.

### Multi-Credential Support

The FHE key secret is the vault root, and its DEK is the vault key. Every unlocking credential (passkeys, the OPAQUE password, and an optional recovery key) has its own wrapper of the vault key. Every other vault secret, such as the sealed profile, is wrapped once under a KEK derived from the vault key, so a credential added later opens secrets stored before it and vice versa.

The recovery key is 256 bits of browser-generated entropy shown once as 24 BIP-39 words. Its KEK is HKDF-SHA256 with its own info string (`zentity:kek:recovery-key`). The server stores its wrapper and the SHA-256 of a verifier, which the browser derives from the key with another info string (`zentity:verifier:recovery-key`). The verifier lets the key confirm an account recovery (`POST /api/auth/recovery-key/verify`) without the server learning anything that opens the vault. A key that confirmed a recovery loses its verifier but still opens the vault; the recovery page then offers a new key.

On an account that holds a passkey, adding, replacing, or removing a passkey, password, or recovery-key wrapper, resetting the vault, and deleting the account need one of these: a user-verified passkey sign-in in the last 5 minutes (15 for the recovery key, which covers key generation after an enrollment sign-in), an account recovery in the last 10 minutes, or an email link on an account that has nothing else. An account recovery is one recovery code (an email link to an address verified before the sign-in, or the recovery key) plus the password, a wallet, or the other code; a password that a reset by email set never counts. Otherwise the server refuses with `REVERIFICATION_REQUIRED`, and the page asks the user to confirm with their passkey, or with the recovery proofs the session still lacks, and tries again. Accounts without a passkey need only their session, and a vault reset also needs a sign-in in the last 15 minutes.

## Related Documentation

- [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>) for data classification and privacy boundaries
