---
status: "accepted"
date: "2025-12-30"
builds-on: "[ADR](0002-split-encryption-and-computation.md)"
category: "technical"
domains: [fhe, privacy]
---

# Credential-wrapped FHE key custody (client-owned keys)

## Context and Problem Statement

We need a privacy-preserving way to store FHE keys without the server ever holding plaintext client keys. The system must support multi-device access, credential-based recovery, and rotation without re-encrypting all data.

## Priorities & Constraints

* Server must never see plaintext client FHE keys
* Multi-device access with passkeys, passwords, or a recovery key
* Key rotation without re-encrypting ciphertexts
* Low friction for sign-up

## Decision Outcome

Chosen option: generate FHE keys in the browser and store them server-side as a credential-wrapped encrypted secret.

A KEK (derived from passkey PRF, OPAQUE export key, or recovery key via HKDF) wraps a random DEK, which encrypts the FHE key bundle. The server stores only the encrypted blob and per-credential wrappers (with `kek_source` indicating the method: `prf`, `opaque`, or `recovery_key`), and associates a `key_id` for FHE service registration.

A wallet signature never derives a KEK. ECDSA allows many valid signatures for one message, an EIP-712 signature names no requesting origin, and a signature is not secret once a page has seen it. A wallet-only account adds a passkey or a recovery key at the verification preflight, before its first FHE enrollment.

### Expected Consequences

* Server cannot decrypt client keys; user retains decryption control.
* Multi-device access becomes credential-based (passkey, password, or recovery key) instead of device-bound.
* Additional envelope/wrapper logic and metadata management on the client and server.
* Same encryption model works across all three vault credentials.
* Wallet-only users take one more step before verification: they add a passkey or write down a recovery key.

## Alternatives Considered

* Store plaintext keys client-side only (breaks multi-device access).
* Store plaintext keys server-side (violates privacy boundary).
* Use a single passkey-derived key without DEK wrapping (harder rotation/migration).
* Derive a KEK from a deterministic wallet signature over EIP-712 typed data (rejected: signatures are not guaranteed to repeat, are not bound to the requesting origin, and are not secret).

## More Information

* RFC: [docs/rfcs/0001-passkey-wrapped-fhe-keys.md](../../rfcs/0001-passkey-wrapped-fhe-keys.md)
* Architecture: [docs/(concepts)/architecture.md](../../(concepts)/architecture.md) (Passkey‑Wrapped Client Key Ownership)

## Revision History

* 2026-12-06: Wallet signatures no longer derive KEKs. The `wallet` KEK source is removed; wallet-only accounts add a passkey or a recovery key (`recovery_key`) before FHE enrollment.
