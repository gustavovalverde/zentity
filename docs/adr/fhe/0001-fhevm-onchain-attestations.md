---
status: "accepted"
date: "2025-12-23"
builds-on: null
category: "business"
domains: [fhe, web3]
---

# FHEVM on-chain attestations

## Context and Problem Statement

We needed on-chain attestations that preserve privacy while allowing compliance checks on encrypted data. The contribution of each attestation to compliance checks is its coarse compliance level and blacklist flag. Decryption must remain wallet-gated.

## Priorities & Constraints

* Encrypt both attributes before wallet submission
* Wallet-gated decryption and user control
* Preserve auditability with public metadata

## Decision Outcome

Use fhEVM to store handles for the encrypted compliance level and blacklist flag. The registrar derives and encrypts both fields and signs an EIP-712 permit over their handles. The user submits the permit, consent, encrypted handles, and input proof from their wallet. Wallet signatures control decryption. Birth year and country stay off-chain.

### Expected Consequences

* Privacy-preserving on-chain compliance checks.
* Additional dependencies and network configuration (gateway, relayer).
* Requires careful UX for encrypted proof submission and access.

## Alternatives Considered

* On-chain plaintext attestations (privacy loss).
* Off-chain only attestations (limits Web3 use cases).

## More Information

* Commit: `ee8675a` (FHEVM integration)

## Revision history

* 2025-12-23. Adopted fhEVM with browser-side attestation encryption and wallet-gated decryption.
* 2026-12-06. Limited the registry to coarse compliance attributes and moved encryption to the registrar. The version 3 permit binds the ciphertext handles to the registrar's authorization and removes cleartext attributes from the transaction. The registry requires a nonempty proof to verify that the handles were generated for the registry and submitting wallet.
