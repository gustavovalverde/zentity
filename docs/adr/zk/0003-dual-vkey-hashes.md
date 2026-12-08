---
status: "accepted"
date: "2026-01-05"
builds-on: "[ADR](0001-client-side-zk-proving.md)"
category: "technical"
domains: [zk, security]
---

# Dual vkey hashes for registry alignment and ops audit

## Context and Problem Statement

We need a stable identifier for circuit verification keys (vkeys) that works across registry/on-chain validation and internal operational monitoring. The registry flow expects a Poseidon2 field-based hash, while internal tooling already uses SHA-256 to derive circuit IDs and for quick byte-level comparisons.

## Priorities & Constraints

* Registry and on-chain compatibility
* Simple operational debugging and logging
* Low overhead for additional metadata

## Decision Outcome

Chosen option: compute and persist both Poseidon2 and SHA-256 vkey hashes.

We store `verificationKeyPoseidonHash` as the canonical registry-compatible identity and keep `verificationKeyHash` (SHA-256) for ops and auditability.

Verification records bind each accepted key to the circuit revision, verifier implementation, verification time, and freshness deadline. This allows operators to find identities that relied on a retired verifier. The verifier records the key it actually used. ZKPassport records use the validated registry manifest release. For Solidity verification, the contract key selector must match the manifest entry. The record stores that entry as lowercase `0x`-prefixed 32-byte hex and identifies the chain state used for the call. Version 2 records hash the proof bytes and ordered public inputs separately at the verifier boundary. The effective identity deadline incorporates evidence expiry and gates current compliance as well as scheduled stale transitions. The read model and sweep validate the stored UTC deadline in SQL before using it. A stale or superseded identity transition revokes the existing OID4VCI status entries. The status-list cache lifetime is five minutes. With per-issuance expiry support, the issuer rechecks the same evidence after status allocation and caps each credential at that evidence deadline. See [Verification evidence and retirement](<../../(protocols)/zk-architecture.md#verification-evidence-and-retirement>).

### Expected Consequences

* Slightly more compute at vkey derivation time and a small storage increase.
* Easier reconciliation with registry manifests and on-chain references.
* Maintains backwards compatibility with existing ops workflows and circuit IDs.

## Alternatives Considered

* Poseidon2 only (simpler storage but requires refactoring internal identifiers).
* SHA-256 only (breaks registry/on-chain alignment).
* Compute on demand (less storage, more runtime complexity).

## More Information

* Related changes: server verifier returns and persists both hashes.

## Revision history

* 2026-12-06. Record versioned Noir and NFC evidence and define when verifier retirement requires fresh proof.
* 2026-12-06. Bind version 2 evidence to verifier inputs and registry releases. Enforce evidence expiry at read time and preserve old records on renewal.
* 2026-12-06. Use the same deadline for proof claims, assurance, RP validity, and mirror tier. Canonicalize EVM key identifiers for retirement queries.
* 2026-12-06. Require canonical deadline parsing and invalidate prior OID4VCI status entries when new evidence supersedes the old verification.
* 2026-12-06. Share deadline validation across reads and sweeps. Bind OID4VCI signing to the evidence revision that supplied the claims when the issuer supports per-issuance expiry.
