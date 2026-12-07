---
title: SSI Architecture
description: Self-sovereign identity architecture, credential issuance, and selective disclosure
---

Zentity's SSI architecture makes verification artifacts portable: credentials issued from ZK proofs and signed claims can be held in external wallets and presented to third-party verifiers without Zentity involvement. This document maps the credential lifecycle from issuance through selective disclosure to revocation, with the holder's control surface as the axis of variation.

## Executive Summary

Zentity issues **portable verifiable credentials** following OpenID standards while preserving the existing privacy model: no server-decryptable PII, passkey-secured secrets, and ZK/FHE-derived claims.

- **OIDC4VCI**: SD-JWT VC issuance through authorization-code and pre-authorized code grants.
- **OIDC4VP**: Presentation requests from verifiers; Presentation Exchange (PEX) support.
- **Derived claims only**: Credentials contain verification flags, not raw PII.
- **Snapshot-based issuance**: Credentials are issued from the account snapshot rather than from an ad hoc row selection.
- **Holder binding**: EdDSA proof JWT ties credentials to holder's cryptographic key.
- **Selective disclosure**: SD-JWT format lets users reveal only the claims needed.
- **Pairwise identifiers**: Different `sub` per relying party to prevent correlation.

This model enables external wallets to hold credentials and third-party verifiers to request presentations without Zentity involvement.

---

## SSI Trust Model

SSI operates through three roles forming a "trust triangle":

| Role | Actor | Responsibilities |
|------|-------|------------------|
| **Issuer** | Zentity | Verifies identity; issues signed credentials; never stores raw PII |
| **Holder** | User / Wallet | Controls keys via passkey; stores credentials; chooses what to reveal |
| **Verifier** | Relying Party | Requests presentations; validates signatures; verifies holder binding |

```mermaid
flowchart TD
  Issuer["ISSUER (Zentity)"]
  Holder["HOLDER (User)"]
  Verifier["VERIFIER (RP)"]

  Issuer -- "issues" --> Holder
  Issuer -- "trust" --> Verifier
  Holder -- "presents" --> Verifier
```

### Issuer (Zentity)

- Verifies user identity through document OCR, liveness detection, and face matching
- Issues SD-JWT verifiable credentials with derived claims only
- Signs credentials with issuer keys
- Never stores raw PII, only cryptographic artifacts

### Holder (User)

- Controls cryptographic keys via passkey, OPAQUE password, or Web3 wallet
- Stores credentials in wallet (internal or external)
- Chooses which claims to reveal during presentation
- Authorizes all disclosures explicitly

**Note on wallets**: The term "wallet" can refer to two distinct concepts:

1. **Credential wallet**: stores and presents verifiable credentials (SSI context)
2. **Web3 wallet**: signs transactions and can be used for authentication (Sign-In with Ethereum)

These are not mutually exclusive; a Web3 wallet user can also hold credentials in a credential wallet.

### Verifier (Relying Party)

- Requests credential presentations via OIDC4VP
- Validates holder binding and issuer signatures
- Verifies claims without contacting the issuer
- Cannot correlate users across presentations (pairwise identifiers)

### Flow overview

```mermaid
sequenceDiagram
  participant U as User
  participant Z as Zentity (Issuer)
  participant W as Wallet (Holder)
  participant V as Verifier

  U->>Z: Complete identity verification
  Z->>Z: Generate credential offer
  Z-->>W: Credential (SD-JWT VC)
  V->>W: Request presentation (OIDC4VP)
  W->>W: Select claims to reveal
  W-->>V: Presentation + holder binding proof
  V->>V: Validate signature + binding
```

---

## Credential Issuance (OIDC4VCI)

### Protocol

[OpenID for Verifiable Credential Issuance](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)

### Endpoints

| Endpoint | Purpose |
|----------|---------|
| `/.well-known/openid-credential-issuer` | Issuer metadata |
| `/.well-known/oauth-authorization-server` | Authorization server metadata |
| `/api/auth/oidc4vci/nonce` | Nonce endpoint: issues the `c_nonce` a holder proof must carry |
| `/api/auth/oidc4vci/credential` | Credential endpoint |

### Pre-authorized code flow

1. User completes identity verification (document + liveness + face match).
2. Server creates a pre-authorized offer for a registered wallet client.
3. Wallet scans QR or follows deep link.
4. Wallet authenticates and exchanges the code for a DPoP-bound JWT access token.
5. Wallet requests a fresh `c_nonce` from the nonce endpoint.
6. Wallet requests credential with a holder binding proof (`proofs.jwt`) that carries the nonce.
7. Server validates proof, generates SD-JWT VC, and returns it as `{ "credentials": [{ "credential": "..." }] }`. The credential carries no `sub`; it is bound to the holder through `cnf.jwk`.

### Authorization-code flow

The wallet uses PAR with PKCE and requests the credential scope or an authorization detail. Zentity shows the selected configurations and claims for fresh consent. The OAuth provider verifies the revocable JWT at every issuance request, and the issuer records one spend per grant and configuration.

### Credential type

- Identifier and scope: `identity_verification`
- VCT: `urn:credential:identity-verification:v1`
- Format: `dc+sd-jwt` (SD-JWT VC with selective disclosure)

---

## Credential Presentation (OIDC4VP)

### Protocol

[OpenID for Verifiable Presentations](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)

### Endpoints

| Endpoint | Purpose |
|----------|---------|
| `/api/auth/oidc4vp/verify` | Verify a presentation against a nonce the caller issued |
| `/api/auth/oidc4vp/response` | Receive a wallet's `direct_post` or `direct_post.jwt` response to a stored VP session |

### Flow

1. Verifier creates presentation request with required claims (DCQL query).
2. Wallet displays request to user.
3. User selects which claims to reveal (selective disclosure).
4. Wallet creates presentation with holder binding proof.
5. Verifier validates issuer signature, holder binding, and claims.

---

## Derived Claims

**Legend:** ✅ always included, ◐ included if verified, — never included.

| Claim | Included | Source | Notes |
|-------|----------|--------|-------|
| `verification_level` | ✅ | Server-computed | `none` \| `basic` \| `full` \| `chip` |
| `verified` | ✅ | Server-computed | Overall verification status |
| `document_verified` | ◐ | OCR signed claim | Document processed and validated |
| `liveness_verified` | ◐ | Liveness signed claim | Liveness detection passed |
| `face_match_verified` | ◐ | Face match signed claim | Face match threshold exceeded |
| `age_verified` | ◐ | ZK proof | Age proof generated and stored |
| `nationality_verified` | ◐ | ZK proof | Nationality membership proof stored |
| `identity_bound` | ◐ | ZK proof | Identity binding proof stored |
| `sybil_resistant` | ◐ | Dedup key | Sybil resistance verified |
| `chip_verified` | ◐ | Chip verification signed claim | NFC chip-verified (ZKPassport) |
| `sybil_nullifier` | ◐ | Bundle-owned seed + clientId HMAC | Per-RP pseudonymous nullifier derived from `nullifierSeed` on the account snapshot, gated by `proof:sybil` |
| `policy_version` | ✅ | Server-computed | Policy version used for verification |
| `issuer_id` | ✅ | Static | Zentity issuer identifier |
| `verification_time` | ✅ | Server-computed | ISO 8601 timestamp; credentials round it down to the start of the UTC day |
| Full name | — | — | Never included |
| Date of birth | — | — | Never included |
| Document number | — | — | Never included |
| Nationality | — | — | Never included |

**Important:** Credentials derive claims from existing verification artifacts (ZK proofs, signed claims). No new PII collection is required for credential issuance.

**Compliance derivation:** `verification_level` and all boolean check claims are computed at request time by a pure function with no DB access, taking ZK proofs, signed claims, and flags as input. There are no mutable boolean columns; values cannot be flipped by DB manipulation. See [Architecture: Compliance Derivation Engine](<../(concepts)/architecture.md#compliance-derivation-engine>) for the full check matrix.

**Validity contract:** issuance and RP-facing proof semantics read the account snapshot (`identity_bundles`) plus its `effectiveVerificationId`. Explicit revoke fans out to OIDC4VCI credential-status revocation through the shared validity pipeline. `stale` and `superseded` do not delete history; they tell relying parties to evaluate trust against the authoritative or fresher snapshot rather than against an older row alone.

---

## Holder Binding

Credentials are cryptographically bound to the holder's key to prevent theft and misuse.

### Mechanism

- **JWK Confirmation (`cnf.jwk`)**: Credential carries the holder's public key, as SD-JWT VC requires.
- **Proof JWT**: Holder signs a proof demonstrating possession of private key.
- **EdDSA (Ed25519)**: Efficient, secure binding signatures.

### Key custody options

| Option | Description | Use case |
|--------|-------------|----------|
| **External wallet key** | Wallet generates its own key pair | Standard OIDC4VCI flow; full interoperability |
| **Internal web wallet key** | Browser generates Ed25519 key via WebCrypto; encrypted with passkey PRF | Passkey-protected local wallet |

---

## Privacy Preservation

### Pairwise Subject Identifiers

Each relying party receives a unique opaque `sub` derived from the user ID, client ID, and a server secret, preventing cross-RP correlation. See [OAuth Integrations](<../(protocols)/oauth-integrations.md#pairwise-subject-identifiers>) for the derivation mechanism and sector identifier rules.

### Selective disclosure (SD-JWT)

Users reveal only the claims needed. The holder controls which disclosure keys are included in the presentation.

Verifiers must decode SD-JWT disclosures strictly: malformed disclosures, duplicate disclosed claim names, and duplicate JSON member names are rejected before holder keys are imported or KB-JWT verification proceeds. This keeps selective-disclosure parsing deterministic across verifier implementations.

### ZK proofs for predicates

For binary eligibility checks, ZK proofs reveal nothing beyond the answer:

| Predicate | Circuit | Revealed |
|-----------|---------|----------|
| Age ≥ 18 | `age_verification` | Yes/No only |
| Document valid | `doc_validity` | Yes/No only |
| Nationality in group | `nationality_membership` | Yes/No only |
| Face match ≥ threshold | `face_match` | Yes/No only |

---

## Relationship to Other Components

### How VCs connect to existing architecture

| Component | Relationship to VCs |
|-----------|---------------------|
| **ZK proofs** | VC claims like `age_verified` indicate a ZK proof exists |
| **FHE encryption** | `compliance_level` derives from FHE evaluations |
| **Signed claims** | Document, liveness, and face match claims feed VC issuance |
| **Evidence packs** | `policy_version` ties credentials to verification policy |
| **Passkey custody** | Internal wallet keys use same PRF-based encryption |

### What VCs do NOT replace

- ZK proofs (VCs package results, not replace the underlying proofs)
- Passkey-sealed profile (raw PII stays in vault, not in credentials)
- FHE ciphertexts (encrypted computation is separate from credential presentation)

---

## Standards Compliance

| Standard | Specification | Support |
|----------|---------------|---------|
| OpenID4VCI | openid-4-verifiable-credential-issuance-1_0 | Full |
| OpenID4VP | openid-4-verifiable-presentations-1_0 | Full |
| SD-JWT VC | draft-ietf-oauth-sd-jwt-vc | Full |
| Presentation Exchange | presentation-exchange-2.0.0 | Full |
| OAuth 2.0 | RFC 6749 | Full |
| PKCE | RFC 7636 | Required |

---

## Security Considerations

| Threat | Mitigation |
|--------|------------|
| Credential theft | Holder binding (`cnf.jwk`) prevents use without private key |
| Issuer impersonation | Issuer keys in JWKS; verifiers validate signatures |
| Replay attacks | Nonce in presentation; holder binding proof |
| Correlation | Pairwise identifiers; selective disclosure |
| Server breach | No PII in credentials; server holds only issuance metadata |

---

## Related Documentation

- [Attestation & Privacy Architecture](attestation-privacy-architecture.md) for data classification and storage boundaries
- [Cryptographic Pillars](<../(concepts)/cryptographic-pillars.md>) for ZK, FHE, commitments, key custody
- [OAuth Integrations](<../(protocols)/oauth-integrations.md>) for OIDC4VCI/VP endpoint details
