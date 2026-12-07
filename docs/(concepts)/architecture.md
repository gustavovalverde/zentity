---
title: System Architecture
description: Overview of how Zentity's services connect and how data flows through the system
---

Zentity's architecture separates proving (browser), verifying (server), and computing (FHE service) so that no single component handles both plaintext data and policy decisions. This document maps how services connect, how data flows between them, and what crosses each trust boundary, with the deployment context (Web2, Web3, agent) as the axis of variation.

## Architecture

### Components and Key Technologies

| Area | Technologies | Responsibility / Notes |
|---|---|---|
| Web UI + API | Next.js 16 (App Router), React 19, Node.js, pnpm, tRPC | Primary UI and orchestration layer with type-safe API routes. |
| ZK proofs | Noir, bb.js (Barretenberg), UltraHonk | Client-side proving in Web Workers; server-side verification. |
| Liveness + face match | Human.js + tfjs-node | Multi-gesture liveness and face match; the browser streams frames and the server runs detection and verification. |
| OCR | RapidOCR (PPOCRv5), python-stdnum | Document parsing, field extraction, and validation. |
| FHE and Web3 | TFHE-rs (Rust), fhEVM, Base mirror | Encrypted computation off-chain, encrypted on-chain attestation, and narrow public payment-time predicates. |
| Storage | SQLite (libSQL/Turso), Drizzle ORM | Privacy-first storage of commitments, proofs, and encrypted blobs. |
| Auth + key custody | Better Auth + WebAuthn + PRF + OPAQUE + Wallet (SIWE sign-in, EIP-712 keys) | Passkey, OPAQUE password, or wallet signature authentication; all three derive client-held keys for sealing secrets. |
| Verifiable credentials | OIDC4VCI, OIDC4VP, SD-JWT VC, DCQL, JARM | Credential issuance and wallet presentation via OpenID standards. |
| HAIP compliance | @better-auth/haip (DPoP, PAR, JARM, wallet attestation, DCQL) | High Assurance Interoperability Profile for regulated wallet integrations. |
| CIBA | @better-auth/ciba (backchannel auth, poll + ping modes) | Agent-initiated async authorization via email/push notification and user approval. |
| MCP identity server | Node.js, Hono, @modelcontextprotocol/server | HTTP/stdio MCP server with OAuth-authenticated identity tools (whoami, my_profile, my_proofs, check_compliance, purchase). |
| Observability | OpenTelemetry | Cross-service tracing with privacy-safe attributes. |

### System Diagram

```mermaid
flowchart LR
  subgraph Browser["User Browser"]
    UI["Web UI\nReact 19 + Next.js"]
    W["Web Worker\nZK Prover (Noir/BB)"]
    UI <--> W
  end

  subgraph Server["Next.js Server :3000"]
    API[/"tRPC + Auth API"/]
    BB["ZK Verifier\n(bb-worker)"]
    DB[("SQLite / Turso")]
    API <--> BB
    API <--> DB
  end

  subgraph Services["Backend Services"]
    OCR["OCR :5004\nRapidOCR"]
    FHE["FHE :5001\nTFHE-rs"]
  end

  subgraph Mobile["Mobile Device"]
    ZKP["ZKPassport App\nNFC + ZK Proofs"]
  end

  subgraph Agent["AI Agent"]
    MCP["MCP Client\n(OAuth + DPoP)"]
  end

  UI -->|"doc + selfie"| API
  MCP -->|"FPA/CIBA + DPoP"| API
  Mobile -->|"NFC proofs"| API
  API -->|"verifyZkPassportProofs()"| API
  API -->|"image"| OCR
  OCR -->|"extracted fields"| API

  UI -->|"private inputs"| W
  W -->|"proof"| UI
  UI -->|"submit proof"| API
  API -->|"verify"| BB

  API -->|"encrypt"| FHE
  FHE -->|"ciphertext"| API
  API -->|"encrypted attestation"| FHEVM["fhEVM Sepolia"]
  API -->|"mirror delivery"| BASE["Base Mirror\nisCompliant"]
```

---

## Cryptographic Foundation

Four cryptographic pillars (auth + key custody, ZK proofs, FHE, and commitments) interlock to eliminate plaintext data handling. This document focuses on flow and system boundaries; see [Cryptographic Pillars](cryptographic-pillars.md) for how the primitives bind together, [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>) for data classification, [ZK Architecture](<../(protocols)/zk-architecture.md>) for proof system design, and [Web3 Architecture](<../(architecture)/web3-architecture.md>) for on-chain attestation.

---

## Data Handling

We persist only the minimum required for verification and auditability:

- **Commitments and hashes** for integrity and deduplication
- **Encrypted attributes** (FHE ciphertexts)
- **Proof payloads** + public inputs
- **Passkey-sealed profile** (encrypted blob; client-decrypt only)
- **OPAQUE registration records** for password users (no plaintext or password hashes)
- **Account snapshot state** in `identity_bundles` (`validityStatus`, `effectiveVerificationId`, `verificationExpiresAt`, `nullifierSeed`, and other non-sensitive operational metadata)
- **Credential history** in `identity_verifications` (OCR and NFC verification rows, supersession lineage, and method-specific metadata)
- **Validity transition and delivery ledgers** in `identity_validity_events` and `identity_validity_deliveries`
- **Public Base mirror state** containing only wallet address, active mirrored attestation state, and numeric compliance level

### Key Custody

A two-layer encryption scheme (DEK wrapped by a credential-derived KEK) ensures the server stores only encrypted blobs it cannot decrypt. Users decrypt locally after an explicit credential unlock. See [FHE Key Lifecycle](<../(protocols)/fhe-key-lifecycle.md>) for the full key hierarchy and credential-specific derivation paths.

Raw document images, selfies, plaintext PII, and biometric templates are never stored. Full classification and storage boundaries live in [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>).

---

## Account Recovery

The server cannot unwrap any data key, so account recovery restores sign-in, not sealed secrets. A user who loses a passkey replaces it at `/recovery/passkey`; password users reset through `/recovery/password` and then reconnect the new password at `/recovery/vault`. In both cases the browser opens the vault with a credential the user still has, or with their recovery key (24 words generated and shown only in the browser), wraps the vault key for the new credential, and retires the lost one. When nothing the user holds can open the vault, the sealed profile and FHE keys are unrecoverable: the user starts over with new keys and re-verifies. Admin impersonation is disabled.

On an account that holds a passkey, a password, a mailbox, or a stolen session must not become lasting control. Adding a passkey, changing the email, the password, a wallet, the vault root, or the recovery key, linking or unlinking a social sign-in account, detaching a credential from the vault, removing a passkey, or deleting the account needs one of these in the same session:

- a user-verified passkey sign-in in the last 5 minutes;
- an account recovery in the last 10 minutes: one recovery code (an email link, or the recovery key) and one more proof (the password, a wallet sign-in, or the other recovery code);
- an email link alone, when the account has no password, wallet, or recovery key.

A password that a mailbox alone set, through a reset by email or an email link on an account with nothing else, never counts toward an account recovery, so a mailbox is still one factor, and a reset by email cannot add a password to an account that holds a passkey. A wallet linked in the last 7 days does not count. The wallet confirms inside the current session, as the password does, so it pairs with an email link. The server checks the recovery key without learning it: the browser derives a verifier from the key, and the server stores only that verifier's SHA-256. One account recovery adds one passkey, and a recovery key that confirmed a recovery can't confirm another until the user replaces it; it still opens the vault. The last passkey can be removed only from an account recovery. Sign-up completion sets the email and wallet only while the account is still anonymous. Each of these changes, and a password reset, is announced by email to the account's address (never to a placeholder address) and by web push where the user subscribed; an email change notifies the previous address. A notice of an added passkey links to a page where the user removes passkeys they don't recognize and signs out every other device.

---

## Graduated Disclosure Depth

Zentity supports two usage modes that share the same core cryptography but differ in what is disclosed.

**Non-regulated (age-gated / consumer apps)**

- The relying party receives **proofs only** (e.g., "over 18", "document valid").
- No PII is shared. Verification is local to the relying party.

**Regulated (banks / exchanges)**

- The user authorizes disclosure with a passkey.
- The client decrypts the sealed profile and **re-encrypts to the relying party**.
- The relying party receives **PII + proofs + evidence pack** as required by regulation.
- Zentity retains **cryptographic artifacts only**, not plaintext PII.

**ARCOM double anonymity** (pairwise flows)

Registered clients always get pairwise subject identifiers (`subject_type: "pairwise"`; registration refuses `"public"`), preventing cross-RP user correlation. In proof-only flows, additional ARCOM measures apply:

- Consent records deleted after authorization code issuance (transient linkage)
- Access token DB records deleted after JWT issuance
- Session IP/UA metadata scrubbed
- Opaque access tokens for Zentity's own endpoints; a JWT access token for an outside resource server carries a `sub` that is pairwise for its client and audience together

---

## Data Flows

### Sign-Up and Verification

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant UI as Web UI
  participant AUTH as Auth API
  participant API as tRPC API
  participant DB as SQLite
  participant FHE as FHE Service
  participant OCR as OCR Service

  Note over User,AUTH: Phase 1: Sign-up (account creation)
  User->>UI: Choose credential (passkey / password / wallet)
  alt Passkey or Password
    UI->>AUTH: ensureAuthSession() (lazy)
    AUTH-->>UI: Anonymous session
    UI->>AUTH: Create credential on anonymous user
  else Wallet (SIWE)
    UI->>AUTH: ensureAuthSession() (lazy)
    UI->>AUTH: signUp.siwe() signs the sign-up message, links the wallet
  end
  AUTH-->>UI: Session with credential
  UI->>API: completeAccountCreation
  API->>DB: On the anonymous account, set email (unverified) or wallet identity, clear isAnonymous, create identity bundle stub
  UI->>UI: Invalidate session cookie cache
  UI-->>UI: Redirect → /dashboard

  Note over User,FHE: Phase 1.5: FHE Enrollment Preflight
  User->>UI: Click "Start verification"
  UI->>UI: Confirm credential (PRF / wallet sig / password)
  UI->>UI: Generate FHE keys (TFHE WASM)
  UI->>API: Store encrypted secret + wrapper
  API->>FHE: Register public + server keys
  FHE-->>API: keyId
  API->>DB: Update identity bundle with fheKeyId
  API-->>UI: Enrollment complete

  Note over User,OCR: Phase 2: Identity verification (OCR path)
  User->>UI: Upload ID + selfie
  UI->>API: Submit document + liveness
  API->>OCR: OCR + parse (transient)
  OCR-->>API: Extracted fields
  API->>DB: Store verification row + commitments + signed claims
  UI->>UI: Generate ZK proofs (client-side)
  UI->>API: Store proofs
  API->>DB: Reconcile account snapshot + record validity transition
  API-->>UI: Verification complete (Tier progression)

  Note over User,FHE: Phase 2 (alt): NFC chip verification
  User->>UI: Select NFC chip method (ZKPassport)
  UI->>UI: Deep-link to ZKPassport mobile app
  Note right of UI: ZKPassport reads NFC chip, generates proofs on device
  UI->>API: passportChip.submitResult (proofs + nullifier)
  API->>API: verifyZkPassportProofs() (chip reads only, bb 5 or 6 by circuit version)
  API->>DB: Store verification row (method: nfc_chip)
  API->>DB: Reconcile account snapshot + record validity transition
  API->>FHE: Schedule FHE encryption (synthetic liveness 1.0)
  API-->>UI: Verification complete
```

**Password (OPAQUE) flow**

OPAQUE authentication uses a password-derived export key:

- Client performs OPAQUE registration and derives an **export key**.
- Export key → HKDF → KEK wraps/unlocks the DEK during verification preflight and other step-up flows.
- Server stores the OPAQUE **registration record** (no plaintext password).
- Secret wrappers are stored with `kek_source = "opaque"`.

**Wallet flow**

A wallet signs two different messages: a Sign-In with Ethereum (EIP-4361) message to authenticate, and an EIP-712 `KeyDerivation` message whose signature derives the KEK:

- Sign-in and sign-up sign a server-built EIP-4361 message with EIP-191 `personal_sign`. The message names the app origin from `NEXT_PUBLIC_APP_URL`, states its purpose (sign-in and sign-up differ), and carries a single-use nonce that expires five minutes after it is issued. The server accepts only the exact message it issued for that purpose, and verifies the signature as an ECDSA signature from the wallet's own key (EOA). A wallet prompt appears only after the user chooses wallet sign-in or sign-up.
- User signs the EIP-712 `KeyDerivation` message during verification preflight and vault unlock.
- At sign-up and at verification preflight, the wallet signs the same message twice and the signatures are compared, to reject clearly unstable signers before key wrapping.
- This check does not guarantee future wallet behavior across firmware/app changes or device migration, so wallet users should add a backup passkey.
- Signature bytes are processed through **HKDF-SHA256** to derive the KEK.
- The private key never leaves the wallet; the signature stays in the browser.
- Server stores the wallet address for account association.
- Secret wrappers are stored with `kek_source = "wallet"`.
- Supports hardware wallets (Ledger/Trezor) for enhanced security.

### Disclosure

Wallets can receive credentials and respond to presentation requests directly via OID4VP, bypassing the OAuth consent UI. The verifier creates a VP session with a DCQL query, signs a JAR JWT with x5c chain, encodes it as an `openid4vp://` QR code URI. The wallet presents an SD-JWT VP with KB-JWT binding, encrypted via JARM.

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant UI as Consent UI
  participant API as Zentity API
  participant DB as SQLite
  participant RP as Relying Party

  Note over RP,UI: OAuth authorize + consent
  RP->>UI: Redirect (scope: openid proof:identity identity.name)
  User->>UI: Approve selected scopes
  UI->>UI: Decrypt profile vault (passkey / password / wallet)
  UI->>API: Stage PII → ephemeral in-memory (5min TTL)
  API-->>RP: Auth code → tokens

  Note over RP,API: Token exchange
  RP->>API: POST /oauth2/token
  API-->>RP: id_token (proof + assurance only) + access_token
  RP->>API: GET /oauth2/userinfo
  API->>API: Consume ephemeral claims on first read
  API-->>RP: Identity PII + scope-filtered proof claims
```

Access tokens are sender-constrained with DPoP when the client presents a proof, and clients may push authorization requests through PAR. See [OAuth Integrations](<../(protocols)/oauth-integrations.md>) for protocol details.

### Agent Authorization (CIBA)

Agents and applications can request user authorization without a browser redirect via CIBA. The agent sends a backchannel request identifying the user; the user receives a push notification (with email fallback) and approves from the dashboard. If identity scopes are requested, the user unlocks their vault and PII is staged ephemerally for delivery via the userinfo endpoint. Poll and ping delivery modes are supported.

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant Agent as Agent
  participant AS as Zentity AS

  Agent->>AS: Backchannel authorize
  AS->>User: Push notification + email
  AS-->>Agent: { auth_req_id }
  Agent->>AS: Poll token endpoint
  AS-->>Agent: authorization_pending
  User->>AS: Approve (vault unlock if identity scopes)
  Agent->>AS: Poll token endpoint
  AS-->>Agent: { access_token, id_token }
  Agent->>AS: Userinfo (identity PII if scoped)
```

The access token includes an `act` claim identifying both the human and the agent. See [Agent Architecture](<../(architecture)/agent-architecture.md>) for host registration, session lifecycle, protocol composition, and security properties. See [OAuth Integrations](<../(protocols)/oauth-integrations.md>) for endpoints, scopes, and configuration.

---

## OCR + Liveness

**Document OCR**

- The OCR service extracts fields (name, DOB, document number, country) and validates formats.
- Images are processed transiently and never stored.
- Only derived claims and commitments return to the web app.

**Liveness + face match**

- The **client** captures camera frames and posts them to `/api/identity/liveness/frame`. It renders the challenge, quality, and gesture guidance (smile, head turns) the server returns.
- The **server** runs Human.js (tfjs-node) on every frame (`lib/identity/liveness/human/server.ts`), advances the challenge, and issues signed liveness/face-match claims.
- No detection model runs in the browser, so the server alone decides whether a gesture happened.

For detailed liveness policy and integrity guarantees, see [Tamper Model](<../(architecture)/tamper-model.md>) and [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>).

---

## Web3 Layer

Zentity can **attest verified identity on-chain** using fhEVM while keeping attributes encrypted. The registrar encrypts the compliance level and blacklist flag and signs the ciphertext handles. The user's wallet submits the attestation and authorizes access with explicit grants.

For payment-time and resource-server checks, Zentity also writes a narrow public Base mirror that exposes only `isCompliant(address,uint8)`, active mirrored attestation state, and numeric compliance level. The mirror is a delivery surface of the identity validity pipeline, not a second identity authority.

See [Web3 Architecture](<../(architecture)/web3-architecture.md>) and [ADR-0005](../adr/fhe/0005-base-compliance-mirror-for-payment-reads.md).

---

## Verifiable Credentials (SSI)

Zentity issues portable verifiable credentials following OpenID standards:

- **OIDC4VCI**: Authorization-code and pre-authorized code grants with DPoP-bound JWTs, immediate and deferred issuance, and status list revocation.
- **OIDC4VP**: DCQL presentation queries with `x509_hash` client_id, JARM encrypted responses, AKI-based trust filtering.
- **SD-JWT VC**: Selective disclosure with KB-JWT holder binding (holder key from `cnf.jwk`, signature, freshness).

External wallets can receive and hold credentials; third-party verifiers can request presentations without Zentity involvement.

Credentials contain only derived claims, never raw PII. Claims like `verified`, `age_verified`, and `verification_level` indicate verification status without exposing underlying data.

See [SSI Architecture](<../(architecture)/ssi-architecture.md>) for the complete Self-Sovereign Identity model.

---

## Account-Scoped Identity Model

Zentity models identity as one account-scoped snapshot plus credential history.

- `identity_bundles` is the current account snapshot. It stores the authoritative `effectiveVerificationId`, current `validityStatus`, the freshness deadline (`verificationExpiresAt`), and the bundle-owned `nullifierSeed` used for stable per-RP anti-abuse claims.
- `identity_verifications` is credential history. OCR and NFC credentials append here, and older authoritative rows can become explicitly superseded without being deleted.
- `reconcileIdentityBundle(userId)` is the only bundle reconciler. Verification lifecycle checkpoints call it to select the authoritative credential, compute freshness state, and preserve or reseed the RP nullifier seed according to bundle policy.
- `identity_validity_events` records immutable lifecycle transitions such as `verified`, `stale`, `revoked`, and `superseded`. `identity_validity_deliveries` tracks downstream effects such as credential-status updates, RP validity notice, CIBA cancellation, blockchain revocation delivery, and Base mirror writes.

This split is what lets OCR and NFC credentials coexist on one account without making disclosure, assurance, or operator reads re-rank raw rows ad hoc.

---

## State Durability & Shared Devices

- **Sign-up state** is local React state only (no DB, no cookies). Refreshing the page restarts the sign-up form. An anonymous session is created on load for the credential flow.
- **FHE enrollment state** is tracked server-side via `identity_bundles.fheKeyId`. Enrollment is resumable; if partial, the preflight re-checks completion criteria.
- **Verification progress and history** live in first-party DB tables keyed by user ID, with the current snapshot in `identity_bundles`, credential rows in `identity_verifications`, and supporting artifacts in drafts, signed claims, and ZK proofs.
- **Validity transitions and downstream delivery state** are durable and auditable through `identity_validity_events` and `identity_validity_deliveries`.
- **Profile data** lives in a credential-encrypted vault (`encrypted_secrets` + `secret_wrappers`), only decryptable client-side after a credential unlock.
- **Identity PII** is never stored server-side. At consent time, PII is staged ephemerally in memory (5min TTL) and consumed once through the userinfo delivery path. The user's profile vault is the only persistent PII source.

---

## Observability

- **Distributed tracing** via OpenTelemetry across Web, FHE, and OCR
- **Sign-up and verification spans** for step timing + duplicate-work signals
- **Privacy-safe telemetry** (hashed IDs only; no PII)

---

## Compliance Derivation Engine

Compliance is computed by a pure function (`deriveComplianceStatus`) that projects ZK proofs, signed claims, sybil signals, and humanity credentials onto **three orthogonal axes**. The function has no DB access, no mutable booleans, and no side effects.

### The three axes

| Axis | Question it answers | Source of truth |
|---|---|---|
| `identity` | Has the user's real-world identity been proven, and how strongly? | ZK proofs + signed claims + document/chip evidence |
| `humanity` | Has any external provider attested they are unique humans? | Active `humanity_credentials` rows (e.g. World ID) |
| `policy`   | What policy version applies, and which of the 7 canonical checks pass? | `verification_checks` table, materialized from the same pure function |

`identity.verified` is `true` only when every required check passes for the active verification path. `humanity.proven` is independent of identity verification — a user can be human-but-not-identified (Tier 1 with humanity), identified-but-no-humanity-credential (Tier 2/3 without humanity), or both. RPs compose policy by reading the axes they need.

### Identity-evidence strength (uint8 ladder for on-chain)

| `identity.strength` | uint8 | Criteria |
|---|---|---|
| `none` | `0` | No document or chip evidence |
| `documentary` | `1` | OCR document parse only |
| `documentary_full` | `2` | OCR + liveness + face-match + age all verified |
| `cryptographic_chip` | `3` | NFC chip read with strong cryptographic binding |

Humanity does NOT contribute to the on-chain numeric tier — it is exposed via separate OAuth scopes (`proof:humanity`, `proof:humanity:rp_unique`) and never aggregated into a single integer. This avoids the "what number do I write to a `uint8`?" question that arises when you collapse three axes into one scalar.

### The 7 Boolean Checks

Each check is derived from proof/claim existence, not stored boolean columns.

| Check | OCR path source | NFC chip path source |
|---|---|---|
| `documentVerified` | `doc_validity` ZK proof exists | Always `true` (chip is the document) |
| `livenessVerified` | `liveness_score` signed claim exists | `chip_verification` claim **type** present |
| `ageVerified` | `age_verification` ZK proof exists | `chip_verification` claim **type** present |
| `faceMatchVerified` | `face_match` ZK proof or `face_match_score` claim | `chip_verification` claim **type** present |
| `nationalityVerified` | `nationality_membership` ZK proof exists | `hasNationalityCommitment` flag |
| `identityBound` | `identity_binding` ZK proof exists | `chipNullifier` present |
| `sybilResistant` | Effective verified credential has an internal identity key | Effective verified credential has an internal identity key |

For NFC chip checks, only claim type presence matters; boolean payloads inside the claim are ignored. This prevents a malicious server from downgrading compliance by flipping a stored boolean.

### `birthYearOffset`

A privacy-preserving age representation: `currentYear - birthYear`. Validated to the range 0–255 (uint8). Stored in `identity_verifications` as a proof output, never client-supplied.

See [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>) for the full data classification table and [SSI Architecture](<../(architecture)/ssi-architecture.md>) for how compliance level feeds into verifiable credential claims.

---

## Identity Revocation

Identity revocation is part of the same validity pipeline that handles freshness and re-verification.

- Admin revocation, self-service revocation, and chain-ingested revocation all converge on the same validity transition boundary.
- The account snapshot in `identity_bundles` becomes `revoked`, clears `effectiveVerificationId`, and clears `nullifierSeed` so a later full re-verification can establish a new unlinkable seed.
- Credential history is preserved. Verification rows are retained for audit; current trust lives on the bundle snapshot and in the validity ledger.
- Downstream effects fan out through the delivery ledger: issued credential status updates, pending CIBA cancellation, RP validity notice, blockchain attestation revocation, and Base mirror revocation.

After revocation, the user's assurance posture drops, current proof claims stop reflecting a valid identity, and document-level dedup guards are released according to the current product policy.

---

## Storage Model

Database schema and table relationships are documented in [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>). The Drizzle schema is the authoritative source for column-level detail.
