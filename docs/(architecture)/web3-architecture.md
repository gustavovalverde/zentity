---
title: Web3 Architecture
description: Confidential chain hooks, encryption/decryption flows, and on-chain compliance
---

Zentity's Web3 layer keeps identity verification off-chain and uses the blockchain solely for encrypted attestation, encrypted compliance checks, and minimal public compliance mirroring. On-chain contracts never see plaintext identity data. The Base mirror stores only attested/unattested state and the current compliance level for `isCompliant(address,uint8)` reads.

The decision record for the public-read mirror is [ADR-0005: Base compliance mirror for payment-time reads](../adr/fhe/0005-base-compliance-mirror-for-payment-reads.md). This page describes the runtime architecture and operational flow.

## System Context

The registrar encrypts the compliance level and blacklist flag for the registry and the user's wallet. It signs an attestation permit over the two resulting ciphertext handles. The user's wallet submits the permit, consent signature, and encrypted attributes. Users authorize decryption and access via explicit grants. The following sections move from system context through the transition flow to Web3-specific mechanics.

### Key technologies

| Technology | Purpose |
|---|---|
| **Zama confidential chain** | Encrypted smart contract operations on Ethereum Sepolia |
| **Base Sepolia mirror** | Public, level-aware compliance reads for x402 and resource servers |
| **Reown AppKit** | Wallet connection UX |
| **Wagmi** | Wallet state + Ethereum hooks |
| **tRPC** | Type-safe API between frontend and backend |
| **viem** | Contract calls, transaction submission, and EIP-712 helpers |

### Key ideas

- **Encrypted on-chain state**: ciphertext handles only, no plaintext in contracts.
- **Registrar attestation encryption** binds the permit to the submitted ciphertext handles.
- **User-controlled access**: decryption and access are gated by user-authorized grants.
- **FHE-based compliance**: contracts evaluate policies on encrypted data.
- **Base mirror compliance**: contracts and resource servers can read `isCompliant(user,minLevel)` without learning underlying PII.

### Auth & session gating

- **Wallet connection ≠ session**: Reown AppKit connects a wallet, but it does not create a server session, and connecting never asks the wallet for a signature.
- **Wallet-as-auth**: a wallet can be the account's credential. After the user chooses wallet sign-in or sign-up, the server issues a Sign-In with Ethereum (EIP-4361) message naming the app origin (`/api/auth/sign-in/siwe/*`, `/api/auth/sign-up/siwe/*`), and the wallet signs it with EIP-191 `personal_sign`. A signed-in user can also confirm the wallet without starting another session (`/api/auth/wallet/siwe/verify/*`), which counts toward an account recovery.
- **Vault custody**: only a passkey, password, or recovery key can open the vault. A wallet-only account opens its encrypted data with a passkey or a recovery key that it adds at the verification preflight, before FHE enrollment.
- **Server gating**: Web3/FHE APIs require a Better Auth session and explicit credential unlock for encrypted payloads.

---

## Web2 to Web3 Transition

Zentity bridges traditional identity verification with privacy-preserving blockchain attestation.

### The two worlds

| Aspect | Web2 (Off-chain) | Web3 (On-chain) |
|---|---|---|
| **Purpose** | Collect and verify identity | Enforce compliance on encrypted data |
| **Data state** | Plaintext briefly; encrypted at rest | Encrypted throughout |
| **Trust model** | Trust Zentity backend | Trustless verification |
| **Storage** | Commitments and ciphertexts | Ciphertext handles |
| **Operations** | OCR, liveness, face match | Encrypted comparisons and policy checks |

### PoC limitations

| Limitation | Current state | Production requirement |
|---|---|---|
| Country codes | ~55 countries supported (EU, EEA, LATAM, Five Eyes, + 4 additional) | Full ISO 3166-1 coverage |
| Rate limiting | In-memory (resets on restart) | Redis or DB-backed |
| Liveness sessions | In-memory storage | Persistent storage (Redis/DB) |

Note: The attestation flow supports a demo mode that simulates successful submissions without on-chain transactions.

### Data flow

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant UI as Zentity Web App
  participant BE as Zentity Backend
  participant Verifier as OCR/Liveness Services
  participant Registrar as Registrar (Relayer)
  participant IR as IdentityRegistry
  participant CR as ComplianceRules
  participant ERC as CompliantERC20
  participant Mirror as IdentityRegistryMirror

  Note over User,Verifier: Phase 1 - Web2 Verification
  User->>UI: Complete verification flow
  UI->>BE: Submit document + liveness
  BE->>Verifier: OCR + liveness + face match
  Verifier-->>BE: Verified attributes
  BE->>BE: Store commitments + signed claims + encrypted attrs
  BE-->>UI: Verification complete

  Note over UI,IR: Phase 2 - Web3 Attestation
  UI->>UI: Connect wallet (Reown)
  UI->>BE: Request on-chain attestation
  BE->>Registrar: Encrypt compliance level and blacklist flag
  Registrar-->>BE: Signed permit, ciphertext handles, and input proof
  BE-->>UI: Permit and encrypted attributes
  UI->>IR: Submit attestWithPermit with wallet consent
  BE->>BE: Record chain-confirmed validity event
  BE->>Mirror: recordCompliance(user, numericLevel)

  Note over User,ERC: Phase 3 - Compliance-Gated Actions
  User->>IR: grantAttributeAccess(ComplianceRules, mask, purpose)
  User->>ERC: transfer(to, encAmount, proof)
  ERC->>CR: checkCompliance(user)
  CR->>IR: Read encrypted attributes (ACL-protected)
  CR-->>ERC: Encrypted compliance result

  Note over User,Mirror: Base/x402 public read path
  User->>Mirror: isCompliant(user, requiredLevel)
  Mirror-->>User: Public boolean
```

### What stays in Web2

- **Document OCR** and authenticity checks
- **Liveness and face match** scoring
- **ZK proof generation** (client-side)
- **Encryption** of sensitive attributes
- **Storage** of commitments, proofs, and evidence packs
- **Passkey-based key custody** for encrypted attributes

### What moves to Web3

- **Encrypted identity attributes** stored in smart contracts
- **ACL-gated access** to ciphertexts
- **Encrypted compliance checks** (no plaintext)
- **Optional encrypted asset transfers** (demo)
- **Public Base compliance mirror** for `isCompliant(user,minLevel)` reads
- **Confidential registry attributes** are limited to the compliance level and blacklist flag.

### Encryption boundaries

- **Web2**: Attributes are encrypted off-chain and stored as ciphertexts; only the user can decrypt.
- **Web3**: The registrar encrypts both attributes before signing. The registry stores ciphertext handles.
- **Access**: Users grant contracts explicit access via ACLs; decryption requires user authorization.

### Encryption points

1. The registrar encrypts and authorizes attestations with the Zama Node SDK. Local Hardhat uses the SDK’s cleartext test transport.
2. The browser encrypts user-initiated transfers with the Zama browser SDK.
3. Wallet addresses, transaction hashes, event metadata, and Base mirror attestation and level are public.

### Computation under encryption

```mermaid
flowchart LR
  A[Encrypted data] --> B[Compute on ciphertext]
  B --> C[Encrypted result]
```

The confidential chain never sees plaintext. Compliance checks execute directly on encrypted attributes.

### Access control model

Each ciphertext handle has an ACL that controls who can read or decrypt encrypted state.

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant IR as IdentityRegistry
  participant ACL as ACL
  participant CR as ComplianceRules

  Note over User,ACL: Phase 1 - User grants access
  User->>IR: grantAttributeAccess(ComplianceRules, mask, purpose)
  IR->>ACL: Allow CR to read user ciphertexts
  ACL-->>IR: Updated
  IR-->>User: AccessGranted event

  Note over CR,IR: Phase 2 - Compliance can query
  CR->>IR: Read encrypted attributes
  IR->>ACL: Check access
  ACL-->>IR: Allowed
  IR-->>CR: Ciphertext handles
```

| State | Can transfer | Can read own data | Compliance can check |
|---|---|---|---|
| Not attested | No | No | No |
| Attested, no grant | No | Yes | No |
| Attested + granted | Yes | Yes | Yes |

### Silent failure pattern

Compliance checks do not revert when failing. Instead, they return an encrypted "false" that results in a zero-value transfer. This avoids leaking compliance status on-chain.

UI implications:

- A transaction can succeed while transferring zero.
- The UI must verify balance changes to detect failures.
- Users should grant access and verify attestation status before transferring.

### Operational responsibilities

- **Users**: complete Web2 verification, attest on-chain, grant access before transfers.
- **Operators**: deploy contracts, set authorized callers, configure registrar keys.
- **UI integrators**: check attestation and access status before enabling transfers.

### Integration checklist

- Verify Web2 proofs and signed claims before enabling Web3 attestation.
- Ensure the wallet is connected to the target network with gas available.
- Ensure the user has a Better Auth session; connecting a wallet does not create one.
- Require a passkey PRF unlock before generating or decrypting encrypted payloads.
- Confirm the registrar keys and contract addresses are configured.
- Confirm ACL grants are issued for required contracts.
- Validate disclosure flows against the evidence pack schema.

Configuration details (network endpoints, contract addresses, registrar keys) are environment-specific and managed through deployment configuration.

### Common failure modes

- **Transfers** succeed but move zero because access was not granted.
- **Attestations** fail because registrar configuration is missing.
- **Compliance checks** fail due to incorrect attribute encoding.

### Security model (public vs encrypted)

Encrypted:

- Compliance level and blacklist flag
- Compliance results and encrypted balances

Public:

- Wallet addresses and transaction existence
- Contract interactions and event metadata
- Gas usage
- Base mirror attested/unattested status and numeric compliance level

---

## High-Level Architecture

```mermaid
graph TB
  subgraph Client["Client (Browser)"]
    UI[React UI]
    SDK[Zama SDK]
  end

  subgraph Backend["Backend (Next.js)"]
    API[API Routes]
    REG[Registrar]
    DB[(SQLite)]
  end

  subgraph Chain["On-chain confidential contracts"]
    IR[IdentityRegistry]
    ACL[ACL]
    CR[ComplianceRules]
    ERC[CompliantERC20]
  end

  subgraph OffChain["Off-chain FHE"]
    GW[Zama Relayer]
    KMS[Key Management Service]
    FHE[FHE Coprocessor]
  end

  UI --> SDK
  UI --> API
  API --> REG
  API --> DB
  REG --> IR
  IR --> ACL
  CR --> IR
  ERC --> CR
  SDK --> GW
  GW --> KMS
  FHE <--> Chain
```

---

## On-Chain Data Flow

```mermaid
flowchart TD
  User["User Wallet + Zama SDK"]
  Registrar["Backend Registrar"]
  AttIn["Encrypted attestation inputs"]
  EncIn["Encrypted transfer inputs"]

  User -- "Encrypt transfer" --> EncIn
  Registrar -- "Encrypt attributes and sign permit" --> AttIn
  AttIn --> User
  User -- "Submit permit, consent, and encrypted inputs" --> IR["IdentityRegistry"]
  EncIn --> ERC["CompliantERC20"]

  IR -- "Stores encrypted attrs" --> IRState["Compliance level and blacklist flag"]
  IR -- "ACL grants" --> ACL
  ERC --> CR["ComplianceRules"]
  CR --> IR
  CR -- "Encrypted result" --> ERC

  User -- "grantAttributeAccess" --> IR
```

**Key points**:

- **Attestation permits** commit to both ciphertext handles. Each input proof is scoped to the registry and the user’s wallet.
- **Wallet-initiated operations** use the client-side Zama SDK.
- **Sepolia confidential contracts** operate on ciphertext handles.
- **Access is explicit**: users grant contract-level access to their ciphertexts.

---

## Provider Hierarchy

```mermaid
graph TD
  A["QueryClientProvider\n(TanStack Query)"] --> B["TRPCProvider\n(tRPC client)"]
  B --> C["Web3Provider"]
  C --> D["WagmiProvider\n(wallet state)"]
  D --> E["ConfidentialChainProvider\n(Zama SDK)"]
  E --> F["Application Components"]
```

### Provider responsibilities

| Provider | Purpose |
|---|---|
| `QueryClientProvider` | Shared cache for tRPC + Wagmi, mounted by `TrpcProvider` |
| `TRPCProvider` | Type-safe API client; components read it with `useTRPC()` |
| `Web3Provider` | Initializes AppKit and the wallet config |
| `WagmiProvider` | Wallet connection state + hooks |
| `ConfidentialChainProvider` | Manages Zama SDK lifecycle, encryption, decryption, and relayer access |

## SDK Lifecycle States

| State | Meaning |
|---|---|
| `not_connected` | No wallet connected or SDK not initialized |
| `initializing` | On Sepolia, the SDK is fetching the network FHE encryption key through the relayer. On local Hardhat, which runs in cleartext mode, the app is reading the gateway EIP-712 domain from the node's FHEVM verifier contracts |
| `ready` | SDK is usable for encryption/decryption |
| `error` | Initialization failed |

## Client-Side Encryption Flow

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant C as React Component
  participant H as useConfidentialChain
  participant SDK as Zama SDK
  participant S as Smart Contract

  User->>C: Enter value
  C->>H: encryptTokenAmount()
  H->>SDK: encrypt(contractAddress, userAddress, values)
  SDK-->>H: encryptedValues + inputProof
  H-->>C: encrypted inputs
  C->>S: submit(encryptedValues, inputProof)
```

## Decryption Flow

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant C as UI Component
  participant H as useConfidentialChain
  participant W as Wallet
  participant G as Gateway
  participant K as KMS

  User->>C: Click "Decrypt"
  C->>H: decrypt()
  H->>W: Request signature (EIP-712)
  W-->>H: Signature
  H->>G: decryption.decryptValues(encryptedValues, signature)
  G->>K: Verify + re-encrypt to user
  K-->>G: Re-encrypted ciphertext
  G-->>H: Encrypted response
  H-->>C: Plaintext values
```

## Attestation Flow

```mermaid
sequenceDiagram
  autonumber
  actor User
  participant UI as Dashboard
  participant API as Backend
  participant DB as SQLite
  participant REG as Registrar
  participant BC as IdentityRegistry

  User->>UI: Request on-chain attestation
  UI->>User: Request wallet consent signature
  UI->>API: Request registrar permit with signed consent
  API->>DB: Validate verified identity and eligibility
  API->>BC: Read wallet revision and registry nonce
  API->>REG: Encrypt for registry and wallet, then sign the handles
  REG-->>API: Permit and encrypted attributes
  API->>DB: Store the permit digest and authorized consent
  API-->>UI: Permit and encrypted attributes
  UI->>BC: Submit attestWithPermit with permit, consent, and encrypted attributes
  BC-->>UI: Broadcast hash
  UI->>API: Report the hash to prompt a scan
  API->>BC: Read finalized registry events
  API->>DB: Bind the issuance by the permit digest from the event
```

The connected wallet must be linked to the account. Sign-In with Ethereum sign-up links the wallet. If you already have an account, choose **Link wallet** on the attestation page and sign the link request. Linking is a recovery factor change and follows the account's recovery confirmation rules. After linking, register with a passkey session or a Sign-In with Ethereum session for that wallet.

An account can have one open permit per issuing registry. The registrar reads the wallet's registry revision and permit nonce at the same block, verifies the wallet's consent, and signs a permit for that nonce. The issuance records the wallet, chain, issuing registry, authorizing verification, the signed EIP-712 permit digest, and the authorized consent. The registrar signature covers the digest of the submitted consent fields. The registry checks that digest before accepting the permit.

The wallet can report its broadcast hash to prompt a scan. A fee replacement or a lost browser response follows the same confirmation path. The finalized `IdentityAttested` event carries the wallet, attestation ID, and signed permit digest. Ingestion uses that digest to bind the event to the stored issuance. This also covers a forwarded consumption when a later call in the same block overwrites the wallet’s registry state.

The dashboard shows **Submitted, waiting for finality** and the reported transaction after the wallet reports a broadcast. A newer reported permit can appear alongside the current confirmation. With an open permit and no report, the dashboard shows that the wallet has yet to send the transaction. Sepolia confirmation and expiry can lag mining by several minutes. Local Hardhat treats its latest block as finalized. A cancellation or revert leaves the permit open until the finalized timestamp for its issuing registry passes the signed deadline. The registrar caps that deadline at the earlier of the verification expiry, consent expiry, and one hour after the latest block, and requires at least five minutes to submit.

Ingestion stores a height, hash, and most recent scan failure for each issuing registry. Ingestion and registrar reconciliation share a finalized height floor for each chain and reject older snapshots. A registry read used for cleanup must reach the issuance’s own block. If a node reports a different hash at an already finalized height, ingestion logs the mismatch and stops that registry’s scan. Ingestion owns issuance status and uses finalized events and finalized time to update it. Reconciliation records transactions and checks registry state without changing status. A registry stays scheduled while it has live local issuances. Other registries continue scanning and expiring permits. Permit issuance checks the selected registry’s cursor. Use `admin.ingestChainRevocations` to scan from a chosen height without skipping unprocessed finalized blocks.

The permit and the consent receipt use EIP-712 domain version `3`. Consent covers both attributes with mask `0x0C`. Attribute grants support compliance checks (`0`), transfer gating (`1`), and audits (`2`). For Sepolia, deploy a fresh version 3 registry and matching compliance contracts. Before enabling the new deployment, reset the production test database and apply the current schema. This reset includes `blockchain_attestations`, `attestation_evidence`, `identity_validity_source_cursors`, `finalized_network_heads`, `registrar_transactions`, and `registrar_mint_reservations`. Earlier permit hashes, statuses, and cursors refer to the earlier registry interface. Set `CONFIDENTIAL_CHAIN_IDENTITY_REGISTRY`, `CONFIDENTIAL_CHAIN_COMPLIANCE_RULES`, and `CONFIDENTIAL_CHAIN_COMPLIANT_ERC20` to those addresses. The Sepolia deployment configures the app registrar as the token minter.

### Revocation flow

A validity transition records the desired revocation for the affected issuances. Credential status updates, CIBA cancellation, and RP notices use validity deliveries. A periodic registrar pass compares the desired revocation with finalized state on the original issuing registry. It uses `revokeIdentityForAttestation` to guard the write by the receipt-derived ID. The mirror uses the equivalent generation guard. A revocation belonging to an older verification preserves the current account snapshot.

The registrar allocates from the finalized account nonce and its own reserved sequence. An unowned gap stops allocation for that registrar and raises an alert. The registrar saves every signed variant before broadcasting and recovers outstanding reservations before reading contract state for new writes. A finalized receipt for a recorded hash supplies the transaction outcome. A consumed nonce without a recorded receipt settles as externally consumed. Reconciliation then recomputes the desired registry and mirror state. `admin.retryPendingRevocations` runs the same pass on demand.

A mint request returns the account’s open reservation immediately. Each signed or terminal reservation counts once toward the per-network limit. An unsigned mint queued after a transient error uses no slot. The dashboard polls the server’s latest reservation for its outcome and any recorded mined hash. Every attempt uses the same on-chain mint ID, recipient, and amount. The worker reads the finalized payload commitment both when settling a nonce and before signing a new attempt. A match confirms the mint. A mismatch fails it and raises an alert. A zero commitment leaves it pending for a fresh nonce unless the finalized supply proves the requested amount cannot fit. Before the first saved attempt, only a decoded permanent token revert can fail the mint based on estimation. Other errors leave it queued with backoff.

A transaction that stalls for 12 finalized blocks is replaced at the same nonce with higher EIP-1559 fees. The registrar increases both the maximum fee and tip by at least 25%, or by the replacement minimum of 10% plus 1 wei if that is larger. If the cap blocks the bump, the registrar logs the reservation and tries to recover the newest non-rejected variant. If every variant was rejected, it retries the original signed bytes with a 12-finalized-block backoff. Set `REGISTRAR_MAX_FEE_PER_GAS_WEI` to configure the cap, which defaults to 100 gwei.

Deleting an account detaches its live issuances and erases their verification and receipt data. Registry reconciliation purges a detached terminal issuance once a current finalized read shows that its ID is inactive. When the mirror is enabled, cleanup also checks that the mirror no longer holds the detached issuance’s generation. An open permit retains its digest and deadline through consumption or expiry so a late broadcast can also be revoked.

### Base mirror flow

The mirror registrar derives compliance from an issuance only while its ID is active in its issuing registry. A successor registry event marks earlier confirmations as superseded. The mirror records the generation associated with each successful compliance write so a successor generation permits cleanup of a detached issuance. If the wallet has no remaining confirmed issuance or the current verification lacks valid compliance evidence, the desired state is revoked. Each pass reads the finalized Base Sepolia mirror state and sends a write only when it differs. A pending compliance write must settle before the registrar can send a revocation for the same wallet.

A disabled, unreachable, or unobserved issuing registry leaves its wallet’s mirror state unknown. New mirror reservations wait for a finalized read that reaches the issuance block and the source chain’s stored height. The registrar continues settling or recovering existing reservations while their source is unavailable. In the reservation transaction, it rechecks the source rows and heights and recomputes the exact prepared call from current verification evidence and the database clock. The reservation records the source heights, including for a revocation with no eligible issuance. A source change after the reservation commits can briefly leave the mirror stale. The next reconciliation corrects it after the reserved transaction settles.

The checked-in Base Sepolia deployment artifact lists the earlier interface. The contract repository’s release commands deploy fresh Sepolia contracts and upgrade the Base Sepolia mirror proxy in place. Use the regenerated deployment manifests for release validation and app configuration.

### x402 Proof-of-Human presentation

An x402 merchant that requires a verified human advertises it in its `402 Payment Required`, and an agent answers with a merchant-bound Proof-of-Human token beside the payment:

```text
HTTP/1.1 402 Payment Required
WWW-Authenticate: DPoP algs="ES256"
PAYMENT-REQUIRED: <base64 JSON>
```

```json
{
  "x402Version": 2,
  "resource": { "url": "https://merchant.example/api/x402/access?resourceId=verified-identity" },
  "accepts": [ { "scheme": "exact", "network": "eip155:84532", "amount": "1",
                 "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "payTo": "0x...",
                 "maxTimeoutSeconds": 300, "extra": { "name": "USDC", "version": "2" } } ],
  "extensions": {
    "auth-hints": { "info": { "authRequirements": [ { "acceptIndexes": [0], "methods": [
        { "type": "oauth2", "tokenType": "DPoP",
          "authorizationServer": "https://app.zentity.xyz/api/auth",
          "tokenEndpoint": "https://app.zentity.xyz/api/auth/oauth2/token" } ] } ] },
      "schema": { } },
    "zentity": { "info": { "minIdentityStrength": "documentary_full" }, "schema": { } }
  }
}
```

- `resource.url` is the absolute URL of the resource, so the agent can check it is on the origin it called, and the approval names that merchant.
- `zentity.info.minIdentityStrength` is `documentary`, `documentary_full`, or `cryptographic_chip`. A resource that also checks the Base mirror adds `identityRegistryMirror`; agents do not use such a resource, and the merchant refuses an agent token for it with `401 invalid_token`.
- The agent retries with `PAYMENT-SIGNATURE`, `Authorization: DPoP <poh>`, and a DPoP proof by the key it generated for this purchase. The payment payload carries no Zentity token, so the facilitator never sees one.
- The merchant checks the token and the proof, the identity strength, that the approved requirement equals its own and the payment's for this URL, the facilitator's `/verify`, the token's single use, and only then settles. `@zentity/sdk/rp` runs these checks (`verifyProofOfHumanPresentation`, `assertIdentityStrength`, `assertApprovedRequirement`, `recordProofOfHumanUse`).
- Amounts are atomic units of a registered asset (Base Sepolia USDC only). The agent's own wallet pays; Zentity does not sign or limit the payment, and the payer address links the user across merchants until payments are signed through Zentity's agent wallet.

The token's claims and lifetime are in [Proof of Human](<../(protocols)/oauth-integrations.md#proof-of-human>), and the decision in [ADR privacy/0016](../adr/privacy/0016-proof-of-human-audience-binding.md).

---

## Data Privacy Model

1. **Identity verification** happens off-chain (OCR, liveness, face match).
2. **Attestation attributes** are encrypted by the registrar for the target registry and wallet. The registry requires a nonempty input proof.
3. **Ciphertext handles** are stored on-chain (no plaintext).
4. **Compliance checks** operate on ciphertexts (no decryption in contracts).
5. **Attestation metadata** includes a proof set hash and numeric policy version. Zentity writes the policy hash to the attestation evidence at permit issuance.
6. **User decryption** requires explicit authorization (signature-based). The Zama SDK keeps decrypted values, its transport key pair, and the decryption permit in memory only, so nothing decrypted reaches browser storage and a page reload asks for a new signature.

---

## Privacy & Access Control Patterns

- **Encryption boundaries**: data is encrypted before it touches the chain and remains encrypted throughout contract execution.
- **ACL-gated access**: ciphertext handles are readable only by approved contracts.
- **User-authorized decryption**: decryption requires explicit user authorization.
- **Silent failure**: compliance checks avoid leaking policy details when access is missing.

See [Tamper Model](tamper-model.md) for integrity controls and [Attestation & Privacy Architecture](attestation-privacy-architecture.md) for data classification.

---

## How This Fits the Web2 Flow

Web2 performs **collection + verification**; Web3 performs **encrypted attestation + compliance checks**.

- Web2 stores **commitments, proofs, and encrypted attributes**.
- Web3 stores **encrypted attestation handles + public metadata**.

The end-to-end transition is captured in the Web2 to Web3 Transition section above.
