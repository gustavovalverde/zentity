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
- **Wallet-as-auth**: a wallet can be the account's credential. After the user chooses wallet sign-in or sign-up, the server issues a Sign-In with Ethereum (EIP-4361) message naming the app origin (`/api/auth/sign-in/siwe/*`, `/api/auth/sign-up/siwe/*`), and the wallet signs it with EIP-191 `personal_sign`. A signed-in user can also confirm the wallet without starting another session (`/api/auth/wallet/siwe/verify/*`), which counts toward an account recovery. This is separate from the EIP-712 `KeyDerivation` signature that wraps the user's keys.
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
  UI->>API: Request registrar permit
  API->>DB: Validate verified identity
  API->>REG: Encrypt for registry and wallet, then sign the handles
  REG-->>API: Permit and encrypted attributes
  API-->>UI: Permit and encrypted attributes
  UI->>UI: Request user consent signature
  UI->>BC: Submit attestWithPermit with permit, consent, and encrypted attributes
  BC-->>UI: txHash
```

The connected wallet must be linked to the account. Sign-In with Ethereum sign-up links the wallet. If you already have an account, choose **Link wallet** on the attestation page and sign the link request. Linking is a recovery factor change and follows the account's recovery confirmation rules. After linking, register with a passkey session or a Sign-In with Ethereum session for that wallet.

Each permit creates an issuance record for the wallet, chain ID, issuing registry address, and verification used to authorize it. The registrar reads the registry status and nonce at the same block and signs that nonce. The wallet submission identifies the issuance, and Zentity records consent and confirmation against its verification. Chain ingestion matches the issuing registry, issuance commitment, and registry attestation ID. Each registry has its own event cursor.

The dashboard ranks issuances within the configured registry. It checks every outstanding submission for the network, even when it already displays a confirmed issuance. A reverted submission fails as soon as its receipt is available. A submission with no receipt becomes retryable after 15 minutes. Its permit can still be mined before it expires, and Zentity keeps tracking it for revocation. A registry read error leaves the submission pending for another check. Each account can start up to five registrar encryptions per minute per app instance.

A permit expires at the earlier of the verification deadline and one hour after the latest block timestamp. The registrar requires at least five minutes to submit, so re-verify your identity if the evidence has expired or is about to expire.

The permit and the consent receipt use EIP-712 domain version `3`. Consent covers both attributes with mask `0x0C`. Attribute grants support compliance checks (`0`), transfer gating (`1`), and audits (`2`). For Sepolia, deploy the version 3 registry and its matching compliance contracts. Set `CONFIDENTIAL_CHAIN_IDENTITY_REGISTRY`, `CONFIDENTIAL_CHAIN_COMPLIANCE_RULES`, and `CONFIDENTIAL_CHAIN_COMPLIANT_ERC20` to those addresses.

### Revocation Flow

On-chain attestation revocation is one delivery target of the canonical validity pipeline, not a separate business flow:

1. A revoke transition updates the current account snapshot and appends one `identity_validity_events` row.
2. The transition queues credential-status updates, CIBA cancellation, RP validity notices, and the first batch of on-chain revocations. Each batch reads the current issuance state and queues eligible issuances without an existing delivery for the event. This covers previous wallets and issuances that become active while a chain event is on hold.
3. The worker checks the issuing registry for the matching attestation before sending the revocation. A registry address change leaves work for the previous registry on hold until that registry is available for reconciliation.
4. The worker checks for a mined issuance before considering permit expiry or nonce consumption. An expired permit may have mined before its deadline without a transaction hash recorded in Zentity.
5. The same delivery framework handles retries and operator visibility; `admin.retryPendingRevocations` is an operational convenience, not a second revocation architecture.

Chain-originated revocations and confirmations also feed back through the same validity pipeline, so "confirmed on chain," "revoked on chain," and "valid in product" converge on one lifecycle model.

When a chain revocation belongs to a historical verification, Zentity queues revocations for that verification's issuances and preserves the current account snapshot. Revoking the effective verification also retires the account's active humanity credentials.

On legacy issuing registries and Base mirrors, the worker logs that an address-only revoke can clear a replacement mined between the final read and transaction execution.

### Migrate and reconcile existing issuances

Run `pnpm db:push` from `apps/web`. Before changing registry configuration, set `TURSO_DATABASE_URL` to the same database and run the registry backfill with the deployment's original network, chain, and registry mappings. For example, for a local Hardhat deployment, set `ISSUING_REGISTRY` to the deployed registry address and run:

```bash
pnpm exec tsx scripts/backfill-attestation-registries.ts \
  "[{\"networkId\":\"hardhat\",\"chainId\":31337,\"registryAddress\":\"$ISSUING_REGISTRY\"}]"
```

The backfill updates rows whose registry address is missing. If a network already used several registries, establish each row's issuing registry from deployment or transaction records before assigning it. The ingress cursor starts independently for each registry. Use `admin.ingestChainRevocations` with `fromBlock` to replay revocations that predate the normal lookback.

An observed registry entry can bind a single previously confirmed legacy row for that wallet and registry. The app selects the permit ABI from the transaction selector. The app identifies a mined issuance using the attestation event in its receipt. It recovers the event's ID from the registry counter and later issuance events in the same block. When the wallet's active ID has changed, a revocation for the original receipt leaves the active issuance in place. A successful receipt with unreadable calldata goes on hold as `receipt_unmatched`. A legacy issuance stays on hold when the worker cannot tie it to the verification being revoked. The app logs holds and saves observed revocations before advancing the cursor. Use `admin.listAttestationReconciliationHolds` with `kind: "issuances"` or `kind: "chain_revocations"` to list outstanding work. Use the last returned ID as `afterId` to continue a listing.

Before resolving a hold, verify the historical evidence that ties the account and verification to the issuance. Legacy timestamps cannot establish which verification authorized a reused row. If a held chain revocation lacks the commitment or registry attestation ID, record the missing fields on the held event after you verify them. Sign in as an admin and call `admin.resolveAttestationReconciliation` with the `issuanceId`, the proven `verificationId`, and an `evidenceReference` such as an internal case ID. The resolution record keeps the admin ID, evidence reference, binding, time, and IDs of deliveries closed as not applicable.

- For `legacy_ambiguous` or `legacy_unmatched`, use `kind: "verification_binding"`. Include `registryEntry` with the verified `commitment` and decimal, nonzero uint256 `chainAttestationId` when you need to pin a mined issuance. An attestation ID can identify only one issuance on a given chain and registry, across all wallets.
- For `receipt_unmatched`, verify the successful receipt and its registry entry independently. Use `kind: "receipt"` with the receipt's `txHash` and the verified `registryEntry`. On refresh, Zentity checks the successful receipt and the current registry attestation ID and commitment using the recorded resolution.

Before closing deliveries, Zentity reads the issuing registry for the issuance's wallet at the recorded block if available, or at the latest block. A contradictory ID or commitment blocks the resolution. If the wallet has no active entry, an asserted ID must be at or below the registry's latest issued ID at that block. The registry exposes the proof-set commitment for the wallet. The evidence you supply must link that commitment to the application's verification ID. When the registry has no matching evidence, set `allowOperatorAssertion: true` only after independently establishing the binding. The audit record identifies whether the resolution rests on the registry read or on the operator assertion alone. A failed registry read blocks resolution.

A later validated receipt can add registry fields to an existing verification binding. You can also repeat the binding with the same `verificationId` and a matching `registryEntry`. Zentity appends the new evidence and preserves the original resolution. A delivery for another verification closes when the revocation did not cover the bound verification. If the bound verification was revoked by that event, run `admin.retryPendingRevocations` to process the pending delivery.

The next ingress pass applies a resolved chain revocation to its matching issuance. For an unavailable registry, restore access to the issuing registry and run `admin.retryPendingRevocations` after the hold retry interval. The mirror delivery waits for the issuing registry delivery. A revocation observed directly on the issuing registry also queues mirror work for that issuance.

### Base Mirror Flow

The Base mirror is a delivery target of the same validity pipeline:

1. A Sepolia `IdentityAttested` event is observed or an attestation refresh confirms a transaction.
2. Zentity records a chain-sourced `verified` validity event.
3. The delivery worker schedules `mirror_compliance_write`.
4. The mirror writer reads the current compliance level from the identity read model at execution time.
5. The writer calls Base `IdentityRegistryMirror.recordCompliance(user, level)`.
6. A revoke transition queues `mirror_revocation_write` for the pinned source issuance. The worker checks for another confirmed source or a replacement in the issuing registry. On mirrors with generation support, `revokeAttestationForGeneration` checks the observed generation when the transaction executes. Every successful `recordCompliance` call advances that generation.

This keeps the mirror eventually consistent with the canonical read model while avoiding a parallel queue or mirror-specific table.

The mirror is not a second source of identity truth. It is a public delivery surface for payment-time reads, and any new public predicate must go through a separate privacy review before it is added.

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
