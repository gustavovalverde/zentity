---
title: ZK Architecture
description: Noir circuits, zero-knowledge proof generation, and verification
---

Zentity’s ZK system separates proving (browser) from verification (server) so that private inputs never leave the user’s device while the server obtains cryptographic assurance of each claim. This document maps the circuit architecture, trust boundaries, and field constraints, with the proving environment (browser Web Worker vs. mobile NFC app) as the axis of variation.

## Proving Architecture

Zentity generates proofs **client‑side** so private inputs stay in the browser. Proofs are verified **server‑side** and stored with metadata for auditability. Private inputs are derived from passkey‑sealed profile data (e.g., birth year, nationality) and server‑signed claim payloads (e.g., face match score). The server never sees plaintext values.

```mermaid
flowchart TD
  subgraph Browser["User's Browser"]
    Data["Sensitive Data\n(birthYear)"] --> Worker["Web Worker\n(Noir.js + bb.js)"]
    Worker --> Proof["ZK Proof\n(public inputs + proof bytes)"]
  end

  subgraph Server["Server"]
    Verifier["bb.js Verifier\n(UltraHonk)"] --> Store["Store: proof + metadata\n(never raw PII)"]
  end

  Proof --> Verifier
```

## Circuits

| Circuit | Purpose | Private Inputs | Public Inputs |
|---------|---------|----------------|---------------|
| `age_verification` | Prove age >= threshold | DOB (days since 1900) + document hash | Current days, min age days, nonce, claim hash |
| `doc_validity` | Prove document not expired | Expiry date + document hash | Current date, nonce, claim hash |
| `nationality_membership` | Prove nationality in group | Nationality code (weighted-sum) + Merkle path | Merkle root, nonce, claim hash |
| `address_jurisdiction` | Prove address in jurisdiction | Address + Merkle path | Merkle root, nonce, claim hash |
| `face_match` | Prove similarity >= threshold | Similarity score + document hash | Threshold, nonce, claim hash |
| `identity_binding` | Bind proof to user identity | Binding secret, user ID hash, document hash | Nonce, msg_sender_hash, audience_hash, base_commitment, binding_commitment |

The verifier learns only the boolean outcome (e.g., "over 18"), never the underlying PII.

### Identity Binding Circuit

The `identity_binding` circuit provides replay protection by cryptographically binding proofs to a specific user identity. It works across all four authentication modes:

| Auth Mode | Binding Secret Source | Privacy Level |
|-----------|----------------------|---------------|
| **Passkey** | PRF output (32 bytes) | Highest – device-bound, non-extractable |
| **OPAQUE** | Export key (64 bytes) | High – password-derived, deterministic |
| **Wallet** | EIP-712 signature (65 bytes) | Medium – wallet address stored for association |
| **Wallet + BBS+** | BBS+ credential proof hash | Highest – unlinkable presentations, wallet address hidden |

The circuit is auth-mode agnostic: it accepts a generic `binding_secret` as a private input. The application layer handles per-mode derivation using HKDF with domain separation strings (e.g., `zentity-binding-wallet-bbs-v1`) to prevent cross-use attacks.

> **ZK vs FHE encoding:** Nationality codes in ZK circuits use weighted-sum encoding (`char1×65536 + char2×256 + char3`) via `getCountryWeightedSum()` from `@zkpassport/utils`. FHE encryption uses a separate encoding for homomorphic operations. See [Nationality Proofs](zk-nationality-proofs.md) for details.

**Dual-commitment design:**

The circuit computes two commitments from the private inputs and verifies them against the corresponding public inputs:

```text
base_commitment    = Poseidon2(binding_secret, user_id_hash)
binding_commitment = Poseidon2(binding_secret, user_id_hash, document_hash, msg_sender_hash, audience_hash)
```

- `base_commitment`: binds the proof to the user's identity secret only, enabling linkage across sessions for the same user
- `binding_commitment`: binds the full session context (document, caller, audience), preventing replay across different verification contexts

The circuit returns `pub bool` (`is_bound`), which is `true` when both commitments match; otherwise the circuit panics via `assert`. This is a return value, not a public input.

`base_commitment` is a circuit-level term. At the application boundary it is stored as a **credential binding commitment** in `credential_binding_commitments`, not on `secret_wrappers`. This separation is intentional: `secret_wrappers` prove that a DEK can be unwrapped by a credential, while `credential_binding_commitments` prove that an identity-binding commitment was registered after a fresh matching credential ceremony. The server accepts a credential binding commitment only through `credentialBindings.register`, and only when all of these conditions hold:

- the current authentication context matches the credential kind (`passkey`, `opaque`, or wallet-backed `eip712`)
- that authentication context is fresh
- the referenced secret is an FHE key secret owned by the same user
- the same credential already has a matching FHE secret wrapper

Developers should not add identity-binding fields back to secret wrappers. That would mix encryption custody with proof admission and would reintroduce a broad "authenticated user can claim any commitment" footgun.

This ensures that:

- Same user + same document + same auth secret + same caller/audience context = same commitment (deterministic)
- Different auth modes produce different commitments (domain separation)
- Proofs cannot be replayed across users, documents, callers, or relying-party audiences

### Mandatory Enforcement

Identity binding is mandatory; the proof generation pipeline requires a binding context and will not generate any proofs without it. This applies to both on-chain attestation and off-chain verification:

- **On-chain**: Prevents proof replay across wallets. Without binding, a malicious relayer could submit someone else's valid proofs under a different address.
- **Off-chain**: Provides tamper-evidence. The cryptographic user↔proof link means shuffled DB records would fail verification.

### Credential Material Lifecycle During Verification

Binding requires the user's raw credential material (PRF output, OPAQUE export key, or wallet signature). This material follows a specific lifecycle:

1. **Cached at FHE enrollment**: when the user enrolls FHE keys (verification preflight), the credential material is stored in an in-memory cache.
2. **Consumed at proof generation**: the binding context resolver reads the cache to derive the binding secret via HKDF.
3. **Cleared after proof storage**: the cache is cleared after all proofs are stored, regardless of success or failure.
4. **TTL safety net**: if cleanup doesn't run (e.g., tab crash), the cache auto-expires.

For the ZKPassport NFC flow, the browser Noir identity-binding circuit is not the verifier. ZKPassport proofs are request-bound through a server-created verification session, described in [ZKPassport NFC Chip Verification](#zkpassport-nfc-chip-verification). The user's credential is still required before NFC verification because FHE key enrollment and credential binding are verification preflights.

If the cache is expired when proofs are generated (user was idle, page refreshed, TTL fired), the behavior depends on auth mode:

| Auth Mode | Recovery | UX |
|-----------|----------|-----|
| **Passkey** | Automatic; WebAuthn PRF is re-prompted directly | User taps/scans biometric |
| **OPAQUE** | Re-auth dialog; user enters password to re-derive export key | Modal with password input |
| **Wallet** | Re-auth dialog; user signs EIP-712 typed data | Modal with "Sign with Wallet" button |

The re-auth dialog blocks proof generation until credential material is available. There is no fallback path that skips binding.

## Proof Binding & Integrity

- **Nonces** (server‑issued) prevent replay.
- **Claim hashes** bind proofs to server‑signed OCR/liveness claims.
- **Context hashes** (`msg_sender_hash`, `audience_hash`) bind identity proofs to the authenticated caller and relying-party audience.
- **Verifier metadata** stores circuit/version identifiers for audit.

See [Tamper Model](<../(architecture)/tamper-model.md>) for integrity rules and [Attestation & Privacy Architecture](<../(architecture)/attestation-privacy-architecture.md>) for data classification.

### Verification evidence and retirement

A stored Noir proof carries a `verification_evidence` record in `proof_artifacts`. A successful NFC chip session carries one record for its entire proof set in `identity_verification_sessions`, linked to the identity by `verification_id`.

Version 2 records store SHA-256 digests of the proof bytes and, separately, the ordered public inputs encoded as 32-byte big-endian fields. The verifier hashes the arguments it passes to Barretenberg or to the Solidity verifier. Artifact hashes still serve the attestation evidence pack. Version 1 entries retain their original digest semantics.

Each record identifies the proof system, the server verification time in UTC, the evidence expiry, and the verifier that accepted the proof. The circuit and key identifiers depend on the verification path.

| Path | Circuit and key | Verifier |
|------|-----------------|----------|
| Browser Noir | The circuit ID is `ultrahonk:<key SHA-256>`. The circuit revision is the SHA-256 of the compiled artifact's base64 bytecode string. | Installed `@aztec-foundation/bb.js` version |
| ZKPassport with bb.js | Registry circuit name, manifest release, and SHA-256 of the verification key bytes used | Installed `@aztec/bb.js` or `@aztec-foundation/bb.js` version |
| ZKPassport `outer_evm` | Manifest release and the key hash shared by the named manifest entry and the Solidity verifier. The key hash is a lowercase `0x`-prefixed 32-byte value from the manifest. The circuit ID is `outer_evm:<key hash>`. | Chain ID, wrapper contract address, and canonical block hash used for the call |

ZKPassport proof sets must claim the release that the registry manifest resolves. The registry validates each packaged Barretenberg key against its manifest entry, and the Solidity call uses the key hash from the corresponding entry.

Evidence expires 365 days after the server verifies the proof. A chip identity uses the expiry of its original accepted session. An OCR identity uses the earliest deadline among the selected complete proof set and the document verification itself. Legacy bundles without a deadline use the verification date plus 365 days. The deadline must be an ISO UTC timestamp with milliseconds and a valid calendar date. A legacy verification timestamp may omit the milliseconds. A verified bundle is stale when both dates are missing or the applicable date is invalid. At the deadline, current document claims and assurance cease, the Base mirror writer and MCP compliance tool report tier 0, and RP validity reads report `stale`. Active humanity credentials retain their own validity.

A stale transition or a replacement verification revokes the user's previously issued OID4VCI credentials in the status list in the same transaction. The status-list token and its HTTP cache lifetime are 300 seconds. With the issuer plugin's per-issuance expiry hook, the issuer rechecks the evidence after allocating a status entry and caps the signed credential's `exp` at the evidence deadline. A changed or expired verification causes the issuer to refuse the credential. The currently vendored plugin uses a fixed signed credential lifetime, so wallets rely on the status list for revocation until the plugin is upgraded.

A fresh chip read after expiry creates a new verification and preserves the previous proof evidence as history. Chip nullifier deduplication continues to apply across accounts. A fresh read to recover the vault while an identity is current records evidence on its own session and keeps the original identity deadline.

Before replacing a verifier, identify affected verification IDs in both tables by verifier, circuit revision, and key hash. For older EVM evidence, normalize the recorded key hash to lowercase `0x`-prefixed 32-byte hex before comparing it. Recheck retained Noir proof bytes and public inputs with a trusted compatible verifier. For NFC sessions, request a new chip read when the original disclosures and request context are needed. If a verifier or key loses trust, revoke each affected current identity through the existing admin revocation flow and require fresh proof before restoring it. Apply the same rule to legacy records with missing provenance. Preserve historical timestamps and evidence when replacing a verification.

## Performance & UX Notes

- Proof generation runs in a **Web Worker** to avoid UI blocking.
- Circuits are optimized for **Poseidon2** hashing (cheaper in ZK than SHA‑256).
- Proof times are device- and circuit-dependent; treat any numbers as guidance.

## Security Notes

- **Nonce binding** prevents proof replay.
- **Claim binding** ties proofs to server‑signed measurements (OCR, liveness, face match).
- **Range checks** avoid wrap‑around and invalid inputs (dates, scores, thresholds).
- **Date input sanity checks** enforce plausible ranges (`current_days`, `min_age_days`, `current_date`) at both circuit and server validation layers.
- **Proof date window**: the client dates `age_verification` (`current_days`) and `doc_validity` (`current_date`) proofs from its UTC clock. The server accepts a date equal to its own UTC day or the day before, compared in days, so a proof generated just before UTC midnight still stores after it. A later date is rejected: for `age_verification` it would let a client claim to be older than it is. For `doc_validity`, accepting the previous day means a document that expired on the server's previous UTC day can still prove valid; document preparation flags expired documents separately. A rejected proof asks the user to correct the device clock and try again.

## BN254 Field Constraints

All ZK circuits operate over the **BN254 scalar field** (~254 bits). Values exceeding the field modulus will cause proof generation to fail.

### Field Modulus

```text
BN254_FR_MODULUS = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
                ≈ 2^254 (actually slightly less)
```

### Common Pitfalls

| Source | Size | Risk |
|--------|------|------|
| Passkey PRF output | 32 bytes (256 bits) | ⚠️ Can exceed modulus |
| OPAQUE export key | 64 bytes (512 bits) | ⚠️ Must reduce |
| Wallet signature | 65 bytes (520 bits) | ⚠️ Must reduce |
| SHA-256 hash | 32 bytes (256 bits) | ⚠️ Can exceed modulus |
| Poseidon2 output | ~254 bits | ✓ Always valid |

### Hash-to-Field Mapping

Direct modular reduction of 256-bit cryptographic outputs introduces small statistical bias. For cryptographic inputs (SHA-256 hashes, PRF outputs, wallet signatures), HKDF-based hash-to-field is used:

1. HKDF-Extract+Expand (SHA-256) with domain-separated info string
2. Expand to 512 bits
3. Reduce modulo the BN254 field modulus

This technique applies to identity binding fields (binding secrets and user ID hashes from passkey, OPAQUE, or wallet credentials), document hashes (SHA-256 outputs before circuit use), and any 32-byte cryptographic output used as a circuit input. Values that are already valid field elements require only canonical formatting.

## ZKPassport NFC Chip Verification

ZKPassport provides an alternative trust model where proofs are generated on the user's mobile device by the ZKPassport app, not in the browser Web Worker.

```mermaid
flowchart TD
  subgraph Mobile["Mobile Device"]
    NFC["NFC Chip\n(passport)"] --> ZKApp["ZKPassport App\n(own circuits)"]
    ZKApp --> Proofs["ZK Proofs\n(proof + nullifier)"]
  end

  subgraph Server["Server"]
    Verify["verifyZkPassportProofs()\n(bb 5 or bb 6 by circuit version)"] --> Store["Store: identity_verifications\nmethod: nfc_chip"]
  end

  Proofs --> Verify
```

Key differences from browser-based Noir proving:

- **Proof generation**: ZKPassport's own circuit infrastructure on mobile, not Noir/Barretenberg in a Web Worker
- **Verification**: Server-side via `verifyZkPassportProofs` (`zkpassport-verifier.ts`), which checks the public inputs with `@zkpassport/utils` helpers and then each proof with `UltraHonkVerifierBackend` against the verification key from ZKPassport's circuit registry. It does not call the SDK's `verify()`; see [ADR 0008](../adr/zk/0008-server-side-zkpassport-verification.md).
- **Circuit version**: Every proof in a set must state the same circuit version. ZKPassport circuit releases from 0.22.0 are proved with Barretenberg 6 (`@aztec-foundation/bb.js`), and earlier releases with Barretenberg 5 (`@aztec/bb.js`). A proof only verifies under the major it was made with, so the server selects the backend by version.
- **Verification method**: Only documents read from their NFC chip (`VerificationMethod.ICAO_CHIP`) are accepted. The browser asks the ZKPassport app for that method, and the server rejects any other method a proof states, as well as the base proofs of credentials that need no chip (Aadhaar and device-attested camera captures, from circuits 0.23.0).
- **Liveness**: Synthetic score (1.0), since NFC chip challenge-response proves physical possession
- **Nullifier**: `chipNullifier` (translated at the ZKPassport SDK boundary from the SDK-external `uniqueIdentifier`) prevents the same passport from being registered across multiple accounts. It must be the unsalted scoped nullifier: a salted (OPRF) nullifier depends on a key the prover can choose, so the request asks for the unsalted type and the server rejects any other
- **Proof scope**: A stable Zentity scope (`zentity:nfc-chip:identity-verification:v1`) is passed to ZKPassport verification so the passport nullifier remains stable for duplicate detection. Do not randomize this scope.
- **Session binding**: Each flow starts with `passportChip.createSession`, which creates a short-lived `identity_verification_sessions` row containing a one-time `proofBinding`, the stable proof scope, and a hash of the expected query profile. The mobile request binds `custom_data` to that one-time value. `passportChip.submitResult` rejects missing, expired, consumed, wrong-profile, or wrong-binding sessions before proof verification.
- **Country/document pre-check**: `buildCountryDocumentList` (uses `@zkpassport/registry`) confirms NFC support before showing the option
- **Dev mode**: `devMode` flag relaxes proof verification in `development`/`test` environments; production enforces strict verification

The unified `identity_verifications` table stores results from both paths via the `method` discriminator (`"ocr"` | `"nfc_chip"`). FHE encryption is scheduled identically after either path completes.

Account-level reads consume the account snapshot instead of inferring identity directly from verification rows. `identity_bundles` stores the authoritative `effectiveVerificationId` and the stable `nullifierSeed`, so OCR and NFC credentials can coexist in history while policy and disclosure reads consume one account snapshot.

## Sybil Deduplication

Zentity prevents the same identity document from being registered under multiple accounts using HMAC-based deduplication.

**OCR path:** `computeDedupKey(DEDUP_HMAC_SECRET, docNumber, issuerCountry, dob)` → `HMAC-SHA256` stored as `dedupKey` on `identity_verifications` (unique constraint). Any attempt to register the same document under a different account is rejected at the DB level.

**NFC path:** ZKPassport does not expose the document number. Deduplication relies solely on `chipNullifier` (a nullifier from the NFC chip proof; the SDK returns it as `uniqueIdentifier` and Zentity translates it at the verifier boundary). The stable ZKPassport scope is part of this contract; changing it changes the nullifier namespace and can break duplicate detection. Cross-method dedup (same passport via both OCR and NFC) is handled only by `chipNullifier`.

**Per-RP nullifier:** An HMAC-SHA256 derived from the account-scoped `nullifierSeed` and the client ID is delivered via the `proof:sybil` scope as `sybil_nullifier` in opaque access tokens (not id_tokens, and not JWT access tokens for outside resource servers). The seed itself is HMAC-derived at credential write time (`HMAC-SHA256(DEDUP_HMAC_SECRET, rawKey || source)`) so no raw chip identifier enters the bundle. It is written once from the first verified credential, survives later credential additions, and is cleared only on full identity revocation. Each RP receives a unique pseudonymous nullifier; the same account produces the same nullifier for the same RP, but different RPs cannot correlate users.

## Implementation Notes

### Proving flow (Web Worker)

```mermaid
sequenceDiagram
  participant Main as Main Thread
  participant Worker as Web Worker

  Main->>Worker: postMessage(inputs)
  Worker->>Worker: 1. Load Noir.js
  Worker->>Worker: 2. Load circuit JSON
  Worker->>Worker: 3. Execute witness
  Worker->>Worker: 4. Generate proof (bb.js)
  Worker->>Main: postMessage(proof)
```

### Verification flow

```mermaid
flowchart TD
  Route["Next.js API Route"] --> Step1["1. Load circuit artifact (cached)"]
  Step1 --> Step2["2. Get/create UltraHonkVerifierBackend (singleton)"]
  Step2 --> Step3["3. Call verifier.verifyProof(proof, publicInputs)"]
  Step3 --> Step4["4. Return boolean result"]
```

Verification uses Barretenberg's `UltraHonkVerifierBackend` directly in the API route with singleton instances for efficiency.

The browser worker and the server both use Barretenberg 6 (`@aztec-foundation/bb.js`). A proof only verifies under the Barretenberg major that generated it, so the worker and the verifier move between majors in the same deploy. The verification keys of Zentity's circuits are byte-identical under Barretenberg 5 and 6, so stored verification key hashes stay valid.

### Proof metadata (stored for auditability)

- `noirVersion`
- `bbVersion`
- `circuitHash`
- `verificationKeyHash`
- `verificationKeyPoseidonHash`
- `circuitId` (derived from the verification key hash)

## Related Documentation

- [Nationality Proofs](zk-nationality-proofs.md) for Merkle membership proof design and country group structure
