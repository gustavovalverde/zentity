# Post-Quantum Readiness Plan: Zentity and Upstream Libraries

Base revisions (2026-12-06): Zentity `8c652888` (`6ffd87cb` = `main`), Better Auth `origin/main` (`e87420a8f0`, 1.7.29) and `origin/next` (`84f6623218`, 1.8.0-beta.12), `@better-auth/utils` `v0.5.2` (`7be4a60`).

## 1. End-State Architecture

### Layered Ownership

`@better-auth/utils` owns low-level crypto primitives and capability probes. Better Auth and the forked plugins own key lifecycle, JWKS storage, algorithm dispatch, and OIDC/OID4VC protocol plumbing with classical defaults. Zentity owns custody policy, per-surface algorithm choices, transport hardening, and relying-party verification.

```mermaid
flowchart TD
    subgraph L1["Layer 1: @better-auth/utils (Primitives)"]
        U1["ml-dsa + hash: ML-DSA-44/65/87, AKP JWK, isSupported, shake256"]
        U2["ml-kem: ML-KEM-768/1024 + MLKEM768-X25519 hybrid KEM"]
    end

    subgraph L2["Layer 2: Better Auth Core & Plugins (Classical Defaults)"]
        B1["@better-auth/core: JWK_PRIVATE_FIELDS incl. priv (RFC 9964)"]
        B2["better-auth/jwt: AKP JWKS, ES384 + ML-DSA-44/65/87, getKeyAlg"]
        B3["@better-auth/oauth-provider: per-client id_token_signed_response_alg, SHAKE256 at_hash, discovery"]
        B4["@better-auth/passkey: supportedAlgorithmIDs (1.7.x), SimpleWebAuthn 14 (1.8)"]
    end

    subgraph L3["Layer 3: Forked Plugins (Zentity Vendor)"]
        F1["@better-auth/oidc4vci: per-config signingAlg, ML-DSA sign, aligned status-list"]
        F2["@better-auth/haip + oidc4vp: priv rejection in JWK checks, ephemeral JARM"]
    end

    subgraph L4["Layer 4: Zentity Apps & SDK (Product Policy)"]
        Z1["apps/web: symmetric vault custody, RS256-3072 + opt-in ML-DSA-65, ephemeral JARM, hybrid internal hops"]
        Z2["packages/sdk + apps/mcp: jose 6.3.0, ML-DSA probe, PoH EdDSA/ML-DSA-65"]
        Z3["apps/demo-rp: SHAKE256 at_hash, PQ RP + Legacy RP, VeriPass PQ VC"]
        Z4["apps/landing + docs: truthful PQC claims, BBS+ removed"]
    end

    U1 --> B2
    U1 --> B3
    U2 -.-> Z1
    B1 --> B3
    B2 --> B3
    B2 --> F1
    B1 --> F2
    B3 --> Z1
    B4 --> Z1
    F1 --> Z1
    F2 --> Z1
    Z1 --> Z2
    Z2 --> Z3
```

### Cryptographic Surface End-State

| Surface | End-State Primitive | Owner | Notes |
| --- | --- | --- | --- |
| Vault root & wrapping (PRF, recovery key) | 256-bit PRF / random key -> HKDF -> AES-256-GCM | `apps/web` | Symmetric; quantum-safe. |
| Vault custody: wallet (SIWE) | **Removed** from vault & ZK binding; auth only | `apps/web` | Fixes HNDL + phishing flaw. |
| Vault custody: OPAQUE export key | Keep (if origin TLS is hybrid) or remove | `apps/web` | **D1.** |
| Internal hops (`web -> ocr/fhe`) | Hybrid TLS 1.3 (`X25519MLKEM768`) or AEAD/KEM | `web`, `ocr`, `fhe` | **D2.** |
| Browser/edge/origin TLS | TLS 1.3 `X25519MLKEM768` end-to-end | Infra / Cloudflare | Verify origin negotiation. |
| OIDC ID & logout JWTs | `RS256` (3072-bit, **D3**) default; `ML-DSA-65` opt-in | `oauth-provider`, `web` | OIDF Token Hash draft 00. |
| Access & PoH tokens | `EdDSA` default; `ML-DSA-65` opt-in per resource | `oauth-provider`, `web`, `sdk` | PoH: `["EdDSA", "ML-DSA-65"]`. |
| SD-JWT VC & Status List | `EdDSA` (`identity_verification`); `ML-DSA-65` (`_pq`, no P-256 `x5c`) | `oidc4vci`, `web` | Stops newest-row drift. |
| JARM VP responses | `ECDH-ES` P-256, 5m single-use per-session keys | `apps/web` (`jarm-key.ts`) | Hybrid JWE waits on `jose`. |
| JWKS publication | Single `/api/auth/oauth2/jwks`; `AKP` behind `PQ_SIGNING_ENABLED`; `?exclude_akp=1` | `apps/web` (`jwt-signer.ts`) | Protects legacy RPs. |
| BBS+ credentials | **Removed** (dead BLS12-381 code) | `apps/web` | Drops `@mattrglobal/pairing-crypto`. |
| Passkeys (WebAuthn) | Classical `[-8, -7, -257]` pinned until PQ+PRF tested | `passkey`, `web` | `supportedAlgorithmIDs`. |
| DPoP, `private_key_jwt`, agent, SIWE, Push | Classical (`ES256`, `Ed25519`, `secp256k1`, P-256) | `web`, `sdk`, `mcp` | Accept JWK on agent reg. |
| TFHE / on-chain fhEVM | TFHE kept; minimize on-chain fields; ACL warning | `fhe`, `web` | **D5.** |
| ZK proofs (UltraHonk, ZKPassport, World ID) | Classical + versioned dated records (opt. PQ receipt) | `apps/web` | **D4.** |
| Public copy (`apps/landing`, whitepaper, JSON-LD) | Accurate statement of shipped controls | `apps/landing` | Removes false PQ claims. |

---

## 2. Workstreams

Each workstream is one repo, one PR, and one agent thread.

### WS-01: Hybrid KEM, `AKP` JWK, and `shake256` in `@better-auth/utils`

- **Goal:** Finish open PR #70 (`importJwk`, `AKPJsonWebKey`, `isSupported`, `encapsulateKey`/`decapsulateKey`), add WebCrypto hybrid KEM (`MLKEM768-X25519`), and add `shake256(input, outputLength)` via `hash.node.ts` / `hash.ts` (matching `password.node.ts`). Verified on Node 24.23: `crypto.subtle.digest({ name: "SHAKE256", length: 512 }, ...)` throws `Unrecognized algorithm name`, whereas `node:crypto` `createHash("shake256", { outputLength: 64 })` succeeds; placing it in `utils` keeps `oauth-provider` portable.
- **Repo / Base:** `better-auth/utils`, `main` (`v0.5.2`, `7be4a60`). Builds on PR #70.
- **Owned paths:** `src/{ml-kem,ml-dsa,hash,hash.node,type}.ts`, `src/*.test.ts`, `package.json`, `README.md`.
- **Dependencies:** None.
- **Canonical call site:**
  ```ts
  import { mlDsa } from "@better-auth/utils/ml-dsa";
  import { mlKem } from "@better-auth/utils/ml-kem";
  import { shake256 } from "@better-auth/utils/hash";

  if (await mlDsa.isSupported("ML-DSA-65")) {
    const pub = await mlDsa.importJwk(akpJwk);
  }
  if (await mlKem.isSupported("MLKEM768-X25519")) {
    const { publicKey } = await mlKem.generateKeyPair("MLKEM768-X25519");
    const { ciphertext, sharedKey } = await mlKem.encapsulateKey(publicKey, {
      derivedKeyAlgorithm: { name: "HKDF" },
      extractable: false,
      keyUsages: ["deriveKey"],
    });
  }
  const digest = await shake256(accessToken, 64); // left 32B for ML-DSA at_hash
  ```
- **Acceptance & tests:** Round-trip `ML-KEM-768/1024` and `MLKEM768-X25519`; RFC 9964 `AKP` JWK import/export; FIPS 202 SHAKE256 vectors; `isSupported()` never throws; unsupported runtimes reject with `NotSupportedError`.
- **Target & backport:** `0.6.0` minor on `main`. Fully additive; compatible with Better Auth `1.7.x` and `1.8.x`.

### WS-02: Better Auth Core & JWT Plugin (`ML-DSA`, `AKP` `priv` Rejection)

- **Goal:** Complete draft PR #13098 (`ML-DSA-44/65/87`, `ES384`, `AKP` JWKS OpenAPI, `JWS_ALGORITHMS` in `resources.ts`), fix `getKeyAlg` in `packages/better-auth/src/plugins/jwt/adapter.ts:31` (`"P-384": "ES384"` in `ALG_BY_CURVE` and reading `jwk.alg` for alg-less `AKP` rows), and add `"priv"` (RFC 9964 §3.1) to `JWK_PRIVATE_FIELDS` (`packages/core/src/oauth2/dpop.ts:26`) and `PRIVATE_JWK_MEMBER_NAMES` (`packages/oauth-provider/src/client-jwks.ts:18`, plus `"k"`).
- **Repo / Base:** `better-auth/better-auth`, `origin/main` (`e87420a8f0`). Builds on #13065 and draft PR #13098.
- **Owned paths:** `packages/core/src/oauth2/dpop.ts`, `packages/better-auth/src/plugins/jwt/{types,adapter,index,utils,jwt.test}.ts`, `packages/oauth-provider/src/{resources,client-jwks}.ts`, `docs/content/docs/plugins/jwt.mdx`.
- **Dependencies:** None (`@better-auth/utils` `0.5.2` already bumped in `#13093`).
- **Canonical call site:**
  ```ts
  jwt({
    jwks: {
      keyPairConfig: { alg: "RS256", modulusLength: 3072 }, // classical default
      keyPairConfigs: [{ alg: "ML-DSA-65" }],               // lazy-minted opt-in
    },
  });
  ```
- **Acceptance & tests:** `ES384` + `ML-DSA-44/65/87` mint/sign/JWKS/alg-less-row tests pass; DPoP and `client-jwks` reject `AKP` JWKs containing `"priv"`; default stays `EdDSA`.
- **Target & backport:** `main` (`1.7.x` minor), then sync to `next`. No breaking change.

### WS-03: Better Auth OAuth Provider Per-Client ID Token Alg & Standards `at_hash`

- **Goal:** Honor per-client `id_token_signed_response_alg`, implement OpenID Connect Token Hash Algorithms 1.0 draft 00 in `computeOidcHash` (`packages/oauth-provider/src/token.ts:309`), align discovery (`metadata.ts:194`), and forward `signingAlgorithm` to custom `jwt.sign`.
- **Repo / Base:** `better-auth/better-auth`, `origin/main` (stacked on WS-02). No existing PR.
- **Owned paths:** `packages/oauth-provider/src/{token,metadata,register,oauthClient/index,types/oauth,types/zod}.ts` + tests.
- **Dependencies:** WS-01 (`shake256`) and WS-02 (`ML-DSA-*` in `JWS_ALGORITHMS`).
- **Canonical call site:**
  ```ts
  // RP registration (DCR or adminCreateOAuthClient)
  await auth.api.adminCreateOAuthClient({
    body: {
      redirect_uris: ["https://pq-rp.example/callback"],
      id_token_signed_response_alg: "ML-DSA-65",
    },
  });
  // Zentity custom signer honors the 3rd arg already passed by signJWT()
  jwt({ jwt: { sign: (payload, header, cfg) => signJwt(payload, header, cfg) } });
  ```
- **Contract details:**
  1. Accept and validate `id_token_signed_response_alg` in `register.ts` and `adminCreateOAuthClient` against supported ID-token algs (reject unsupported with `invalid_client_metadata`); store in existing `client.metadata` JSON so `1.7.x` needs no DB migration.
  2. In `createIdToken` (`token.ts:334`), resolve `targetAlg = clientMetadata.id_token_signed_response_alg ?? primaryAlg`, pass `{ signingAlgorithm: targetAlg }` to `resolveSigningKey()` and `signJWT()`, and validate custom-signer `header.alg === targetAlg`.
  3. In `computeOidcHash`, replace the silent SHA-256 fallback with an explicit table: `*256` -> SHA-256 (left 16B); `*384` -> SHA-384 (left 24B); `*512`/`EdDSA`/`Ed25519` -> SHA-512 (left 32B); `ML-DSA-44/65/87` -> `shake256(token, 64)` left 32B; unlisted alg -> throw error.
  4. `id_token_signing_alg_values_supported` advertises only algs `createIdToken` can produce.
- **Acceptance & tests:** Draft 00 vectors for RS256, EdDSA, ML-DSA-44/65/87, and unknown-alg rejection; dual-client DCR + token test (default + `ML-DSA-65`); custom signer mismatch test; discovery test.
- **Target & backport:** `main` (`1.7.x` minor), then sync to `next`. Additive via `client.metadata`; no breaking change for classical algs.

### WS-04: Better Auth Passkey Algorithm Allowlist (`1.7.x`) and SimpleWebAuthn 14 (`1.8`)

- **Backport verdict (verified in `origin/main:packages/passkey/`, `~/dev/personal/SimpleWebAuthn` `v13.3.2`, PR #12719):**
  - **SimpleWebAuthn 14 (PR #12719): CANNOT ship in `1.7.x`.** Must stay on `next` (`1.8.0`): bumps runtime floor to Node 22+ / Deno 2.4+, drops `AuthenticatorTransportFuture` from `@better-auth/passkey/client`, offers ML-DSA-44 (`-48`) first on Node 24.7+, and narrows `verifyRegistrationResponse`.
  - **Allowlist (`registration.supportedAlgorithmIDs`): CAN ship in `1.7.x`.** Both `@simplewebauthn/server` `13.3.2` and `14.1.0` accept optional `supportedAlgorithmIDs?: COSEAlgorithmIdentifier[]` on registration options and verification. Default `undefined` preserves current behavior and gives `1.8` users an opt-out from ML-DSA-44.
- **Two PRs (`better-auth/better-auth`):**
  - **WS-04a (`origin/main`, `1.7.x` minor -> sync `next`):** Add `registration.supportedAlgorithmIDs` in `packages/passkey/src/types.ts`; pass to `generateRegistrationOptions` and `verifyRegistrationResponse` in `routes.ts`.
  - **WS-04b (`origin/next`, `1.8.0`):** Rebase PR #12719 onto WS-04a; test ML-DSA-44 defaults and classical opt-out.
- **Canonical call site:**
  ```ts
  passkey({
    rpID: PASSKEY_RP_ID,
    registration: { supportedAlgorithmIDs: [-8, -7, -257] }, // classical pin
  });
  ```

### WS-05: Forked Plugins (`oidc4vci`, `haip`, `oidc4vp`)

- **Goal:** Fix unpinned credential signing alg selection in `oidc4vci`, support `ML-DSA-*` credential signing with aligned status-list signing, and add `"priv"` to all five `JWK_PRIVATE_MEMBERS` arrays.
- **Repo / Base:** `~/dev/better-auth/better-auth`, ref `fork/feat/zentity-plugins-v1.8`.
- **Owned paths:** `packages/oidc4vci/src/{types,issuance,status-list,endpoints/credential,utils/jwt,utils/sd-jwt}.ts`, `packages/haip/src/{jarm,key-attestation,vp-request,wallet-attestation}.ts`, `packages/oidc4vp/src/*`.
- **Dependencies:** WS-02 (`AKP` + `ML-DSA-*` in `jwt` plugin).
- **Canonical call site:**
  ```ts
  oidc4vci({
    credentialConfigurations: [
      { id: "identity_verification", vct: "urn:credential:identity-verification:v1", format: "dc+sd-jwt", signingAlgorithm: "EdDSA" },
      { id: "identity_verification_pq", vct: "urn:credential:identity-verification:v1:pq", format: "dc+sd-jwt", signingAlgorithm: "ML-DSA-65" },
    ],
    statusList: { signingAlgorithm: "EdDSA" },
  });
  ```
- **Contract details:** Add `"priv"` in `haip/{jarm.ts:5,key-attestation.ts:10,vp-request.ts:12,wallet-attestation.ts:24}` and `oidc4vci/endpoints/credential.ts:21`; filter `getLatestSigningKey` (`oidc4vci/utils/jwt.ts:90`) by `signingAlgorithm` instead of newest row across algs; add `ML-DSA-44/65/87` to `WEB_CRYPTO_SIGN_PARAMS` (`oidc4vci/utils/sd-jwt.ts:14`); pin `status-list.ts:114` signing alg; advertise per-config `credential_signing_alg_values_supported`.
- **Acceptance & tests:** Minting a newer `ML-DSA-65` key never flips `identity_verification` off `EdDSA`; `identity_verification_pq` signs with `ML-DSA-65` without P-256 `x5c`; any JWK with `"priv"` is rejected.
- **Target & backport:** Fork-owned; ships via `apps/web/vendor/*.tgz` per `apps/web/vendor/README.md`.

### WS-06: Zentity Landing, Whitepaper, and JSON-LD Cleanup *(Parallel Day 1)*

- **Goal:** Remove false claims that `ML-KEM-768` recovery/sharing and `ML-DSA-65` issuance are live, and correct Stage 1 claims (`HS256`, not asymmetric).
- **Repo / Base:** Zentity `main` (`6ffd87cb`). No dependencies.
- **Owned paths:** `apps/landing/content/whitepaper.md`, `apps/landing/app/routes/{capabilities,zk-auth,home}.tsx`, `apps/landing/app/components/seo/json-ld.tsx`, `docs/adr/privacy/0013-post-quantum-cryptographic-migration.md`.
- **Acceptance & tests:** `rg -n "ML-KEM|ML-DSA|post-quantum" apps/landing/` matches only shipped architecture; landing build + typecheck + markdown lint pass.

### WS-07: Zentity Dead BBS+ Removal *(Parallel Day 1)*

- **Goal:** Delete unused BLS12-381 BBS+ code, router, env var, and `@mattrglobal/pairing-crypto`.
- **Repo / Base:** Zentity `main`. No dependencies.
- **Owned paths:** `apps/web/src/lib/privacy/bbs/*`, `apps/web/src/lib/trpc/routers/zk.ts`, `apps/web/src/lib/trpc/routers/__tests__/bbs.test.ts`, `apps/web/src/env.ts`, `apps/web/src/lib/privacy/zk/binding-context.ts`, `apps/web/package.json`, `docs/(protocols)/bbs-credentials.md`, `AGENTS.md`/`CLAUDE.md`.
- **Acceptance & tests:** Zero references to `pairing-crypto`, `BBS_ISSUER_SECRET`, or `trpc.zk.bbs`; `pnpm --filter frontend check-all` and `test` pass.

### WS-08: Zentity Wallet Custody and ZK Binding Redesign *(Parallel Day 1; check D1, D6)*

- **Goal:** Delete HNDL-broken deterministic EIP-712 wallet KEK and wallet ZK binding derivation. Keep SIWE for authentication and recovery-factor proof; require Passkey PRF or 256-bit Recovery Key to wrap the vault root and derive `binding_secret`.
- **Repo / Base:** Zentity `main`. No upstream deps; **D6** sets ceremony timing (Tier 1 preflight recommended) and **D1** decides whether OPAQUE export-key wrapping is also removed.
- **Owned paths:** `apps/web/src/lib/privacy/credentials/{wallet,derivation}.ts`, `apps/web/src/lib/privacy/secrets/vault.ts`, `apps/web/src/lib/privacy/zk/{binding-secret,binding-context,proof-types}.ts`, `apps/web/src/lib/db/schema/privacy.ts`, `apps/web/src/components/vault-unlock.tsx`, `apps/web/src/app/dashboard/verify/_components/{fhe-enrollment-dialog,binding-auth-dialog}.tsx`, `apps/web/src/lib/auth/siwe/{client,server}.ts`, `apps/web/e2e/web3/metamask-hardhat.spec.ts`.
- **Acceptance & tests:** Delete `wallet.ts`, `deriveKekFromWalletSignature`, `AuthMode.WALLET`, `kek_source: "wallet"`, and double-sign prompts; SIWE login + FPA + `checkRecoveryFactorChange` wallet proof still pass; unit (`derivation`, `wrap-security`, `binding-secret`, `vault-credentials`), integration, and Hardhat E2E (`metamask-hardhat.spec.ts`) pass.

### WS-09: Zentity JARM Ephemeralization and Internal Hop Protection *(Parallel Day 1; D2 gates hop)*

- **Goal:** Replace the 90-day static JARM key (`apps/web/src/lib/auth/oidc/haip/jarm-key.ts:12`) with 5-minute single-use per-session keys (starts immediately), and protect raw ID scans and `dob_days` on `web -> ocr` and `web -> fhe` per **D2** (hybrid TLS 1.3 `X25519MLKEM768` preferred, or app-layer AEAD / `MLKEM768-X25519` envelope).
- **Repo / Base:** Zentity `main`. Internal hop waits on **D2** (and WS-01 only if app-layer hybrid KEM is chosen).
- **Owned paths:** `apps/web/src/lib/auth/oidc/haip/jarm-key.ts`, `apps/web/src/lib/auth/auth-config.ts` (JARM callback), `apps/web/src/lib/identity/document/ocr-client.ts`, `apps/web/src/lib/privacy/fhe/backend.ts`, `apps/ocr/src/ocr_service/*`, `apps/fhe/src/*`, `apps/web/src/env.ts`, `apps/web/src/lib/agents/push-sender.ts`.
- **Acceptance & tests:** JARM key erased on consumption/expiry and JWE never logged/persisted; internal OCR/FHE rejects unencrypted or classical-only production connections (or invalid AEAD tag per D2); Web Push redaction test passes.

### WS-10: Zentity `apps/web` Opt-In `ML-DSA-65`, `RS256`-3072, VCI Pinning, and Evidence

- **Goal:** Integrate WS-02/03/04a/05 in `apps/web`: upgrade `jose` to `6.3.0`; bump `RS256` to 3072-bit (**D3**); add opt-in `ML-DSA-65` gated by `PQ_SIGNING_ENABLED`; honor `signingConfig` in `signJwt` (`jwt-signer.ts:331`); add `?exclude_akp=1` on `/api/auth/oauth2/jwks`; pin `identity_verification` (`EdDSA`) and add `identity_verification_pq` (`ML-DSA-65`, no P-256 `x5c`); pin classical passkey algs; accept `publicKeyJwk` alongside `did:key` on agent registration; add ZK evidence versioning/receipts per **D4**.
- **Repo / Base:** Zentity `main`. Dependencies: WS-02, WS-03, WS-04a, WS-05, and **D3/D4/D5**.
- **Owned paths:** `apps/web/src/lib/auth/oidc/jwt-signer.ts`, `apps/web/src/lib/auth/auth-config.ts`, `apps/web/src/app/api/auth/oauth2/jwks/route.ts`, `apps/web/src/lib/trpc/routers/admin.ts`, `apps/web/src/lib/agents/*`, `apps/web/src/lib/identity/verification/*`, `apps/web/src/env.ts`, `apps/web/package.json`, `apps/web/vendor/*`.
- **Acceptance & tests:** `jwt-signer.test.ts`, `key-rotation.test.ts`, `oidc-well-known.test.ts`, `oidc4vci-issuer.integration.test.ts`, `admin.ts` rotation for `ML-DSA-65`, header size < 8 KB with DPoP + `ML-DSA-65`.

### WS-11: Zentity SDK (`@zentity/sdk`) and MCP Server (`apps/mcp`)

- **Goal:** Upgrade `jose` to `6.3.0`, add explicit ML-DSA runtime capability diagnostics in `packages/sdk/src/rp/token-verifier.ts`, allow opt-in `ML-DSA-65` in `createProofOfHumanTokenVerifier` (`packages/sdk/src/rp/proof-of-human.ts:267`, default stays `["EdDSA"]`), and validate `apps/mcp` against mixed JWKS and ~4.5 KB tokens.
- **Repo / Base:** Zentity `main`. Dependencies: WS-10 contract.
- **Owned paths:** `packages/sdk/{package.json,src/rp/token-verifier.ts,src/rp/proof-of-human.ts,src/rp/*.test.ts}`, `apps/mcp/{package.json,src/transports/http.ts,src/__tests__/*}`.
- **Canonical call site:**
  ```ts
  const verifier = createOpenIdTokenVerifier({ issuerUrl });
  await verifier.verify(idToken, { algorithms: ["ML-DSA-65"] });

  const poh = createProofOfHumanTokenVerifier({
    jwksUrl,
    audience,
    algorithms: ["EdDSA", "ML-DSA-65"], // optional; defaults to ["EdDSA"]
  });
  ```
- **Acceptance & tests:** Mixed JWKS verifies RS256/EdDSA/ML-DSA-65; unsupported runtimes fail with a clear diagnostic error; `apps/mcp` HTTP integration tests pass with 4.5 KB tokens.

### WS-12: Demo RP (`apps/demo-rp`), Technical Journey CLI, and E2E Suite

- **Goal:** Fix `validateAtHash` (`apps/demo-rp/src/lib/auth.ts:61`) to match OpenID Token Hash Algorithms 1.0 draft 00, add a PQ RP scenario (`/pqc`) alongside classical `/bank`, add `identity_verification_pq` to VeriPass, and add headless + Playwright E2E tests.
- **Repo / Base:** Zentity `main`. Dependencies: WS-10, WS-11.
- **Owned paths:** `apps/demo-rp/src/lib/{auth,verify}.ts`, `apps/demo-rp/src/scenarios/*`, `apps/web/scripts/pqc-technical-journey.ts`, `apps/web/e2e/oidc/{pq-signing,oidc4vci,oidc4vp}.spec.ts`.
- **Acceptance & tests:** Draft 00 SHAKE256 `at_hash` verification passes and fails closed on unknown algs; `/pqc` requires `ML-DSA-65` while `/bank` stays on `RS256` against the same mixed JWKS; VeriPass issues, presents, and revokes both VCs; headless journey + `E2E_OIDC_ONLY` Playwright suite pass.

---

## 3. Dependency Graph and Phases

```mermaid
flowchart LR
    subgraph P0["Phase 0: Decisions & Parallel Zentity Work"]
        D["Decisions D1-D6"]
        WS06["WS-06 Landing/Docs"]
        WS07["WS-07 Remove BBS+"]
        WS08["WS-08 Wallet Custody"]
        WS09["WS-09 JARM & Hops"]
    end

    subgraph P1["Phase 1: Utils & Better Auth Core"]
        WS01["WS-01 utils PR #70 + KEM + shake256"]
        WS02["WS-02 BA core + jwt PR #13098"]
        WS04a["WS-04a BA passkey allowlist 1.7.x"]
    end

    subgraph P2["Phase 2: Provider, Passkey 1.8 & Fork"]
        WS03["WS-03 BA oauth-provider"]
        WS04b["WS-04b BA passkey SWA14 1.8"]
        WS05["WS-05 Fork oidc4vci/haip/vp"]
    end

    subgraph P3["Phase 3: Local Harness & Zentity Wiring"]
        H["Local Tarball Harness"]
        WS10["WS-10 apps/web PQ"]
        WS11["WS-11 SDK + MCP"]
    end

    subgraph P4["Phase 4: Demo, Conformance & Upstream PRs"]
        WS12["WS-12 demo-rp + E2E"]
        UP["Open Upstream PRs & Restore Published"]
    end

    D -.-> WS08
    D -.-> WS09
    D -.-> WS10
    WS01 --> WS03
    WS01 -.-> WS09
    WS02 --> WS03
    WS02 --> WS05
    WS04a --> WS04b
    WS01 --> H
    WS02 --> H
    WS03 --> H
    WS04a --> H
    WS05 --> H
    H --> WS10
    WS10 --> WS11
    WS10 --> WS12
    WS11 --> WS12
    WS12 --> UP
```

### Phase Gates

- **Gate 0 (Immediate start for WS-01/02/04a/06/07; D1–D6 before finalizing WS-08/09/10):** Zentity-only PRs (WS-06, WS-07, WS-08, WS-09) pass `pnpm --filter frontend check-all`, unit/integration suites, and Hardhat E2E (`metamask-hardhat.spec.ts`), and can merge independently.
- **Gate 1 -> 2:** WS-01, WS-02, and WS-04a pass unit tests, typecheck, `publint`, and `attw` on Node 24 and 26.
- **Gate 2 -> 3:** WS-03, WS-04b, and WS-05 pass all tests including OIDF Token Hash draft 00 vectors and `"priv"` rejection; local tarball harness packs cleanly and resolves without peer conflicts in Zentity.
- **Gate 3 -> 4:** WS-10 and WS-11 pass `check-all`, unit/integration suites, and the headless technical journey script (`pqc-technical-journey.ts`) before UI tests run.
- **Gate 4 -> Upstream PRs:** WS-12 passes `E2E_OIDC_ONLY` Playwright tests and OIDF conformance regression checks. Only then are upstream PRs opened/finalized on `better-auth/utils` and `better-auth/better-auth`.

---

## 4. Local Integration Harness (Before Any Upstream PR)

Use content-hashed `pnpm pack` tarballs over `link:`/`workspace:` paths because `pnpm pack` rewrites `workspace:^` and `catalog:` ranges to concrete specs (matching `apps/web/vendor/README.md:21`), exercises real `dist/` + `exports` maps, and avoids duplicate `@better-auth/core` / `better-call` singleton instances across `apps/web`, `apps/mcp`, and `apps/demo-rp`.

1. **Isolated worktrees (never mutate `~/dev/better-auth/better-auth`):**
   - `.tmp/pqc/worktrees/utils` (from `.tmp/pqc/upstream/utils`)
   - `.tmp/pqc/worktrees/better-auth` (`git -C ~/dev/better-auth/better-auth worktree add --detach .tmp/pqc/worktrees/better-auth origin/next`, applying WS-02, WS-03, WS-04a/b, and WS-05 on a disposable local integration branch)
2. **Pack script (`.tmp/pqc/pack-local-deps.sh`, gitignored):**
   - Runs `pnpm turbo build` in both worktrees and `pnpm pack --pack-destination .tmp/pqc/tarballs/` for `@better-auth/utils`, `@better-auth/core`, `better-auth`, `@better-auth/oauth-provider`, `@better-auth/passkey`, `@better-auth/oidc4vci`, `@better-auth/haip`, `@better-auth/oidc4vp`, and `@better-auth/first-party-apps`.
   - Appends a short SHA-256 to each filename (`<pkg>-local-<sha8>.tgz`), defeating pnpm's tarball filename cache without `rm -rf node_modules` on every rebuild, and records source repo, commit SHA, and SHA-256 in `.tmp/pqc/tarballs/manifest.json`.
   - Writes a delimited `# BEGIN LOCAL PQC OVERRIDES` block in `pnpm-workspace.yaml` pointing all workspace consumers to `file:.tmp/pqc/tarballs/<pkg>-local-<sha8>.tgz`, then runs `pnpm install --no-frozen-lockfile`.
3. **Switch back to published versions:**
   - Run `.tmp/pqc/pack-local-deps.sh --restore` to strip the override block, reset `pnpm-workspace.yaml` and `pnpm-lock.yaml`, and install published releases (adding them to `minimumReleaseAgeExclude` in `pnpm-workspace.yaml` and promoting rebuilt fork tarballs into `apps/web/vendor/` with updated SHA-256 entries in `apps/web/vendor/README.md`).

---

## 5. Layer-by-Layer Validation Strategy

| Layer | Suite / Vectors | Pass Criterion |
| --- | --- | --- |
| **1. Primitives** (`utils`, `jose` 6.3.0) | RFC 9964 `AKP` JWK (32B seed, base64url), RFC 7638 thumbprint, `MLKEM768-X25519` round-trip, FIPS 202 SHAKE256 | Pass on Node 24.23+ & 26.x; tampered inputs fail; unsupported runtimes throw `NotSupportedError`. |
| **2. Protocol** (`oauth-provider`, `oidc4vci`, `demo-rp`) | OIDF Token Hash 1.0 draft 00 vectors (`ML-DSA-*` -> SHAKE256 64B left 32B; `Ed25519` -> SHA-512; unlisted throws); `"priv"` rejected across DPoP, client JWKS, HAIP, VCI | Byte-exact match with draft 00 vectors; zero SHA-256 fallback. |
| **3. Cross-Library Interop** | Verify `ML-DSA-65` ID tokens & VCs with `jose` 6.3.0, `openid-client` (skip/note if no ML-DSA), and raw `node:crypto` `verify`; run strict classical-only JWKS parser on `/api/auth/oauth2/jwks` vs `?exclude_akp=1` | Raw `node:crypto` passes; strict parser fails mixed JWKS and passes `?exclude_akp=1` / flag-off. |
| **4. Upstream Suites** | `utils` vitest/biome/tsc; Better Auth vitest (`core`, `jwt`, `oauth-provider`, `passkey`, `oidc4vci`, `haip`, `oidc4vp`) + `publint`/`attw` | All classical and new PQ tests green. |
| **5. Zentity Unit/Int** | `frontend` unit & integration, `@zentity/sdk`, `@zentity/mcp-server`, `demo-rp` tests | Wallet KEK gone, JARM erased, `ML-DSA-65` rotate/grace, dual-client tokens, `_pq` VC, MCP < 8 KB headers. |
| **6. Technical Journey (CLI)** | `apps/web/scripts/pqc-technical-journey.ts` (before UI): DCR classical (`RS256`) + PQ (`ML-DSA-65`) verified via `jose` & raw `node:crypto` + SHAKE256 `at_hash`; issue/verify/revoke `EdDSA` & `ML-DSA-65` VCs; rotate key; check `?exclude_akp=1` | Exits 0 and logs token/header byte sizes before Playwright. |
| **7. User Journey (E2E)** | `E2E_OIDC_ONLY=true pnpm exec playwright test --config playwright.config.mts --project=oidc` (`pq-signing`, `oidc4vci`, `oidc4vp`); Hardhat `e2e/web3/metamask-hardhat.spec.ts` | All OIDC, VCI/VP, CIBA, and MetaMask/Hardhat flows pass. |
| **8. OIDF Conformance** (`~/dev/personal/conformance-suite`) | `OIDCCBasicTestPlan` & `OIDCCDynamicTestPlan` with `PQ_SIGNING_ENABLED=true/false` (repo grep confirms no ML-DSA/SHAKE256 plans yet; checks classical DCR + mixed-JWKS resilience) | Zero classical regressions with `AKP` published (or documented failure confirming `?exclude_akp=1`). |

---

## 6. Demo and Verification Apps

### Existing Apps to Update

1. **`apps/demo-rp` (OAuth scenarios):** Update `validateAtHash` (`apps/demo-rp/src/lib/auth.ts:61`) to OpenID Token Hash draft 00 (SHAKE256 64B left 32B for `ML-DSA-*`, fail-closed). Keep `/bank` as the **Legacy Classical RP** pinning `RS256` against the mixed JWKS.
2. **VeriPass (`apps/demo-rp/src/scenarios/veripass/`, `apps/demo-rp/src/lib/verify.ts`):** Add a selector between `identity_verification` (`EdDSA`) and `identity_verification_pq` (`ML-DSA-65`), displaying issuer `alg`, token byte size, classical holder `cnf.jwk`, and status-list check result.
3. **Aether (`apps/demo-rp/src/scenarios/aether.ts`) & `apps/mcp`:** Keep CIBA/DPoP classical; add an automated `apps/mcp` HTTP test proving `@zentity/sdk` verifies `EdDSA` and `ML-DSA-65` tokens from the mixed JWKS under HTTP header limits.

### Is a New Minimal App Warranted?

**No separate deployed app is warranted.** A new Next.js app duplicates Vercel deployment and OAuth plumbing without adding new test coverage. Instead:
- Add a **PQ Relying Party scenario** (`/pqc`) inside `apps/demo-rp/src/scenarios/` that registers `id_token_signed_response_alg: "ML-DSA-65"`, requires `algorithms: ["ML-DSA-65"]`, checks SHAKE256 `at_hash`, and displays the `AKP` `kid` and token size side-by-side with `/bank` (`RS256`).
- Pair it with the **strict-legacy JWKS parser fixture** in `apps/web/scripts/pqc-technical-journey.ts` to prove behavior against AKP-intolerant verifiers.

### User Journeys Demonstrated

1. **SIWE + PQ-Safe Vault (Zentity + Hardhat):** Sign up with MetaMask -> Tier 1 preflight enrolls Passkey PRF or 24-word Recovery Key (zero EIP-712 vault prompts) -> complete FHE enrollment -> unlock vault on a fresh session with recovery key or passkey.
2. **PQ RP vs Legacy RP Coexistence (`/bank` + `/pqc`):** With `PQ_SIGNING_ENABLED=true`, `/bank` receives and verifies an `RS256`-3072 ID token from the mixed JWKS, and `/pqc` receives and verifies an `ML-DSA-65` ID token with SHAKE256 `at_hash`.
3. **PQ SD-JWT VC Lifecycle (VeriPass):** Issue `identity_verification_pq` (`ML-DSA-65`), present over OID4VP with an ephemeral JARM key, verify claims and signature, revoke via status list, and confirm rejection.

---

## 7. Parallel Agent Thread Plan

Every upstream thread runs in a detached git worktree under `.tmp/pqc/worktrees/<ws>` (`git -C <repo> worktree add --detach`), never touching `~/dev/better-auth/better-auth` or other active checkouts.

| Wave | Parallel Threads | Worktree Repo | Handoff Bundle | Returned to Coordinator |
| --- | --- | --- | --- | --- |
| **Wave 1 (Day 1)** | `T-utils` (WS-01), `T-ba-jwt` (WS-02), `T-ba-pk-17` (WS-04a), `T-landing` (WS-06), `T-bbs` (WS-07), `T-jarm` (WS-09 JARM) | Isolated worktree per thread | Owned paths, canonical call site, acceptance criteria, test cmd | Commit/patch + test & `publint`/`check-all` logs |
| **Wave 1b (Post D1/D2/D6)** | `T-wallet` (WS-08), `T-hops` (WS-09 internal hops) | Zentity worktrees | Decisions D1, D2, D6 + owned paths | Patch + unit/integration + Hardhat E2E logs |
| **Wave 2 (Post Wave 1)** | `T-ba-oauth` (WS-03), `T-ba-pk-18` (WS-04b), `T-ba-fork` (WS-05) | Better Auth worktrees stacked on WS-02/WS-04a | WS-01/02/04a commits + draft 00 vectors | Patch + vitest logs |
| **Coordinator Integration** | Coordinator runs `.tmp/pqc/pack-local-deps.sh` | Zentity integration branch | Verified Wave 1 + Wave 2 commits | `manifest.json` + local tarball override |
| **Wave 3 (Post Harness)** | `T-web-pq` (WS-10), `T-sdk-mcp` (WS-11) | Zentity worktree on integration branch | Packed tarballs + Decisions D3, D4, D5 | Code + unit/integration + `check-all` logs |
| **Wave 4 (Post Wave 3)** | `T-demo-e2e` (WS-12) | Zentity worktree on WS-10 + WS-11 | Local web + demo-rp + technical journey spec | Technical journey + Playwright + OIDF logs |

**Integration flow:** Zentity-only workstreams (WS-06, WS-07, WS-08, WS-09) merge to Zentity `main` as soon as their gates pass. Upstream PRs (WS-01 through WS-04b) open only after Wave 4 validates the complete local stack, in bottom-up order (`utils` -> `better-auth` `main` -> `next`), followed by `--restore` once published.

---

## 8. Risks, Open Decisions, and What Would Change the Plan

### Open Human Decisions

1. **D1 (OPAQUE vault custody):** Keep OPAQUE export key (contingent on verified Cloudflare-to-origin hybrid TLS) or remove it so only Passkey PRF and Recovery Key open the vault? *If removed, fold into WS-08.*
2. **D2 (Internal `web -> ocr/fhe` hops):** Terminate TLS 1.3 `X25519MLKEM768` in `ocr`/`fhe` (or sidecar proxy) vs app-layer `AES-256-GCM` / `MLKEM768-X25519` envelope? *Decides WS-09.*
3. **D3 (Signature sizing):** Confirm `RS256`-3072 default and `ML-DSA-65` (~4.5 KB JWT) opt-in over `ML-DSA-87` (~6.7 KB, near 8 KB proxy header limits with DPoP). *Decides WS-10.*
4. **D4 (ZK evidence retention):** Pick (a) versioned metadata + expiry/re-verification only, (b) `ML-DSA-65` verification receipts in WS-10, or (c) externally witnessed timestamps. *Decides WS-10.*
5. **D5 (fhEVM scope):** Keep current attributes with an ACL-forgery warning, or restrict on-chain writes to coarse boolean/tier flags (dropping `birthYearOffset`/`countryCode`).
6. **D6 (SIWE custody timing):** Enroll PRF/Recovery Key at Tier 1 preflight (recommended) vs initial SIWE sign-up. *Decides WS-08.*

### Key Risks and Plan Triggers

- **OIDF Token Hash draft 00 may change:** Update WS-03 and WS-12 together if the ML-DSA hash changes; pin the draft version in docs and vectors.
- **Unpatched JWKS parsers failing on `AKP`:** Mitigated by `PQ_SIGNING_ENABLED` and `?exclude_akp=1`; if key RPs or conformance fail, split PQ onto a separate `jwks_uri`.
- **Container Node/OpenSSL skew:** Dev runs Node 24.23 (`ExperimentalWarning`); Zentity targets Node 26 (`apps/web/package.json:7`). Verify Railway/Vercel ship OpenSSL 3.5+ before enabling `PQ_SIGNING_ENABLED`.
- **Composite JWS & HPKE PQ/T JWE immaturity:** Table-driven configs in WS-02/03/10 allow adding `ML-DSA-65-ES256` and hybrid JARM once `jose` supports them.
- **Unverified items to confirm during execution:** Whether `bb.js` 6.0.0 `generateProof` (`apps/web/src/lib/privacy/zk/noir/prover.worker.ts:476`) defaults to zero-knowledge UltraHonk; whether `createX5cHeaders` (`apps/web/src/lib/auth/oidc/haip/x5c-chain.ts`) matches the active JWKS key; and Cloudflare-to-Railway origin TLS group negotiation.
