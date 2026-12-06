# Post-quantum readiness plan, v2

Revision base: Zentity `6ffd87cb`; Better Auth `origin/main` `e87420a8f0` (1.7.29), `origin/next` `84f6623218` (1.8.0-beta.12+4); `better-auth/utils` `7be4a60` (0.5.2). Built from `plan-neon.md` and the reviews `plan-review-{astra,fable,carbon}.md`. Nothing here is implemented.

## Context

Zentity's one critical quantum exposure is the wallet-derived vault key. ML-DSA token signing was removed in September because Better Auth's OAuth provider could not sign ID tokens with more than one algorithm or compute `at_hash` for ML-DSA. The goal is: symmetric vault custody, hybrid transport for identity data, classical signatures by default with opt-in ML-DSA-65 where relying parties can verify it, and truthful public claims. Upstream work lands in Better Auth as framework primitives with classical defaults; policy stays in Zentity.

## Decisions

Decided by evidence (no human input needed):

- **R1 Release lines.** Better Auth `main` accepts well-tested, non-breaking new capabilities as `patch`; `minor`/`major` changesets move to `next`. Every upstream change here is additive with omitted-value behavior preserved, so all target `main` as `patch` (including the per-client ID token algorithm), then sync to `next`. SimpleWebAuthn 14 (#12719) stays on `next`.
- **R2 Two artifacts per upstream change.** Each upstream workstream produces its PR branch on the target line and a verified forward-port on the harness base (`next`). Suites run on both.
- **R3 Other people's PRs (revised).** Neither pure review nor takeover. Our fixes that do not depend on #13098 or utils #70 (`priv` rejection, draft-00 `at_hash`, passkey allowlist, per-client ID token algorithm) go in independent PRs against `main`, so nothing waits on those authors. Only the `getKeyAlg` AKP/P-384 fix depends on #13098 and is stacked on its head (preserving its commit). A pending review on #13098 records the ID-token gaps.
- **R4 utils versioning.** Additive utils work ships as 0.5.x; widening Better Auth's peer range is also acceptable if needed and non-breaking. With R5 and D2 (TLS, no app-layer KEM), no utils change is on the critical path.
- **R5 SHAKE256.** `crypto.subtle.digest({ name: "cSHAKE256", outputLength: 512 })` equals `node:crypto` SHAKE256 on Node 24.23 and matches FIPS 202. Implement `shake256` with feature detection and `@noble/hashes` (already a utils dependency) as fallback. No `node:crypto` in the provider path, and the `at_hash` fix does not wait on a utils release.
- **R6 `at_hash`.** Follow OpenID Connect Token Hash Algorithms 1.0 draft 00 exactly: resolve the hash from the signing key, not `alg` alone (Ed25519 SHA-512; Ed448 SHAKE256-114; ML-DSA SHAKE256-64, left half). Unknown combinations fail. On `main`, inventory every algorithm that falls through to SHA-256 today (for example `ES256K` custom signers) before turning the fallthrough into an error.
- **R7 No `?exclude_akp=1`.** Relying parties follow the one discovered `jwks_uri`, so a query parameter helps nobody. Mixed key set vs a separate PQ issuer is decided by D8 from real-client evidence.
- **R8 Plugin fork base.** The vendored oidc4vci/haip/oidc4vp tarballs come from commits that exist only on the local branch `feat/first-party-apps-plugin` (`c0d9235dc0` and siblings); `fork/feat/zentity-plugins-v1.8` is beta.9 and 293 commits behind `next`. First-party-apps exists only as a patch over beta.11.
- **R9 Harness hygiene.** Never `git -C <repo> worktree add <relative path>` (it lands inside the source checkout). Use `git clone --shared` into absolute `.tmp/pqc/` paths. The harness runs in a dedicated Zentity integration worktree, never on `main`, and is local-only (Docker, Railway, and Vercel cannot see `.tmp` tarballs).
- **R10 Delete, don't patch.** BBS+ (no callers), wallet KEK and wallet binding secret, the 90-day static JARM key. Do not rebuild server escrow, RP compliance keys, `/pq-jwks`, or a signer outside the jwt plugin.
- **R11 Passkeys.** `registration.supportedAlgorithmIDs` ships as a `main` patch (SimpleWebAuthn 13.3.2 accepts it in both registration calls). #12719 (SimpleWebAuthn 14: Node 22 floor, removed export, ML-DSA-44 default) stays on `next`. Zentity pins classical algorithms until an ML-DSA passkey with PRF is tested on real hardware.

Human decisions, resolved 2026-12-06 (user accepted every recommendation):

- **D0** Push the rebased plugin fork branch to the `fork` remote. Today the only copy of the vendored plugin source is a local branch.
- **D1** OPAQUE export key as vault custody: keep, conditional on verified hybrid TLS browser-to-edge and edge-to-origin (recommended), or remove so only passkey PRF and recovery key open the vault.
- **D2** Internal web to OCR/FHE protection: hybrid TLS terminated in each service or a sidecar (recommended), or an application-layer envelope. Must cover returned OCR data too.
- **D3** RS256 at 3072 bits by default; ML-DSA-65 (not 87) as the opt-in level.
- **D4** ZK evidence: versioned records with expiry and re-verification (recommended minimum), ML-DSA-signed verification receipts, or witnessed timestamps.
- **D5** On-chain fhEVM scope: coarse tier flags only (recommended), or keep `birthYearOffset` and `countryCode`.
- **D6** Wallet custody ceremony: recovery key or passkey at the Tier 1 verification preflight (recommended) or at sign-up.
- **D7** Proof-of-Human tokens: defer PQ and keep EdDSA (recommended), or include issuance, discovery, both SDK verifiers, and a merchant journey in scope.
- **D8** Mixed JWKS (RS256 + EdDSA + AKP) behind `PQ_SIGNING_ENABLED`, or a separate PQ issuer and key set. Decide after the legacy-client tests in V3.

## Target architecture

```mermaid
flowchart TD
  subgraph U["better-auth/utils (primitives)"]
    U1["ml-dsa / ml-kem (0.5.2), shake256 (cSHAKE256 + noble fallback), AKP JWK helpers, isSupported"]
    U2["hybrid KEM MLKEM768-X25519 (only if D2 picks app-layer)"]
  end
  subgraph B["Better Auth packages (classical defaults, extension points)"]
    B1["core: priv in private-member checks"]
    B2["jwt: ML-DSA-44/65/87 + ES384 keys, AKP JWKS, getKeyAlg (#13098)"]
    B3["oauth-provider: per-client id_token_signed_response_alg, draft-00 at_hash, per-client logout keys, honest discovery"]
    B4["passkey: supportedAlgorithmIDs (main), SimpleWebAuthn 14 (next)"]
  end
  subgraph F["Zentity plugin fork on v1.8.0-beta.12"]
    F1["oidc4vci: one resolved key per credential config, status-list alg, x5c only when leaf matches"]
    F2["haip + oidc4vp: per-request ephemeral JARM key, kid lookup, decrypt once, consume once"]
    F3["first-party-apps: rebased patch, unchanged behavior"]
  end
  subgraph Z["Zentity (policy)"]
    Z1["vault: passkey PRF / recovery key (+ OPAQUE per D1); wallet = sign-in only"]
    Z2["signer: per-use algorithm table, RS256-3072 default, ML-DSA-65 opt-in"]
    Z3["SDK, MCP, demo-rp: pinned algorithms per client, draft-00 at_hash"]
    Z4["transport: hybrid TLS to origin and internal hops"]
  end
  U1 --> B2 & B3
  B1 --> B3 & F2
  B2 --> B3 & F1
  B3 --> Z2
  B4 --> Z1
  F1 & F2 & F3 --> Z2
  Z2 --> Z3
```

End-state per surface is the table in `plan-neon.md` section 1, with three changes: no `?exclude_akp=1` (R7), PoH per D7, and on-chain per D5.

## Phase index

| Phase | Workstreams | Gate to exit |
|---|---|---|
| 0a. Start now, no decisions | Z-bbs, Z-signer-fix, Z-demo-hash, Z-sdk-fixtures, Z-journey-cli, R-review | Each merges to Zentity `main` on its own gate; review drafts left pending for the user |
| 0b. Foundation | F0 (fork rebase + Zentity beta.12) | Classical unit, integration, `E2E_OIDC_ONLY` green on beta.12; D0 for the push |
| 0c. Decision-gated Zentity work | Z-custody (D1, D6), Z-transport (D1, D2), Z-chain (D5), Z-evidence (D4) | Own gates; can run alongside phases 1 to 2 |
| 1. Upstream primitives | U-utils, U-ba-patch, U-passkey | Suites green on target line and forward-port |
| 2. Upstream capabilities + fork | U-provider (next), F-vci, F-jarm | Draft-00 vectors, logout fan-out, JARM lifecycle tests |
| 3. Integration harness | H (coordinator) | Two clean frozen installs; one instance of core and better-call per importer; Node 26 |
| 4. Zentity PQ wiring | Z-pq-sign, Z-pq-vci, Z-poh (per D7) | Technical journey CLI green |
| 5. Validation | V1 to V5 | All journeys green; OIDF baseline unchanged |
| 6. Upstream PRs and restore | open our PRs bottom-up; switch to published | Published versions pass the phase 5 suite |
| 7. Public copy | Z-copy (one final pass over landing, whitepaper, JSON-LD, ADR 0013, RFCs) | Every claim maps to validated, shipped behavior |

## Workstreams

Each is one thread, one repo, one PR. Upstream threads work in `git clone --shared` copies under `.tmp/pqc/upstream/<name>`.

### Phase 0a (start now)

- **Z-copy (moved to phase 7).** The work is a spike: no landing or whitepaper changes until everything is validated. Draft branch `pqc/z-copy` (`c22a405a`) is parked as input for the final pass. Correct `apps/landing` (whitepaper, capabilities, zk-auth, home, JSON-LD) and ADR 0013 to describe shipped controls. Acceptance: every PQ claim maps to code; landing build and markdown lint pass.
- **Z-bbs.** Delete `privacy/bbs/*`, the `bbs` router and test, `BBS_ISSUER_SECRET`, `WALLET_BBS`, `@mattrglobal/pairing-crypto`, and its docs. Acceptance: no references remain; `check-all` and tests pass.
- **Z-signer-fix.** `jwt-signer.ts` `signJwt` honors `signingConfig.signingAlgorithm` before the `payload.scope` fallback. Classical behavior unchanged. Acceptance: unit tests for both paths.
- **Z-demo-hash.** demo-rp `validateAtHash` implements draft 00 from the verified key (it currently discards the key), and VeriPass erases `vpSessions.encryptionKey` on success, failure, and expiry. Acceptance: draft-00 vectors, fail-closed on unknown algorithms.
- **Z-sdk-fixtures.** `@zentity/sdk` verifier tests against a mixed JWKS fixture (RS256, EdDSA, AKP), explicit runtime capability error, `jose` 6.3.0. Default algorithms unchanged.
- **Z-journey-cli.** `apps/web/scripts/pqc-technical-journey.ts` exercising today's classical flows headlessly (DCR, authorize, token, ID token and `at_hash`, logout token, VCI issue, VP present, revoke). PQ cases are added in phase 4. This removes the circular gate in v1.
- **R-review.** Pending review (not submitted) on #13098: draft-00 `at_hash` table and key-based resolution, `getKeyAlg` for P-384 and alg-less AKP rows, `priv` rejection in DPoP and client JWKS, docs note that an ML-DSA primary key needs the provider fix. Comments drafted for utils #70: hybrid KEM must use `raw-seed`/`raw-public`/`jwk` (PKCS#8/SPKI throw for `MLKEM768-X25519`), `shake256`, and the 0.5.x peer constraint. The user publishes.

### Phase 0b

- **F0 Foundation.** Clone shared from `~/dev/better-auth/better-auth`. Rebase the three plugins from `feat/first-party-apps-plugin` onto `v1.8.0-beta.12`; replace the stale `packages/first-party-apps` with the beta.11 patch re-applied and rebased. Move every `@better-auth/*` pin in Zentity to beta.12 (four `package.json` files, `minimumReleaseAgeExclude`). Push the branch to `fork` (D0) and record it in `apps/web/vendor/README.md`. Acceptance: classical Zentity unit, integration, and `E2E_OIDC_ONLY` green; tarball SHA-256s recorded.

### Phase 0c (decision-gated, parallel with phases 1 to 2)

- **Z-custody** (D1, D6). Wallet signs in only. Delete `wallet.ts`, `deriveKekFromWalletSignature`, the wallet cache mode, `kek_source: "wallet"`, the wallet binding secret, and double-sign prompts. Wallet-only users enroll a recovery key or passkey at the chosen ceremony. Extend `trpc/routers/credential-bindings.ts`, which admits only passkey, OPAQUE, or wallet today, so a recovery key can establish, prove, and replace identity binding. Reset development data. If D1 removes OPAQUE custody, include it. Acceptance: unit (derivation rejects wallet sources), integration (recovery-only binding, recovery-key replacement, `checkRecoveryFactorChange`, `/recovery/passkey`), Hardhat e2e (wallet sign-up through FHE enrollment with a recovery key).
- **Z-transport** (D1, D2). Hybrid TLS on browser-to-edge, edge-to-origin, and web to OCR/FHE (requests and returned extracted data). Acceptance: recorded negotiated group per hop; classical-only internal connections refused.
- **Z-chain** (D5). Owns `blockchain/confidential/identity-attributes.ts` and attestation writes.
- **Z-evidence** (D4). Versioned verification records (circuit, verification key, verifier version, time).

### Phase 1 (upstream primitives)

- **U-utils** (`better-auth/utils`, 0.5.3). `shake256` per R5 with FIPS 202 vectors; AKP JWK helpers and `isSupported` if #70 has not landed them. Hybrid KEM is a separate PR only if D2 picks app-layer, with altered-ciphertext and AEAD-rejection tests.
- **U-ba-patch** (`main`, patch; forward-port to `next`). Coordinated with #13098: `priv` in `core/src/oauth2/dpop.ts` and `oauth-provider/src/client-jwks.ts`; `getKeyAlg` fixes; draft-00 `computeOidcHash` per R6. Acceptance: draft-00 vectors including both EdDSA curves; existing custom-signer behavior inventoried and tested.
- **U-passkey** (`main`, patch; then rebase #12719 on `next`). `registration.supportedAlgorithmIDs` passed to both registration calls. Acceptance: omitted value preserves today's offer and verify sets; ordering preserved; an excluded algorithm is rejected at verification.

### Phase 2 (upstream capabilities and fork)

- **U-provider** (`main`, patch, after U-ba-patch; forward-port to `next`). `id_token_signed_response_alg` end to end: registration validation (reserved field, not opaque metadata), `oauthToSchema`, admin create, client update, CIMD refresh, readback; `createIdToken` resolves the key once per client and passes `signingAlgorithm`; back-channel logout resolves keys per target client and caches by algorithm; discovery advertises only producible algorithms; custom-signer capability checked at registration, not as a token-endpoint 500; HS256 path unchanged without the jwt plugin. Open API question for review: is the standard client field enough, or does a framework consumer need a `resolveIdTokenSigningAlg` hook? Default: field only, hook if a consumer demonstrates the need.
- **F-vci** (fork on F0). Use the exported `resolveSigningKey(ctx, options, { signingAlgorithm })` once per issuance and reuse the key for header and signature; status-list signing receives its configured algorithm; per-configuration `credential_signing_alg_values_supported`; `createX5cHeaders` attaches a chain only when the leaf matches the signer; state whether the PQ credential uses a classical status list. Acceptance: empty and rotated key sets with Zentity's adapter, minting a newer key never changes a configuration's algorithm.
- **F-jarm** (fork on F0). Request publishes an ephemeral public key with `kid`; decryption resolves by protected `kid` among a bounded candidate set; decrypt once and reuse; consume the session once after validation; published `client_metadata.jwks` never contains private members. Acceptance: crossed sessions, concurrent delivery, malformed then valid retry, expiry.

### Phase 3 (coordinator)

- **H Harness.** Build every `@better-auth/*` package Zentity consumes (including adapters, telemetry, ciba, cimd, mcp, first-party-apps) from the pinned fork base plus a recorded `git format-patch` series; pack with content-hashed names into `.tmp/pqc/tarballs/` with `manifest.json` (repo, commit, patch hashes, SHA-256). Apply `pnpm-workspace.yaml` overrides in a dedicated Zentity integration worktree. Acceptance: two clean frozen installs; one `@better-auth/core` and one `better-call` per importer; public imports resolve; peers checked without overrides masking them; gates run on Node 26. `revert` (drop overrides) and `adopt-published` (pin releases, promote vendor tarballs) are separate commands.

### Phase 4 (Zentity PQ wiring, on the harness)

- **Z-pq-sign.** Per-use algorithm table (ID token per client, access token per resource, credential per configuration); RS256-3072 (D3); ML-DSA-65 key behind `PQ_SIGNING_ENABLED`, encrypted with `KEY_ENCRYPTION_KEY`, 90-day rotation and 365-day grace; admin rotation enum; header size under 8 KB with DPoP. JWKS strategy per D8.
- **Z-pq-vci.** `identity_verification_pq` (ML-DSA-65, no P-256 `x5c`) beside `identity_verification`.
- **Z-poh** (D7). Deferred by default.

## Validation

- **V1 Vectors.** FIPS 202 (SHAKE256), FIPS 203/204 ACVP known-answer tests, RFC 9964 JWK shape and thumbprints, draft-00 token-hash cases. Cross-check every PQ signature with an independent implementation (`@noble/post-quantum`), not only jose and `node:crypto`, which share OpenSSL.
- **V2 Library suites.** utils, Better Auth (`core`, `jwt`, `oauth-provider`, `passkey`), fork plugins, on both target line and harness base.
- **V3 Legacy-client compatibility.** Real clients against the default discovery path: `openid-client`, an older `jose` major, and one non-JS library (for example Python Authlib). Result decides D8.
- **V4 Technical journey.** `pqc-technical-journey.ts` with classical and PQ clients: ID token, `at_hash`, logout token, resource token, VC issue, present, revoke, key rotation, token sizes.
- **V5 User journeys.** `E2E_OIDC_ONLY` Playwright; demo-rp `/bank` and `/pqc` as distinct registered clients pinned to `["RS256"]` and `["ML-DSA-65"]`, both real UI callbacks, demo-rp bootstrapped alongside web; VeriPass pinned per credential; Hardhat wallet journey; OIDF suite at a pinned commit with a flag-off baseline first.

## Threads

| Wave | Threads (parallel) | Implementer | Review |
|---|---|---|---|
| 0a, 0b, 0c | launched 2026-12-06 (several on Astra before the role change) | as launched | Opus or Astra audit |
| 1 (remaining) | U-utils if needed | Sol | Opus or Astra; user publishes |
| 2 | U-provider, F-vci, F-jarm | Opus (provider), Sol, Neon | Astra audit |
| 3 | H | coordinator | n/a |
| 4 | Z-pq-sign, Z-pq-vci, copy pass 2 | Sol, Neon, Opus | Astra audit; Fable final review of the PQ slice |
| 5 | V3 to V5 | Neon or Sol | Astra audit |

Implementation workers are Sol, Neon, and Opus. Astra only assesses and audits.

Every thread gets: base ref, owned paths, acceptance criteria, test commands, and the decisions it depends on. Results come back as a branch or patch plus test logs, which the coordinator verifies before integrating.

## Risks

- Draft 00 may change: pin the draft version in vectors and docs.
- Node 26 and OpenSSL 3.5+ must be present on Railway and Vercel before `PQ_SIGNING_ENABLED`.
- The November 2026 module-lattice result: prefer hybrids for confidentiality; move signatures to composites when the JOSE draft and jose support them.
- #13098 may merge before U-ba-patch, shipping ML-DSA with a SHA-256 `at_hash` on 1.7.x. R-review mitigates.
