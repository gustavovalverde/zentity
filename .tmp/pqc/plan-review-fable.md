# Plan review (fable): post-quantum readiness plan

Reviewed `.tmp/pqc/plan-neon.md` against Zentity `6ffd87cb`, Better Auth `origin/main` `e87420a8f0` and `origin/next` `84f6623218`, `@better-auth/utils` `7be4a60`, on Node 24.23.0 / OpenSSL 3.5.9 / pnpm 12.

## Verdict: approve with changes

- The layering, the end-state table, and the passkey backport answer are right, and nearly every file and line reference checks out.
- The plan cannot run as written: upstream workstreams are based on `main` while the harness and Zentity run on `next`, the fork base ref is wrong, and `utils` 0.6.0 violates Better Auth's peer range.
- Upstream sequencing ignores that #13098 and utils #70 are maintainers' open PRs. Holding all upstream contact until Gate 4 lets ML-DSA reach 1.7.x with a non-interoperable `at_hash`.

## Findings

### 1. Workstream bases contradict the harness base (blocking)

**Evidence.** WS-02, WS-03, and WS-04a are based on `origin/main`. The harness worktree is `origin/next`, and Zentity installs 1.8 betas only. `git diff --stat origin/main origin/next` on the touched files: `oauth-provider/src/token.ts` 1,888 changed lines, `register.ts` 625, `core/src/oauth2/dpop.ts` 322. `computeOidcHash` sits at `token.ts:309` on `main` and `:419` on `next`.

**Consequence.** WS-03 written on `main` will not apply to the harness. "Sync to next" hides a second implementation, and the code tested in Zentity is not the code proposed for 1.7.x.

**Change.** Give every upstream workstream two explicit artifacts: the PR branch on its target line and a verified forward-port on the harness base. Run the Better Auth suites on both. Develop WS-03's per-client algorithm on `next` (see finding 3).

### 2. Missing WS-00: fork rebase and beta.12 upgrade; WS-05 base ref is wrong (blocking)

**Evidence.**
- The vendored tarballs come from commits `6d5975a3`, `c0d9235d`, and `3766e740` (`apps/web/vendor/README.md`). These exist only on the local branch `feat/first-party-apps-plugin`; `git branch -r --contains 6d5975a3c0` is empty.
- `fork/feat/zentity-plugins-v1.8` (`aaeee11ee8`) is versioned `1.8.0-beta.9` and is 293 commits behind `origin/next`. The plan's line references match `feat/zentity-plugins-v1.8-beta10`, which is 177 behind.
- `packages/first-party-apps` exists on no branch. It is a patch that `rebuild-first-party-apps-vendor.sh` applies only to the exact commit `60df7b02`.
- `origin/next` is `v1.8.0-beta.12-4`. Zentity pins `1.8.0-beta.11` in four `package.json` files.

**Consequence.** WS-05 depends on WS-02, so the fork must sit on a base that contains WS-02. That is a rebase of three plugins plus the FPA patch, which the plan neither sizes nor schedules. The pack script lists `@better-auth/first-party-apps`, which it cannot build.

**Change.** Add WS-00 before any PQ work: rebase the three plugins and the FPA patch onto one pinned harness base (tag `v1.8.0-beta.12`), push the branch to the fork, move Zentity to beta.12, and require green classical unit, integration, and `E2E_OIDC_ONLY` runs. WS-05 then bases on that pushed ref.

### 3. Release-line statements conflict with Better Auth's rules

**Evidence.** `CONTRIBUTING.md` (Branch Targeting): `main` takes fixes and additive, non-breaking capabilities; "Automation moves PRs with `minor` or `major` changesets from `main` to `next`." #13098 targets `main` with `patch` changesets.

**Consequence.** "`main` (1.7.x minor)" in WS-02, WS-03, and WS-04a cannot happen. A minor changeset ships in 1.8.

**Change.** State the changeset per PR:
- `priv` rejection, the `getKeyAlg` P-384 and AKP fix, and the `at_hash` table: `patch` on `main`.
- `registration.supportedAlgorithmIDs`: `patch` on `main`. The backport verdict is correct: 13.3.2 accepts the option in both calls (`generateRegistrationOptions.ts:101`, `verifyRegistrationResponse.ts:62`), and 14.1.0 has `engines.node >=22` and defaults to `[ML_DSA_44, EdDSA, ES256, RS256]`.
- Per-client `id_token_signed_response_alg`: a new capability with registration, discovery, and storage surface. Target `next`. No ref has it today (`git grep` is empty on both lines).
- In the `at_hash` table, replacing the SHA-256 fallthrough with a throw changes behavior on stable for custom `jwt.sign` users (for example `ES256K`). List every algorithm that falls through today before throwing.

### 4. Upstream PR ownership and timing (blocking)

**Evidence.** utils #70 is Bekacru's branch (`better-auth:feat/post-quantum-improvements`, +1,180). #13098 is bytaesu's draft in the org repo, base `main`, with the user's review requested. It touches `jwt/{index,types,jwt.test}.ts` and `resources.ts`, not `token.ts`, `adapter.ts`, or `dpop.ts`.

**Consequence.** WS-01 and WS-02 say "finish" and "complete" PRs the user does not own, and section 7 opens nothing upstream until Wave 4. If #13098 merges first, 1.7.x can sign ID tokens with ML-DSA as the primary algorithm, hash `at_hash` with SHA-256 (`token.ts:309-322`), and accept AKP JWKs carrying `priv` in DPoP and client JWKS.

**Change.** Split "review now" from "our PRs later". In Wave 1, prepare a pending review on #13098 for the user to publish, covering the `at_hash` table, `getKeyAlg`, and `priv`, and review comments on #70. Our own PRs then stack on what merges. Keep the Gate 4 rule only for PRs that add new public API.

### 5. SHAKE256 needs no Node-only module, and WS-03 need not wait on utils

**Evidence.** The plan found that `subtle.digest({ name: "SHAKE256" })` fails. But `crypto.subtle.digest({ name: "cSHAKE256", outputLength: 512 }, data)` works on Node 24.23, equals `createHash("shake256", { outputLength: 64 })`, and matches the FIPS 202 empty-message vector (`46b9dd2b0ba88d13…`). It comes from the same WebCrypto extension that provides `ML-DSA-*`.

**Consequence.** A `hash.node.ts` split puts a `node:crypto` import into the OAuth provider's path. The WS-01 to WS-03 edge puts a utils release and a catalog bump on the critical path for a single digest call.

**Change.** Implement `shake256` over `cSHAKE256` with feature detection, either in utils `hash.ts` or directly in `computeOidcHash`, and drop the hard edge. Unverified: Deno, Bun, and Workers support.

### 6. `@better-auth/utils` 0.6.0 breaks the peer range (blocking)

**Evidence.** `catalogs.peer` on `main` and `next`: `'@better-auth/utils': ^0.4.2 || ^0.5.0`. I packed the utils clone, re-versioned the tarball to 0.6.0, and resolved it in a scratch copy of the Zentity manifests. `pnpm peers check` reports `✕ unmet peer @better-auth/utils, Installed: 0.6.0` for `apps/web`, `apps/mcp`, and `apps/demo-rp`.

**Consequence.** "Compatible with 1.7.x and 1.8.x" is false for 0.6.0, and Gate 2 ("resolves without peer conflicts") fails.

**Change.** Ship the additive work as 0.5.3, or add a peer-range PR on both lines as a prerequisite.

### 7. Segmentation

- **WS-01 is two changes.** Hybrid KEM has no consumer unless D2 picks the app-layer envelope; JARM hybrid waits on jose, and no Zentity code references ML-KEM. Split it into 01a (#70 review, AKP, capability probe) and 01b (hybrid KEM, gated on D2). `MLKEM768-X25519` does generate in Node 24.23 WebCrypto, so 01b is feasible.
- **WS-09 is two changes.** JARM ephemeralization (TypeScript, no decision) and internal hops (Python, Rust, infrastructure, D2). Section 7 already runs them as two threads. `push-sender.ts` and the "Web Push redaction test" have no stated goal: explain or drop.
- **WS-10 is too big.** Split it into signer, JWKS, and RS256-3072; the VCI PQ credential; and three items that have no upstream dependency and belong in Phase 0: the passkey pin, `publicKeyJwk` on agent registration, and ZK evidence versioning (D4). The pin changes nothing until WS-04b, because the plugin resolves SimpleWebAuthn 13.3.3, whose default is already classical.
- **WS-05** lists `packages/oidc4vp/src/*` with no stated change, and no private-member list exists there. Drop it.

### 8. Ordering

- WS-11 does not depend on WS-10. The installed jose 6.2.17 already verifies ML-DSA (`jws_algorithms.js:61-63`), so "upgrade to 6.3.0" is hygiene. The SDK can start on Day 1 against a mixed-JWKS fixture.
- The demo-rp `validateAtHash` fix (`apps/demo-rp/src/lib/auth.ts:59-76`) is a pure function. Start it on Day 1.
- WS-03's `at_hash` half depends on WS-02 only for the algorithm names.

### 9. API design

- **WS-05:** do not patch the fork's private `getLatestSigningKey` (`oidc4vci/src/utils/jwt.ts:90`). `resolveSigningKey(ctx, options, { signingAlgorithm })` is exported from `better-auth/plugins` (`jwt/sign.ts:104`) and already selects by algorithm and lazy-mints from `keyPairConfigs`.
- **WS-05 acceptance:** `haip/jarm.ts:38` and `vp-request.ts:81` strip private members before publishing a key; they do not reject. Assert that `priv` never appears in the published `client_metadata.jwks`.
- **WS-03:** `signJWT` already forwards `signingAlgorithm` to a custom signer (`sign.ts:337-341`); only `createIdToken` omits it. Check the custom-signer algorithm at registration, not as a 500 at the token endpoint.
- **`?exclude_akp=1`:** discovery publishes one `jwks_uri`, so a query parameter helps no relying party that follows discovery. Treat `PQ_SIGNING_ENABLED` as the mitigation and decide on a separate key set from test evidence.

### 10. Local harness: the mechanism works, the recipe does not yet

**Tried.** A `file:` override in `pnpm-workspace.yaml`, relative to the workspace root, with `pnpm install --lockfile-only --no-frozen-lockfile` in a scratch copy: 4.7 seconds, one utils instance, zero remaining `utils@0.5.1` references, 220 lockfile lines changed, and the direct pin in `apps/web` was overridden. The tracked tree is untouched.

**Defects.**
- `git -C ~/dev/better-auth/better-auth worktree add --detach .tmp/pqc/worktrees/better-auth` resolves the relative path inside the Better Auth checkout. Use an absolute path, and remove the worktree on restore; that repository already has more than 50.
- The package list is incomplete. Packed `better-auth` pins `workspace:*` siblings to exact versions, and Zentity pins `ciba`, `cimd`, `mcp`, and `drizzle-adapter` at beta.11. Override or pack every `@better-auth/*` package, or WS-00 moves all pins first.
- A disposable local integration branch is not reproducible. Record a pushed fork ref or a `git format-patch` series in `manifest.json`.
- `--restore` mixes two actions: reverting the harness, and adopting published releases with promoted vendor tarballs. Make them separate commands.
- `.tmp` tarballs are invisible to Docker, Railway, and Vercel builds. State that the harness is local-only.

### 11. Validation gaps

- Raw `node:crypto` is the same OpenSSL that backs jose, so it is not independent. Add a pure-JS verifier (`@noble/post-quantum`) and FIPS 204 known-answer vectors; cross-check SHAKE256 with `@noble/hashes`.
- Unverified by the plan and by me: whether Token Hash draft 00 publishes test vectors. If not, "byte-exact match with draft vectors" needs two independent implementations.
- The legacy-RP proof uses a hand-written strict parser. Use real clients (`openid-client`, an older jose major, one non-JS library).
- Pin the OIDF suite commit and record the baseline with the flag off first.
- The harness runs Node 24.23 while the apps target `26.x`. Run the gates on Node 26, the deployed runtime.

### 12. Demo apps

Agree: no new app; a `/pqc` scenario beside `/bank`. The scenario needs WS-03, so the demo cannot precede the per-client algorithm.

## Blocking changes

1. Reconcile bases: per-line PR branch plus a verified forward-port for each upstream workstream (finding 1).
2. Add WS-00 and correct the WS-05 base ref (finding 2).
3. Fix changeset and line targeting; move the per-client ID token algorithm to `next` (finding 3).
4. Prepare the #13098 and #70 review feedback in Wave 1; do not "complete" maintainers' PRs (finding 4).
5. Release utils as 0.5.x or widen the peer range first (finding 6).
6. Repair the harness recipe: absolute worktree path, full package set, reproducible patch stack (finding 10).
