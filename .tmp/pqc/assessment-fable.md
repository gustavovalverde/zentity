# Post-quantum reintroduction: assessment (fable)

Source: branch `8c652888` at `6ffd87cb`, Node v24.23.0, installed `better-auth` 1.8.0-beta.11, `jose` 6.2.17. Paths are relative to `apps/web` unless they start with `apps/` or `packages/`. Scratch scripts: `.tmp/pqc/scratch-fable/`. I did not fetch the external sources in brief sections 4 and 5 (NSA, CIRG, OIDF, Google); they are used as stated and marked unverified.

## 1. Verdict

- **One surface is broken against harvest-now-decrypt-later today: the wallet vault KEK.** It is a hash of a signature anyone holding the secp256k1 private key can reproduce. Redesign it so a wallet authenticates but never opens the vault. No PQ algorithm fixes it.
- **Confidentiality surfaces get a hybrid KEM (`MLKEM768-X25519`), never pure ML-KEM.** Node 24.23 already has it in WebCrypto (verified). Zentity has no surface today that needs one except, optionally, the internal web to FHE/OCR hop. Do not reintroduce ML-KEM for its own sake.
- **Signatures are forgery-at-time only. Add ML-DSA-65 as an opt-in second key, never the default.** RS256 stays primary so relying parties without ML-DSA keep working. This needs upstream Better Auth work beyond PR #13098 (per-client ID token alg, `at_hash`).
- **The largest unfixable exposure is lattice FHE on a public chain.** Ciphertexts are public forever, cannot be hybridized, and GLWE is a structured lattice. Treat what goes on-chain as eventually public and keep it coarse.
- **Fix the landing page and whitepaper now.** They claim ML-KEM-768 and ML-DSA-65 in use; neither exists in the code.

## 2. Corrections to the brief

Verified as stated: the five commits and dates (`git log`); wallet KEK derivation; JARM ECDH-ES P-256; `JWKOptions.alg` union; `computeOidcHash` fallback to SHA-256 and the alg-mismatch `server_error`; PR #13098 scope (7 files, draft, head `a5094ef6`); issue #13065; utils v0.5.2 contents; jose 6.2.17 ML-DSA with `kty: "AKP"`; landing claims.

Wrong or incomplete:

1. **Passkeys are not "ES256 only".** `@better-auth/passkey` passes no `supportedAlgorithmIDs`, and `@simplewebauthn/server` 14.1.0 puts ML-DSA-44 first when the runtime supports it. On this Node the registration options are `[-48, -8, -7, -257]` (ran `scratch-fable/passkey.mjs`). Zentity already offers ML-DSA-44 passkeys, with no test covering that path.
2. **Hybrid KEM is available now.** `MLKEM768-X25519` and `MLKEM1024-P384` generate keys in Node 24.23 WebCrypto; the brief says v26.10. `X-Wing` is not supported under that name.
3. **jose latest is 6.3.0** (2026-12-05: raw public key and seed imports, SHA-3 thumbprints). jose 6.2.17 rejects every ML-KEM and HPKE JWE alg I tried (`ERR_JOSE_NOT_SUPPORTED`), so a PQ JARM has no library path.
4. **"An AKP key makes the JWKS fail" does not apply to jose.** A mixed RS256 + ML-DSA-65 JWKS verified an RS256 token with and without `kid`. The risk is real only for other RP libraries.
5. **SD-JWT VC signing alg is not fixed.** The vendored oidc4vci `signCredential` calls its own `getOrCreateSigningKey`, which takes the newest row from `adapter.getJwks` regardless of alg (`@better-auth/oidc4vci/dist/index.mjs:99-103,572-588`). Zentity's adapter returns both RS256 and EdDSA rows (`src/lib/auth/oidc/jwt-signer.ts:144`), so a credential is RS256 or EdDSA depending on mint order. I read this, I did not run it.
6. **fhEVM user decryption already uses an ML-KEM transport key** (`@zama-fhe/sdk` 3.8.0 type docs: "ML-KEM transport key pair"). Only the EIP-712 authorization is classical. Pure ML-KEM, so it inherits the lattice-confidence concern.
7. **"TFHE is not module-LWE in the same way" is too comfortable.** GLWE over a power-of-two cyclotomic ring is the module-LWE family, with small secrets and thinner margins. I cannot judge whether the Anthropic result transfers; assume confidence drops at least as much as for ML-KEM.
8. **OPAQUE exposure is narrower than stated.** The database alone gives a quantum attacker no OPRF key (it derives from `OPAQUE_SERVER_SETUP`). They need a recorded login transcript, which hybrid TLS at the edge protects, or the server secret, which already allows classical offline guessing. Argon2id still applies.
9. **Missing surfaces:** agent host and session keys (Ed25519, `packages/sdk/src/agent-registration.ts:237-300`, `apps/mcp/src/runtime/host-key.ts:84`), `did:key` Ed25519 only (`packages/sdk/src/protocol/did-key.ts`), SDK Proof-of-Human verifier pinned to `algorithms: ["EdDSA"]` (`packages/sdk/src/rp/proof-of-human.ts:267,427`), demo-rp JAR ES256 with x5c (`apps/demo-rp/src/lib/jar.ts:16`), demo-rp `at_hash` table (`apps/demo-rp/src/lib/auth.ts:61-69`), SIWE sign-in (`src/lib/auth/siwe/server.ts:89`), wallet-derived ZK binding secret (`src/lib/privacy/zk/binding-secret.ts`), on-chain attestation consent signature (`src/lib/blockchain/attestation/providers.ts:250`), and plaintext `dob_days` sent to the FHE service over HTTP (`apps/fhe/src/routes/batch.rs:17-24`).
10. **The wallet KEK also has a classical flaw.** The typed data has a zero `verifyingContract` and no origin binding (`src/lib/privacy/credentials/wallet.ts:68-73`), so any site can ask the wallet for the same signature, and the result can never be rotated.

## 3. Surfaces

| Surface | Now | Threat | Severity | Recommendation | Why |
|---|---|---|---|---|---|
| Wallet vault KEK | HKDF(deterministic EIP-712 sig) (`credentials/derivation.ts:103`) | HNDL: DB copy + future CRQC opens FHE keys and PII profile; also phishable today | Critical | **Remove** | Any secret computed from a signature is computable by whoever recovers the key |
| Wallet ZK binding secret | HKDF(same sig) | Forgery-at-time | Low | Remove with the KEK; bind to the vault key | Same root cause |
| OPAQUE export key KEK | ristretto255 OPRF + 3DH | Offline guessing after transcript capture | Medium-low | Classical for now | No PQ OPAQUE; hybrid TLS covers the transcript; password strength still gates |
| Passkey PRF, recovery key, vault key | HKDF, AES-256-GCM | None | None | Keep | Symmetric |
| JARM VP response | ECDH-ES P-256, 90-day static key (`haip/jarm-key.ts`) | HNDL only if the JWE is captured outside TLS | Low-medium | Classical for now | No JOSE PQ KEM standard, no jose support, wallets speak only ECDH-ES. Never log or store the JWE |
| SD-JWT VC issuance | RS256 or EdDSA (see 2.5), one year | Forgery-at-time; status list bounds it | Medium | Pin the alg now; ML-DSA-65 opt-in per credential configuration later | No wallet or HAIP profile verifies ML-DSA today |
| BBS+ (`privacy/bbs/`) | BLS12-381 pairings | Forgery-at-time; unlinkability holds | Low | Classical for now, or remove if RFC-0020 is not shipping | No PQ unlinkable signature exists |
| ID tokens | RS256 | Forgery-at-time, minutes | Low | Hybrid by choice: RS256 default, ML-DSA-65 per client | 4.6 KB token vs 0.56 KB (measured) |
| Access tokens, PoH tokens | EdDSA | Forgery-at-time, seconds to minutes | Low | Classical for now; ML-DSA per resource later | SDK verifier is pinned to EdDSA |
| DPoP, client attestation, agent assertions | ES256, Ed25519 | At-time, single use | Low | Classical for now | RFC 9449 ecosystems are ES256; proofs are per request, so ML-DSA adds 3 to 4 KB each |
| Passkeys | ML-DSA-44, EdDSA, ES256, RS256 offered | At-time | Low | Keep offering ML-DSA; add tests | Already on by default (2.1) |
| fhEVM decryption permission | EIP-712 secp256k1 + ML-KEM transport | Future forgery re-encrypts public ciphertexts | High, outside Zentity's control | Classical; minimize on-chain data | Ethereum accounts are secp256k1 |
| FHE ciphertexts (DB, chain) | TFHE (GLWE) | HNDL if lattices weaken | Medium, long-lived | Keep; no hybrid possible | Coarse values only (`birthYearOffset`, level, country) |
| ZK proofs | UltraHonk, KZG on BN254 | Soundness at-time; stored proofs lose evidence value | Medium for evidence | Classical; never treat a stored proof as standalone evidence | No PQ backend in Barretenberg |
| Internal web to FHE/OCR | HTTP on Railway private network | HNDL of `dob_days` and document images by an infrastructure-level recorder | Low-medium | Hybrid, if anything | Only place a hybrid KEM earns its cost |
| Web push | RFC 8291 P-256 | HNDL, low sensitivity | Low | Classical | Browser-defined; keep PII out of payloads |
| Landing, whitepaper, JSON-LD | False PQ claims | Misrepresentation | High (trust) | Remove or rewrite | `apps/landing/app/routes/capabilities.tsx:381,407`, `zk-auth.tsx:381`, `components/seo/json-ld.tsx:46-47,86`, `content/whitepaper.md:316,337,345` |

## 4. Target architecture, in order

1. **Correct the public claims.** State what is true: symmetric vault keys, hybrid PQ TLS at the edge, lattice-based FHE, classical signatures with a migration path.
2. **Redesign the wallet credential.** A wallet proves control (SIWE) and nothing else. Delete `deriveKekFromWalletSignature`, `buildKekSignatureTypedData`, the `wallet` cache mode, the wallet binding secret, the double-sign determinism checks (`src/lib/auth/siwe/client.ts:72-79`, `vault-unlock.tsx:290-294`, `siwe/server.ts:268-286`), and `kek_source: "wallet"`. A wallet account opens its vault with a passkey PRF or the recovery key, both of which exist. Wallet sign-up issues a recovery key before FHE enrollment and offers a passkey.
3. **Pin the SD-JWT VC signing alg** and stop depending on key mint order.
4. **Make the signer algorithm-agile.** `SigningAlg` becomes a table of key configs with a per-use policy (ID token, access token per resource, credential per configuration), default unchanged.
5. **Add ML-DSA-65 as an opt-in key** once upstream supports it (section 6): per-client `id_token_signed_response_alg`, per-resource `signingAlgorithm`, per-credential-configuration alg. Move to a composite (ML-DSA + Ed25519 or ES256) when `draft-ietf-jose-pq-composite-sigs` is published and jose implements it; CIRG's "prefer hybrids" argues against making pure ML-DSA the only signature anywhere.
6. **Tighten JARM without changing the algorithm:** per-request ephemeral decryption key instead of a 90-day static one, and a test that the JWE is never logged or persisted.
7. **Optional:** application-layer hybrid encryption (`MLKEM768-X25519` + HKDF + AES-256-GCM) for web to FHE/OCR request bodies, or move those hops to TLS with a hybrid group.

Do not rebuild: ML-KEM recovery escrow, RP compliance keys, a second JWKS endpoint (`/api/auth/pq-jwks`), or a custom ML-DSA JWT signer outside the JWT plugin.

## 5. End-to-end paths and tests

**Wallet redesign.**
- Sign-up: SIWE creates the account; the browser generates the vault root key and a recovery key, wraps the root under the recovery key (`kek_source: "recovery_key"`), and shows the key once. An added passkey wraps the same root under its PRF.
- Unlock: `vault-unlock.tsx` offers passkey or recovery key to wallet accounts. FPA wallet sign-in (SIWE, two rounds) is unchanged because it never touched the vault.
- Recovery rules: a wallet still counts as a second proof in `checkRecoveryFactorChange`, which is authentication, not key custody.
- Tests: unit tests that `deriveVaultKek` rejects a wallet source and that no code path imports a signature as HKDF input; update `credentials/__tests__/derivation.test.ts`, `wrap-security.test.ts`, `secrets/__tests__/vault-credentials.test.ts`; integration test for wallet sign-up issuing a recovery wrapper; Hardhat e2e (`e2e/web3/metamask-hardhat.spec.ts`) signs up with a wallet and reaches FHE enrollment through the recovery key.

**Opt-in ML-DSA-65 signatures.**
- Keys: `keyPairConfigs: [{ alg: "ML-DSA-65" }]` on the JWT plugin, minted lazily, stored through the existing adapter in the `KEY_ENCRYPTION_KEY` envelope, same 90-day rotation and 365-day grace. Extend `SIGNING_ALGS`, `algSchema` in `trpc/routers/admin.ts:16`, and `getPublishedJwks`.
- Publication: one JWKS with the AKP key (`alg`, `use: "sig"`, `kid`). Discovery lists ML-DSA-65 in `id_token_signing_alg_values_supported` only after ID token selection works; RS256 stays first.
- Selection: a client that registers `id_token_signed_response_alg: "ML-DSA-65"` gets it; everyone else gets RS256. Access tokens follow the resource's `signingAlgorithm`.
- Verification: `packages/sdk/src/rp/token-verifier.ts` has no alg pin and works wherever jose and the runtime support ML-DSA; add an explicit runtime check and error. Keep `proof-of-human.ts` on EdDSA until PoH tokens move. `apps/mcp` verifies through the SDK verifier (`transports/http.ts:189`). demo-rp adds ML-DSA to `ALG_TO_HASH` once the hash is decided upstream.
- Runtime: server only. Browsers never sign or verify these tokens; Safari and Firefox lack ML-DSA in WebCrypto, so no browser path may depend on it.
- RP without ML-DSA: sees RS256 tokens as today. The one risk is a library that rejects the whole JWKS on an unknown `kty`; ship behind an env flag, and document it.
- Tests: unit (mint, rotate, publish, envelope round trip, header size under 8 KB with DPoP), integration (token endpoint returns RS256 by default and ML-DSA-65 for an opted-in client, `at_hash` verifies, mismatch error gone), `E2E_OIDC_ONLY` spec `e2e/oidc/pq-signing.spec.ts` (register client with the alg, authorize, verify against the published JWKS, then a second client verifies RS256 against the same mixed JWKS), and SDK tests for mixed JWKS.

**Passkeys.** Add a virtual-authenticator test for an ML-DSA-44 credential (registration, assertion, PRF) or pin `supportedAlgorithmIDs` until one exists.

## 6. Upstream changes

| Library | Gap | Proposed change | Interim workaround | Covered |
|---|---|---|---|---|
| `better-auth` jwt plugin | No ML-DSA in `JWKOptions` | Merge #13098 | Zentity's own `mintSigningKey` with jose (it already signs outside the plugin) | #13065, PR #13098 |
| `@better-auth/oauth-provider` | ID token always uses primary alg; no `id_token_signed_response_alg`; mismatch throws (`resource-request-*.mjs:1973,1999-2004`) | Resolve alg per client, pass `signingAlgorithm` to `signJWT`, compute `at_hash` for the resolved alg | None clean; the check blocks a custom signer | Not in #13098; no issue found |
| same | `computeOidcHash` gives ML-DSA SHA-256 silently | Explicit table; choose the hash the OIDF PQ guidance and openid-client use, and fail on unknown algs | None | No |
| same | Discovery advertises `keyPairConfigs` as ID token algs | Advertise only algs selection can produce | Zentity already keeps EdDSA out of `keyPairConfigs` | No |
| oidc4vci (vendored fork) | Signing key is "newest row", alg unpinned | Per-configuration `credential_signing_alg`; filter keys by alg | Patch the fork tarball | No |
| `better-auth/utils` 0.5.2 | Pure ML-KEM and ML-DSA only, WebCrypto backend, no hybrid KEM, no composite, no JWK import, no fallback for browsers | Add `MLKEM768-X25519` to the KEM module and state the pure-vs-hybrid choice in the post-quantum table | Call WebCrypto directly | Open PR #70 adds JWK import, `isSupported`, non-extractable shared keys; not hybrid |
| `jose` | No PQ or hybrid JWE; no composite signatures | Wait for IETF drafts | None; do not hand-roll JWE algs | No |
| `@simplewebauthn/server`, passkey plugin | ML-DSA-44 on by default, unannounced | Option documented in `@better-auth/passkey` | Pass `supportedAlgorithmIDs` | No |
| `@serenity-kit/opaque` 1.1.0 | No PQ ciphersuite | None available | None | No |
| Zama SDK, viem/SIWE, Barretenberg | Pure ML-KEM transport; secp256k1; KZG | Ask Zama about a hybrid transport key | None | No |

PR #13098 review points: it adds the algs to `JWS_ALGORITHMS`, so a resource can pin ML-DSA for access tokens, but an ML-DSA primary key would hit the `at_hash` fallback above; the docs should say so.

## 7. Open risks and decisions

1. **Wallet accounts lose "wallet alone opens the vault."** Accept a mandatory recovery key or passkey for wallet users? I recommend yes.
2. **On-chain data.** Is a birth-year offset acceptable as eventually public if GLWE or the KMS falls? A boolean or bracket would lower the stake.
3. **Pure ML-DSA now or wait for composites?** Opt-in pure ML-DSA is defensible because RS256 remains; an ML-DSA-only issuer is not.
4. **`at_hash` for ML-DSA.** Unverified which hash OIDF or openid-client settled on. Upstream must match it.
5. **Are stored UltraHonk proofs the zero-knowledge flavor?** `prover.worker.ts:476,504` calls `generateProof(witness)` with defaults; I did not confirm what bb.js 6 defaults to. If not, stored proofs leak classically.
6. **x5c and signing key.** `createX5cHeaders` attaches a certificate chain to credentials signed by a JWKS key (2.5). I did not check that the leaf matches that key.
7. **Node version.** CLAUDE.md requires Node 26; this machine runs 24.23, where ML-DSA and KEMs are "active development" stability.
8. **External events** in the brief (CIRG, NSA, OIDF) drive the hybrid preference and were not re-verified.
