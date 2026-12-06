# Post-quantum reintroduction: shared brief

Workspace: Zentity monorepo at this checkout (branch `8c652888`, based on `main` at 6ffd87cb). Read `CLAUDE.md` at the repo root first; it describes the architecture. Zentity is in development with no production users, so breaking changes and greenfield redesigns are allowed.

Date: 2026-12-06.

## 1. What was removed and why (from git history)

| Commit | Date | Change |
|---|---|---|
| 7f430b12 | 2026-02-24 | Migrated to PQ: recovery key wrapping RSA-OAEP-2048 -> ML-KEM-768 + AES-256-GCM; RP compliance encryption X25519 -> ML-KEM-768; SD-JWT VC issuer signing Ed25519 -> ML-DSA-65 (custom JWT signer). Library: `@noble/post-quantum`. ADR `docs/adr/privacy/0013-post-quantum-cryptographic-migration.md`. |
| 8b705b09 | 2026-03-01 | Dual-algorithm JWT signing: EdDSA default, ML-DSA-65 opt-in per client via `id_token_signed_response_alg`; combined JWKS at `/api/auth/pq-jwks`; `kty: "AKP"`. |
| 5e466ffb | 2026-03-15 | TOFU pinning of the server ML-KEM recovery public key. |
| 0b171499 (#209) | 2026-09-29 | Better Auth 1.7.6 upgrade. Every ID token forced to RS256 because the OAuth provider computes `at_hash` for the JWT plugin's RS256 key and fails with `server_error` when the signer returns another alg; discovery advertised algs absent from JWKS. ML-DSA-65 signer, ES256 key gen, per-client alg lookup removed. |
| d8dbb5ea (#210) | 2026-09-29 | Security fix: guardian/FROST recovery was unauthenticated. The vault escrowed every secret's data key to a server-held ML-KEM key (whoever held server key + DB could decrypt user secrets; nothing read the copies). Removed the escrow, recovery router, `RECOVERY_ML_KEM_SECRET_KEY`, ML-KEM helpers, `@noble/post-quantum`. RP compliance-key registration (`rp_encryption_key`) removed because nothing encrypted to those keys. ADR 0013 marked deprecated. |

Read those with `git show <sha>` as needed. Key takeaway: the removals were for (a) a Better Auth OAuth-provider limitation on ID token algs and (b) PQ surfaces that were dead code or a server-side escrow that was itself a privacy hole. PQ was never removed because it was judged unnecessary.

## 2. Current cryptographic inventory (verified in code on this checkout)

Harvest-now-decrypt-later (HNDL) = encrypted data captured today, decrypted later by a quantum computer. Signatures are only at risk at forgery time, except where a signature is *used as key material* or where *past evidence* must stay trustworthy.

| Surface | Primitive now | Quantum status |
|---|---|---|
| Vault (credential-wrapped secrets: FHE keys, sealed PII profile) — passkey PRF | HKDF -> AES-GCM | Safe (symmetric) |
| Vault — recovery key | random symmetric key | Safe |
| Vault — OPAQUE export key (`OPAQUE_SERVER_SETUP`, ristretto255 OPRF + 3DH) | OPAQUE-3DH | Partly exposed: a CRQC turns recorded OPRF transcripts into the OPRF key, enabling offline password guessing. No PQ OPAQUE standard. |
| Vault — wallet KEK (`apps/web/src/lib/privacy/credentials/wallet.ts`) | KEK = HKDF over a *deterministic* EIP-712 secp256k1 signature (RFC 6979 nonce) | **Broken under HNDL**: wallet public key is recoverable from any signature or on-chain tx; Shor recovers the private key, re-signs the fixed message, rebuilds the KEK, unwraps the vault. Database + future CRQC = plaintext FHE keys and PII profile. |
| FHE ciphertexts (TFHE, `apps/fhe`; Zama fhEVM on-chain) | lattice (LWE) | Believed PQ. But on-chain decryption permission is an ECDSA/EIP-712 signature: future forgery lets an attacker request re-encryption of public on-chain ciphertexts. |
| ZK proofs (Noir, UltraHonk, KZG over BN254) | pairings | Soundness breaks (future forged proofs); stored past proofs lose evidentiary value. Hiding/privacy believed unaffected. |
| Commitments, dedup, nullifiers | Poseidon2, HMAC-SHA256 | Safe |
| ID tokens | RS256 (forced by Better Auth oauth-provider) | Forgery-at-time risk only |
| Access tokens | EdDSA | same |
| SD-JWT VC (OID4VCI, 1-year validity) | JWT plugin keys | same, but long-lived credentials |
| BBS+ credentials (`src/lib/privacy/bbs/`) | pairing-based | unforgeability breaks; unlinkability holds |
| DPoP proofs | ES256 | at-time only |
| Passkeys (WebAuthn) | ES256 | at-time only |
| JARM encrypted VP responses (`src/lib/auth/oidc/haip/jarm-key.ts`) | ECDH-ES P-256 JWE | **HNDL exposed** (carries disclosed PII) if JWE is logged/stored or TLS is classical |
| Web push payloads | RFC 8291 ECDH P-256 | HNDL exposed, low sensitivity |
| JWKS private keys at rest | AES-256-GCM (`KEY_ENCRYPTION_KEY`) | Safe |
| TLS edge | Cloudflare (hybrid X25519MLKEM768 by default with modern browsers) | Safe-ish for browser<->edge; Railway internal hops (web->FHE/OCR) are plain HTTP over Railway private network (WireGuard, classical) |
| Landing page / whitepaper (`apps/landing/...capabilities.tsx`, `json-ld.tsx`, `zk-auth.tsx`, `content/whitepaper.md`) | — | **Still claims ML-KEM-768 and ML-DSA-65 are in use. That is false today.** |

Runtime facts (checked locally): Node v24.23.0 has `ml-dsa-65` and `ml-kem-768` in `node:crypto` and WebCrypto (`ML-DSA-65`, `ML-KEM-768`). Installed `jose` 6.2.17 already has ML-DSA-44/65/87 with `kty: "AKP"`. Installed `better-auth` is `1.8.0-beta.11`.

## 3. Better Auth state (verified against the installed package and GitHub)

- `better-auth` jwt plugin `JWKOptions.alg` union: `EdDSA | ES256 | ES512 | PS256 | RS256` only. It already supports multiple algorithms (`jwks.keyPairConfigs`, `signJWT(..., { signingAlgorithm })`, lazy minting).
- `@better-auth/oauth-provider`: ID tokens are signed with the primary `keyPairConfig.alg`; `computeOidcHash` maps EdDSA->SHA-512, *384->SHA-384, *512->SHA-512, else SHA-256 (so ML-DSA would silently get SHA-256 — no standard defines at_hash for ML-DSA); it throws if the signer's `alg` differs from the declared one. No per-client `id_token_signed_response_alg` selection found. Discovery `id_token_signing_alg_values_supported` = primary + `keyPairConfigs`.
- Upstream issue better-auth/better-auth#13065 (open, assignee bytaesu): jwt plugin ML-DSA support.
- Upstream draft PR better-auth/better-auth#13098 (author bytaesu, review requested from gustavovalverde — the user): adds ES384 + ML-DSA-44/65/87 to `JWKOptions`, AKP keys in JWKS, and adds the algs to `JWS_ALGORITHMS` in `packages/oauth-provider/src/resources.ts`. It does NOT touch ID token alg selection, at_hash, or oidc4vci issuer signing. Caveats in PR: runtime requirements (Node 24.7+, Bun 1.4+, Deno 2.8.3+, CF Workers flag), larger tokens/cookies (ML-DSA-87 near 8 KB header limits), some JWKS consumers reject sets containing AKP keys.
- `better-auth/utils` (recent, 2026-12-03/04, released v0.5.2): `feat(ml-kem): add ML-KEM key encapsulation module (#49)`, `feat(ml-dsa): add ML-DSA signature module (#50)`, `docs: add post-quantum table (#52)`, RSA-PSS/3072 fixes. Inspect with `gh api repos/better-auth/utils/...` or clone to `.tmp/`.
- Zentity vendors forked Better Auth plugin tarballs (`apps/web/vendor/`, see `apps/web/vendor/README.md`): ciba, haip, oidc4ida, oidc4vci, oidc4vp, first-party-apps.

## 4. External research (first round)

### Standards and ecosystem (Sonnet, sources in its report; secondary items marked)
- RFC 9964 (ML-DSA for JOSE/COSE, `AKP`, ML-DSA-44/65/87) published 2026-05-19.
- draft-ietf-jose-pq-composite-sigs-06 (2026-10-20): ML-DSA+ES256/Ed25519 composites; COSE codepoints TBD.
- ML-KEM for JWE: draft-ietf-jose-pqc-kem-05 (2025-12), no 2026 revision found; HPKE-hybrid JOSE is an individual draft.
- Node WebCrypto: ML-DSA/ML-KEM since v24.7 ("Modern Algorithms", stability 1.1); ML-KEM JWK in v26.1; hybrid KEMs `MLKEM768-X25519` in v26.10.
- `@noble/post-quantum` 0.7.1, self-audited, not independently audited.
- SD-JWT VC (-26), HAIP 1.0, OID4VCI/VP, EUDI ARF, ISO mDL: no PQ requirement or work item found.
- WebAuthn PQ: ML-DSA COSE ids exist via RFC 9964; likely WebAuthn L4; no certified FIDO ML-DSA authenticator; 1Password ships ML-DSA passkeys (8.12.44, not iOS); Safari 27 falls back to ES256 (secondary).
- OPAQUE PQ: none standardized; CFRG drafts draft-vos-cfrg-pqpake (hybrid PQ PAKE), draft-uri-cfrg-pquake — not OPAQUE variants.
- TLS: RFC 10024 hybrid ECDHE-MLKEM (Aug 2026, date unconfirmed); X25519MLKEM768 default in Chrome/Edge/Firefox/Safari 26+; OpenSSL 3.5 default.
- Ethereum: EF PQ team (Jan 2026), validator hash-based sigs ~2029; user accounts via account abstraction (EIP-8141 under consideration). SIWE/EIP-712 remain secp256k1.
- TFHE believed PQ (Zama claims NIST level 1 parameter set; a 2025 preprint questions documented vs used parameters). UltraHonk/KZG: quantum-vulnerable soundness, no PQ replacement in stack.

### Urgency and timelines (Haiku, sources in its report)
- Gidney (May 2025): RSA-2048 in under a week with <1M noisy qubits.
- Google Research (2026-03-31, arXiv 2603.28846): ECDLP-256 with ~1,200-1,450 logical qubits, <500k physical qubits, minutes; circuits withheld, ZK proof of existence published. Not independently reviewed.
- Executive Order 14412 (June 2026, Federal Register 2026-12909): US federal high-value systems PQ key establishment by 2030-12-31, PQ signatures by 2031-12-31. OMB M-26-15 (2026-06-24) migration plans.
- NIST IR 8547 final (2026-10-27): quantum-vulnerable public key deprecated after 2030, disallowed after 2035 (dates from secondary coverage); hybrids not disallowed.
- EU coordinated roadmap: start by end-2026, high-risk systems by 2030, rest by 2035. UK NCSC: 2028/2031/2035.
- HNDL for identity data: identity/biometric data stays sensitive for a lifetime (ISC2, May 2026); PQ cannot retroactively protect already-harvested data.

### X / social discussion (Grok)
See section 5 (appended when available).

## 5. X / social and late-2026 events (Grok; note: X search was NOT available to it, web only)

- 2026-03-31 Google Quantum AI: ECDLP-256 (secp256k1, P-256) in <1,200-1,450 logical qubits, <500k physical, minutes; points to a 2029 migration date.
- 2026-08 Oratomic/Caltech/Preskill (arXiv 2603.28627): Shor at crypto size with ~10k-26k reconfigurable atomic qubits (P-256 ~10 days at ~26k qubits).
- 2026-10 Alice & Bob (arXiv 2610.37839): RSA-2048 ~3 days on ~23k cat qubits; secp256k1 <=1 hour on ~30k (optimistic error assumptions; Gidney disputes it should move Q-Day, but separately says costs fell >100x since the IR 8547 draft and he would pull 2030/2035 forward — third-party X archive).
- 2026-10-07 IBM enters DARPA QBI Stage C; Starling target 2029. 2026-12-02 Quantinuum: 8 logical qubits fault-tolerant demo.
- 2026-10-27 NIST IR 8547 final: deprecated after 2030, disallowed after 2035; federal high-value systems PQ key establishment by 2030-12-31, signatures by 2031-12-31.
- **2026-12-02 NSA: "immediately accelerate" CNSA 2.0**, citing frontier-company disclosures affecting some cryptography in use; NSA/CISA/ONCD say not an immediate widespread threat; Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, Oracle back moving to NIST PQ standards ASAP (The Record).
- **2026-11-30 Cryptography Incident Review Group on Anthropic's lattice papers**: a new quantum algorithm for some module-lattice problems is "galactic" (far costlier than known attacks on ML-KEM/ML-DSA), but lowers long-term confidence in structured lattices. CIRG advice: keep migrating, use the highest parameter set you can, **prefer hybrids**, standardize non-lattice designs. https://cirg.org/statements/1/ — relevant to ML-KEM, ML-DSA, and plausibly to confidence in lattice FHE (TFHE is LWE/GLWE, not module-LWE in the same way; assess).
- 2026-09/10 OpenID Foundation "Post-quantum OpenID Connect" (https://openid.net/post-quantum-openid-connect/): ML-DSA is not a drop-in for RS256 (size; an unknown AKP key can make a whole JWKS fail for RPs; most JWT libraries lacked ML-DSA in Oct 2026); hybrid PQ TLS is the urgent HNDL piece.
- 2026-11-03 Yubico PQ YubiKey public beta (ML-DSA passkeys). Chrome 155 (Oct 2026) WebCrypto ML-KEM-768/1024 + ML-DSA-44/65/87; Firefox has ML-KEM only; Safari neither (WICG note 2026-12-01).
- 2026-12-05 pqshift: 63% of responding Tranco top-1000 sites negotiate X25519MLKEM768.
- Ethereum: Buterin four-part quantum plan (Feb 2026); ethereum.org (Oct 2026) path aimed ~2029, not imminent.
- No finalized PQ profile for SD-JWT VC or mDL.
