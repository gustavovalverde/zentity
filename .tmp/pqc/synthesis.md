# Post-quantum reintroduction: synthesis

Revision 6ffd87cb, 2026-12-06. Inputs: brief.md, assessment-{astra,fable,carbon}.md, plus primary-agent verification noted inline.

## Verified disputes

- Passkey registration does NOT offer ML-DSA today. `@better-auth/passkey` 1.8.0-beta.11 resolves `@simplewebauthn/server` 13.3.3, whose default is `[-8, -7, -257]` (EdDSA, ES256, RS256). The app's own 14.1.0 copy is used only by `auth/passkey/step-up.ts` (assertions). Fable was wrong, Astra right.
- OpenID Connect Token Hash Algorithms 1.0, draft 00 (2026-09-04): ML-DSA-44/65/87 use SHAKE256 with 64 bytes of output, left half (32 bytes). Ed25519 uses SHA-512. "MUST NOT infer the hash algorithm from the alg Header Parameter alone"; no fallback for unlisted algs. Better Auth `computeOidcHash` (oauth-provider) and demo-rp `ALG_TO_HASH` silently use SHA-256 for ML-DSA: non-interoperable.
- BBS+ has no client caller: no `trpc.zk.bbs.*` use outside the router; `WALLET_BBS` binding domain is only defined. Effectively dead.
- `@better-auth/core` `oauth2/dpop.mjs` `JWK_PRIVATE_FIELDS` = d,p,q,dp,dq,qi,oth,k: no `priv` (RFC 9964 AKP private member).

## Consensus (3 of 3)

1. Wallet-derived vault KEK and wallet ZK binding secret: remove. Wallet = authentication only.
2. Landing, whitepaper, JSON-LD claim ML-KEM-768 / ML-DSA-65 in use: false, fix.
3. Confidentiality: hybrid (X25519 + ML-KEM-768), never pure ML-KEM. Do not restore server escrow or RP compliance keys.
4. Signatures: RS256 default ID tokens, EdDSA access tokens; ML-DSA-65 opt-in only. Needs upstream per-client ID token alg and correct at_hash.
5. oidc4vci signs with the newest JWKS row across algorithms: pin the credential signing alg.
6. DPoP, passkeys, agent keys, SIWE, web push: classical for now.
7. On-chain fhEVM data: minimize; decryption permission is secp256k1 EIP-712.
8. ZK proofs: classical; protect evidence by versioned, dated verification records.

## Disagreements and resolution

- OPAQUE export key as vault custody. Astra: remove. Fable, Carbon: keep. Analysis: DB alone + CRQC does not yield the OPRF key (seed is in `OPAQUE_SERVER_SETUP`); attacker needs recorded OPRF transcripts, which are inside TLS. Risk is contingent on hybrid TLS all the way to the origin. Recommendation: keep, conditional on verified hybrid TLS to origin; human decision.
- Internal web to OCR/FHE hop severity: Astra, Carbon high; Fable low-medium. Raw document images and plaintext dob_days cross it. Recommendation: hybrid TLS (preferred) or app-layer hybrid.
- BBS+: Carbon remove, Astra keep-if-used, Fable remove-if-not-shipping. Verified unused: remove.
- RS256 3072-bit: Carbon only. Cheap; adopt with signer rework.
- PQ-signed verification receipts for ZK evidence: Carbon only; Astra prefers witnessed timestamps. Decide after setting evidence-retention requirement.
