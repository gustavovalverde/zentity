# Assessment task: reintroducing post-quantum cryptography in Zentity

You are one of three independent assessors (different model families). Work read-only on the code: do not edit any tracked file, do not commit, push, or open PRs. You may clone upstream repos into `.tmp/pqc/upstream/` and run read-only commands, tests, or small throwaway scripts under `.tmp/pqc/scratch-<yourname>/`.

Start by reading `.tmp/pqc/brief.md` (the shared evidence brief) and the repo-root `CLAUDE.md`. Treat the brief as leads, not truth: verify claims you rely on against the code, `git show`, installed packages under `apps/web/node_modules`, and upstream sources. Say which claims you verified and which you could not.

Zentity has no production users. Breaking changes, data-format resets, and greenfield redesign of a subsystem are all allowed. Do not preserve compatibility for its own sake.

## Assess

1. **Information.** Which of the brief's claims are solid, which are weak or wrong, and what is missing? Weigh the late-2026 events (Google ECDLP estimate, NSA 2026-12-02 acceleration, the Anthropic module-lattice result and CIRG's "prefer hybrids", OIDF's ML-DSA interop warning).
2. **Architecture.** Map every place Zentity uses asymmetric cryptography or derives keys from it (web app, `packages/sdk`, `apps/mcp`, `apps/demo-rp`, `apps/fhe`, wallet/Web3 flows, Noir circuits, vendored Better Auth plugins in `apps/web/vendor/`). Correct or extend the inventory in brief section 2.
3. **Implications.** For each surface: threat (HNDL vs forgery-at-time vs past-evidence integrity), data lifetime, severity, and what reintroducing PQ costs (sizes, interop, performance, browser support, UX). Explicitly judge: wallet-derived vault KEK, OPAQUE export key, JARM, SD-JWT VC and BBS+ issuance, ID/access tokens, DPoP, passkeys, fhEVM decryption permissions, ZK proof soundness, internal service transport, and the landing/whitepaper claims. State whether each should be pure PQ, hybrid, or left classical for now, and why (consider the lattice-confidence result).
4. **End-to-end path.** For the surfaces you recommend changing, describe the full working path: key generation and storage, JWKS/discovery publication, client/RP verification (including `packages/sdk`, `apps/demo-rp`, `apps/mcp`), browser vs server execution, key rotation, tests (unit, integration, `E2E_OIDC_ONLY` e2e), and how a relying party with no ML-DSA support keeps working.
5. **Upstream state.** Inspect recent Better Auth work precisely:
   - `better-auth/utils` (released v0.5.2 on 2026-12-04): the ML-KEM (#49) and ML-DSA (#50) modules and the post-quantum docs table (#52). What APIs do they expose, what backend do they use (WebCrypto vs noble), what runtimes, what is missing (hybrid KEM, composite signatures)?
   - better-auth/better-auth PR #13098 and issue #13065 (`gh pr view/diff`), the installed `better-auth` 1.8.0-beta.11 jwt plugin and `@better-auth/oauth-provider` (ID token alg selection, `computeOidcHash`, discovery, JWKS), and the oidc4vci/haip/oidc4vp plugins Zentity vendors.
   - `jose` (installed 6.2.17 and latest), Node WebCrypto, `@noble/post-quantum`, `@sd-jwt/*`, the OPAQUE library Zentity uses, viem/SIWE, Zama fhEVM relayer SDK, Noir/Barretenberg.

## Deliver

Write your report to `.tmp/pqc/assessment-<yourname>.md` (yourname = astra, fable, or carbon) with these sections, concise and evidence-backed (file:line or URL for each non-obvious claim):

1. Verdict in five bullets or fewer.
2. Corrections to the brief.
3. Surface-by-surface table: surface, current primitive, threat class, severity, recommendation (pure PQ / hybrid / classical-for-now / remove), rationale.
4. Target architecture: the architectural changes Zentity should make, ordered, including anything to redesign from scratch (for example the wallet credential path), and what to delete.
5. End-to-end path for each change, with the tests that prove it.
6. Upstream changes required, per library, each with: the gap, the proposed change, whether Zentity can ship an interim local workaround, and whether an existing issue/PR covers it.
7. Open risks and questions that need a human decision.

Keep the report under 2,500 words. Your final message should be the report's path and its verdict bullets.
