# Planning task: post-quantum readiness across Zentity and its upstream libraries

You are the planner. Produce a segmented, dependency-ordered plan. Do not implement anything, do not commit, push, open PRs, or post on GitHub. Your output is a plan that three independent reviewers will assess before any work starts.

## Read first

1. `.tmp/pqc/synthesis.md` (verified decisions and disputes), then `.tmp/pqc/assessment-{astra,fable,carbon}.md` and `.tmp/pqc/brief.md` for evidence.
2. Repo-root `CLAUDE.md` (Zentity architecture), `apps/web/vendor/README.md` (how the forked Better Auth plugins are built and vendored).

## Local sources (read-only)

Never change branches, stash, reset, or write inside these checkouts; other work is in progress in them. Read with `git -C <repo> show <ref>:<path>`, `git -C <repo> log`, `git -C <repo> diff`, or clone/`git worktree add --detach` into `.tmp/pqc/upstream/<name>` if you need a working tree.

| Source | Location | Notes |
|---|---|---|
| Zentity | this checkout | branch `8c652888` at `6ffd87cb` (= `main`) |
| Better Auth | `~/dev/better-auth/better-auth` | `origin/main` = 1.7.x stable (npm `latest` 1.7.29); `origin/next` = 1.8 betas (npm `beta` 1.8.0-beta.12). Zentity installs 1.8.0-beta.11 |
| Zentity plugin fork | same repo, ref `fork/feat/zentity-plugins-v1.8` (local branches `feat/zentity-plugins-v1.8`, `-beta10`) | source of vendored `@better-auth/oidc4vci`, `haip`, `oidc4vp` (beta.10); FPA is built from beta.11 + a patch (`apps/web/scripts/rebuild-first-party-apps-vendor.sh`) |
| `better-auth/utils` | not cloned; `gh repo clone better-auth/utils .tmp/pqc/upstream/utils` (Fable already cloned one under `.tmp/pqc/`, check first) | v0.5.2 (2026-12-04) added `ml-kem`, `ml-dsa`; open PR #70 (JWK import, `isSupported`) |
| SimpleWebAuthn | `~/dev/personal/SimpleWebAuthn` | Better Auth passkey uses 13.3.3; latest 14.1.0 |
| OPAQUE | `~/dev/personal/opaque` | check whether it is the `@serenity-kit/opaque` source |
| OIDF conformance suite | `~/dev/personal/conformance-suite` | possible external validation harness |

Upstream items already known:
- better-auth/better-auth#13065 (issue) and draft PR #13098 (bytaesu): ML-DSA-44/65/87 + ES384 keys in the jwt plugin, AKP in JWKS, algs in oauth-provider `resources.ts`. Review requested from the user (gustavovalverde). Does not cover ID token alg selection, `at_hash`, discovery, or oidc4vci.
- better-auth/better-auth#12719 (the user's PR, open, base `next`): `chore(deps)!: upgrade the passkey plugin to SimpleWebAuthn 14`. Marked breaking.
- OpenID Connect Token Hash Algorithms 1.0 draft 00 (2026-09-04): ML-DSA at_hash = SHAKE256, 64-byte output, left 32 bytes; Ed25519 = SHA-512; must not infer from `alg` alone; no fallback. Better Auth `computeOidcHash` and demo-rp `ALG_TO_HASH` use SHA-256 for ML-DSA.

## Principles the plan must respect

- Better Auth is a framework, not an opinionated product. Upstream changes expose primitives and extension points with safe defaults (classical stays default), and leave policy to the consumer (Zentity). Zentity-specific policy stays in Zentity. Design each upstream API from its consumer's call site outward: show the canonical call site Zentity (and a generic Better Auth user) would write.
- `better-auth/utils` is a low-level crypto utility used by Better Auth itself. Decide what belongs there (primitives such as hybrid KEM, JWK import/export, runtime capability detection) versus in Better Auth plugins (key management, JWKS, algorithm selection) versus in Zentity (custody policy, which surfaces use what).
- Bottom-up: utils, then Better Auth core/jwt/oauth-provider/passkey, then the forked plugins (oidc4vci, haip, oidc4vp, first-party-apps), then Zentity apps (`apps/web`, `packages/sdk`, `apps/mcp`, `apps/demo-rp`, `apps/landing`). Zentity-only work with no upstream dependency (wallet custody redesign, BBS+ removal, landing copy, internal hybrid TLS) can run in parallel from the start; say so.
- Zentity has no production users: breaking changes and resets are allowed in Zentity. Upstream changes must follow each upstream repo's compatibility rules (1.7.x stable vs `next`). For every upstream change, state the target line and whether it can be backported to 1.7.x without a breaking change. Specifically answer: can the passkey SimpleWebAuthn 14 upgrade, or an algorithm-allowlist option, ship in 1.7.x?

## What the plan must contain

Write it to `.tmp/pqc/plan-neon.md` (under 4,000 words) with:

1. **End-state picture.** The target architecture after all work lands: a layered diagram (Mermaid) from utils up to Zentity apps showing which component owns which key, algorithm, and policy; plus a table of every cryptographic surface with its end-state primitive (from the synthesis).
2. **Workstreams.** Segment into independently executable workstreams sized for one agent thread each (one repo, one coherent change, reviewable as one PR). For each: goal, repo and base branch, owned paths, inputs/dependencies, the public API or contract it produces (with canonical call site), acceptance criteria, tests, upstream target line and backport answer, and which existing issue/PR it builds on (e.g. #13098, #12719, utils #70). Mark which workstreams need a human decision first (the four open decisions in the synthesis).
3. **Dependency graph and phases.** Mermaid graph of workstreams; phases with explicit gates between them.
4. **Local integration harness, before any upstream PR.** How Zentity consumes unreleased local builds of utils, Better Auth packages, and the forked plugins together (for example `pnpm` overrides with `link:`/`file:` tarballs built from local worktrees, or `pnpm pack` into a local tarball directory like the existing vendor flow), how to keep that reproducible, and how to switch back to published versions. Prove the pieces work together before PRs are opened.
5. **Validation strategy, layer by layer.** Unit and conformance vectors at each layer (e.g. RFC 9964 JWK shape, OpenID token-hash vectors, ML-KEM/hybrid KEM vectors), cross-library interop checks (jose, openid-client, an independent verifier), Better Auth test suites, Zentity unit/integration, `E2E_OIDC_ONLY` Playwright, Hardhat e2e for the wallet redesign, and where the OIDF conformance suite fits. Include a "technical journey" check (scripts/CLI that exercise issuance and verification end to end without UI) before the "user journey" check.
6. **Demo and verification apps.** Which existing apps (`apps/demo-rp`, VeriPass, Aether, `apps/mcp`) need updating, and whether a new minimal app is warranted (for example a PQ relying party that only accepts ML-DSA ID tokens, and a legacy RP that must keep working against the mixed JWKS). Describe the user journeys each must demonstrate.
7. **Thread plan.** How to run this as parallel agent threads: which workstreams start immediately, which wait, what each thread is handed, and how results flow back to the coordinator for integration. Note worktree isolation per repo.
8. **Risks, open decisions, and what would change the plan.**

Ground every claim about code in a file path or ref you read. Mark anything unverified. Your final message should be the plan's path and a 10-line summary.
