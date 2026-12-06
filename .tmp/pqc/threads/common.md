# Rules for every post-quantum workstream thread

Shared planning directory (absolute, read it from wherever your checkout is): `/home/ubuntu/.t3/worktrees/zentity/8c652888-e55e792b1419d68d/.tmp/pqc/`

Read first: `plan-v2.md` (your workstream section, plus Decisions), then the repo-root `CLAUDE.md` of the repo you change. `synthesis.md`, `assessment-*.md`, and `plan-review-*.md` hold the evidence; consult them for your surface.

All human decisions are resolved: D0 push the rebased fork, D1 keep OPAQUE vault custody (conditional on verified hybrid TLS), D2 hybrid TLS terminated in each service, D3 RS256-3072 default and ML-DSA-65 opt-in, D4 versioned verification records with expiry and re-verification, D5 coarse on-chain tier flags only, D6 wallet-only users enroll a recovery key or passkey at the Tier 1 verification preflight, D7 PoH stays EdDSA, D8 decided later from legacy-client evidence. Zentity has no production users: breaking changes and development-data resets are allowed in Zentity.

## Boundaries

- Work only in your own checkout. Upstream repos: work in a `git clone --shared` copy at the absolute path your task names, never inside `~/dev/better-auth/better-auth` or other existing checkouts, and never `git worktree add` with a relative path.
- Commit on the branch your task names, with Conventional Commits. No `Co-authored-by` trailers or "Generated with" footers. Never change git config or pass `--author`.
- Do not push, open PRs, post on GitHub, deploy, or change production or Railway/Cloudflare/Vercel settings, unless your task explicitly authorizes that one action.
- Before changing code, read the code it touches, its callers, and the framework contracts. Reuse existing helpers and framework extension points before writing new mechanism. Follow repo conventions (Zentity: Biome/Ultracite, `pnpm lint:fix`, deep modules, `{domain}-{concern}.ts` naming, no barrels; Better Auth: its `CONTRIBUTING.md` and changesets).
- Keep scope to your workstream. If you find a defect outside it, record it in your report instead of fixing it.
- Comments only for non-obvious invariants. Update docs that describe behavior you changed (CLAUDE.md, docs/, ADRs) in the same branch.

## Report (final message)

1. Branch and head SHA (and for upstream work, the clone path).
2. What changed, by behavior, with the main files.
3. Exact verification commands run and their results (copy failing output). Say what you could not run and why.
4. Contracts or assumptions other workstreams depend on.
5. Open issues and anything outside scope you noticed.
