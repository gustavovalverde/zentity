# Plan review: post-quantum readiness work plan

You are one of three independent reviewers (different model families). Review the plan at `.tmp/pqc/plan-neon.md`. Do not implement anything, do not commit, push, open PRs, or post on GitHub, and never change branches or write inside checkouts outside `.tmp/pqc/` (read them with `git show`/`git log`, or clone into `.tmp/pqc/upstream/`). `.tmp/pqc/plan-task.md` lists the local sources and the principles the plan had to respect; `.tmp/pqc/synthesis.md` and the three `assessment-*.md` files are the evidence it was built on.

Verify the plan's claims about code against the sources before relying on them. Check especially:

1. **Segmentation.** Is each workstream one coherent, reviewable change in one repo? Are any too big, too small, or wrongly split (for example, passkeys, utils, jwt/oauth-provider, each forked plugin)? Is anything missing?
2. **Layering and API design.** Does each upstream change fit Better Auth as a framework (primitives and extension points, classical defaults, policy left to consumers)? Is the split between `better-auth/utils`, Better Auth packages, the forked plugins, and Zentity right? Judge each proposed canonical call site from the consumer's side.
3. **Release lines.** Are the 1.7.x vs `next` targets and backport answers correct under Better Auth's compatibility rules? In particular, the passkey SimpleWebAuthn 14 upgrade (#12719) and any algorithm-allowlist option.
4. **Ordering.** Is the dependency graph right? What can run in parallel that the plan serializes, and what does it parallelize that actually depends on something?
5. **Local integration harness.** Will the proposed way of consuming local unreleased builds actually work with this pnpm workspace and the vendored tarballs? Is it reproducible and reversible? Try the critical step if cheap (for example build and pack one package from a detached worktree under `.tmp/pqc/upstream/` and resolve it in a scratch copy, never in the tracked lockfile).
6. **Validation.** Do the tests and gates prove each layer works before integration, and prove the integrated system end to end (technical journey, then user journey)? Are the right external interop checks included (jose, openid-client, an independent verifier, test vectors, OIDF conformance)?
7. **Demo apps and journeys.** Are the right apps updated or created to demonstrate both the PQ path and legacy-RP compatibility?
8. **Risks and decisions.** What did the plan miss or get wrong?

Write your review to `.tmp/pqc/plan-review-<yourname>.md` (yourname = astra, fable, or carbon), under 2,000 words: verdict (approve / approve with changes / rework) in three bullets, then numbered findings each with evidence (path, ref, or URL), consequence, and the concrete change to the plan. End with the changes you consider blocking. Your final message should be the review's path and verdict.
