# Vendored Tarballs

This directory holds packages that are not published to a public registry. Each `file:vendor/*.tgz` reference in `apps/web/package.json` resolves here, which keeps every install reproducible from a clean checkout.

## Better Auth plugins

These four artifacts come from the Better Auth fork's `feat/oidc4vci-signing-key-selection` branch, commit `5cf9d274f3628af79092615cd485d2d2ae0cb6cd`. Their peer dependencies use Better Auth `1.8.0-beta.12`.

| Tarball | SHA-256 |
| --- | --- |
| `better-auth-first-party-apps-1.8.0-beta.12.tgz` | 441bd0f8462bd328946ea99a4b2860216d0e9cf1029087edf2885d75bd9a4215 |
| `better-auth-haip-1.8.0-beta.12.tgz` | ccb876d5c87041707910ebe98b7e9aa4aa788622ad71d5faa46dba2e9eb8c3ff |
| `better-auth-oidc4vci-1.8.0-beta.12.tgz` | 6db7b4de1f132360aa9d996a5235211d3301c84cfab9d2397f1d73674be965a0 |
| `better-auth-oidc4vp-1.8.0-beta.12.tgz` | 932c55f177e5fb034131727eb5e9e7fb5966b3500932c33af91fdc778b138188 |

CIBA comes from the published `@better-auth/ciba` package. Zentity implements OpenID Connect for Identity Assurance (`verified_claims`) as an OAuth provider claims extension.

### Rebuild all four tarballs

Use Node 26 and the pnpm version pinned in the fork's `package.json`. Check out the recorded commit in a clean checkout of the Better Auth fork.

1. Run `pnpm install --frozen-lockfile` in the fork.
2. Run `pnpm turbo build --filter=@better-auth/first-party-apps --filter=@better-auth/haip --filter=@better-auth/oidc4vci --filter=@better-auth/oidc4vp`.
3. Run `pnpm pack` in `packages/first-party-apps`, `packages/haip`, `packages/oidc4vci`, and `packages/oidc4vp`. pnpm resolves the `workspace:` peer ranges when it packs each artifact.
4. Replace the four tarballs in this directory. Update the source commit above and record each archive's SHA-256 hash in the table. When the package version changes, update the `file:` references in `apps/web/package.json`.
5. From the Zentity root, run `pnpm install --lockfile-only` to update the lockfile. Verify the resulting tarballs and lockfile with `pnpm install --frozen-lockfile` from a clean checkout so pnpm reads the new archives even when the filenames stay the same.
