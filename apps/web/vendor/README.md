# Vendored Tarballs

This directory holds packages that are not published to a public registry. Each `file:vendor/*.tgz` reference in `apps/web/package.json` resolves here, which keeps every install reproducible from a clean checkout.

## Better Auth plugins

These four artifacts come from the Better Auth fork's `feat/zentity-plugins-beta13` branch, commit `617fe490681de74723b99a787e7c3903f5e474d7`. Their peer dependencies use Better Auth `1.8.0-beta.13`.

| Tarball | SHA-256 |
| --- | --- |
| `better-auth-first-party-apps-1.8.0-beta.13.tgz` | c9644fafa301d6b323569ac01d45abac27e81e1eff85357eda87619a1673a899 |
| `better-auth-haip-1.8.0-beta.13.tgz` | 0231a60bea08f0ada2d4496874fc3377b1c02becf5f51c58f29e3b1722b8ac83 |
| `better-auth-oidc4vci-1.8.0-beta.13.tgz` | 1a575d4e16782ace1b7a79371c60030513a8a84c24e8c70b62b29f389bc4826e |
| `better-auth-oidc4vp-1.8.0-beta.13.tgz` | 0e1a39b1aa59fe58b3943a6fc3b150377b413b197e956f835a570d6d39826908 |

CIBA comes from the published `@better-auth/ciba` package. Zentity implements OpenID Connect for Identity Assurance (`verified_claims`) as an OAuth provider claims extension.

### Rebuild all four tarballs

Use Node 26 and the pnpm version pinned in the fork's `package.json`. Check out the recorded commit in a clean checkout of the Better Auth fork.

1. Run `pnpm install --frozen-lockfile` in the fork.
2. Run `pnpm turbo build --filter=@better-auth/first-party-apps --filter=@better-auth/haip --filter=@better-auth/oidc4vci --filter=@better-auth/oidc4vp`.
3. Run `pnpm pack` in `packages/first-party-apps`, `packages/haip`, `packages/oidc4vci`, and `packages/oidc4vp`. pnpm resolves the `workspace:` peer ranges when it packs each artifact.
4. Replace the four tarballs in this directory. Update the source commit above and record each archive's SHA-256 hash in the table. When the package version changes, update the `file:` references in `apps/web/package.json`.
5. From the Zentity root, run `pnpm install --lockfile-only` to update the lockfile. Verify the resulting tarballs and lockfile with `pnpm install --frozen-lockfile` from a clean checkout so pnpm reads the new archives even when the filenames stay the same.

## Confidential-chain contracts

The web app and demo relying party install `zentity-contracts-c926b71.tgz` from this directory. The archive is from commit `c926b7148ea7221c5abb487266f0b0da69ff85d9` of `feat/consent-bound-permits` in the Zentity contracts repository. Its SHA-256 is `6047155188b8d2f951d78818a56cb91868294fa8e891ec559c3fe65b11fd8e06`.

This is the `@zentity/contracts` 0.10.0 candidate. Its package metadata still reports 0.9.0. When 0.10.0 is published, update both applications and the lockfile to use the published package. The confidential-chain deployment must use the version 3 registry and matching compliance contracts.

Registries with `revokeIdentityForAttestation` check the issuance ID when a revocation transaction executes. Base mirrors with `revokeAttestationForGeneration` check the observed compliance generation. The app logs the risk of revoking a replacement when it falls back to address-only revocation on older contracts such as `79579c0`.
