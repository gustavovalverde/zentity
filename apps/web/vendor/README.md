# Vendored packages

## Better Auth plugins

Zentity uses four plugins from the Better Auth fork. All four archives come from commit `8a39edcec334b6e52505a6bf279f5b7b23e43836` on `feat/zentity-plugins-v1.8-beta12`, based on upstream `v1.8.0-beta.12` (`2fa148ef3c5c27c49bec7dcf34c3187357936fc1`). The fork includes Zentity's first-party-apps step-up support. CIBA comes from the published `@better-auth/ciba` package.

| Archive | SHA-256 |
| --- | --- |
| `better-auth-first-party-apps-1.8.0-beta.12.tgz` | `441bd0f8462bd328946ea99a4b2860216d0e9cf1029087edf2885d75bd9a4215` |
| `better-auth-haip-1.8.0-beta.12.tgz` | `69e00c21dc742ee91d98d6269595a8bc7f584a68f6e3cf8f3f37442a51e524c3` |
| `better-auth-oidc4vci-1.8.0-beta.12.tgz` | `82df58f9a9d79f4de6dd9793a939c07e56296805b8435bd8642dc54cefde23b1` |
| `better-auth-oidc4vp-1.8.0-beta.12.tgz` | `2bb499c1b3f151859c5b69fe1a94f6481b87199b3857b7fe80319a5fdb3386e9` |

### Rebuild the archives

From the Zentity root, clone the fork into a separate directory and check out the recorded revision. Use Node.js 24 and the fork's pinned pnpm version.

```bash
git clone --branch feat/zentity-plugins-v1.8-beta12 https://github.com/gustavovalverde/better-auth.git ../better-auth-plugins
git -C ../better-auth-plugins checkout --detach 8a39edcec334b6e52505a6bf279f5b7b23e43836
./apps/web/scripts/rebuild-vendor.sh ../better-auth-plugins
```

The script verifies the checkout, installs from its lockfile, builds the plugins and their dependencies, and runs `pnpm pack` to resolve workspace peers. Compare the printed SHA-256 values with the table.

### Install in Zentity

Use the Node.js version in Zentity's `.nvmrc` and its pinned pnpm version. To replace a previously installed archive, remove workspace dependencies and reinstall from the root.

```bash
rm -rf node_modules apps/*/node_modules packages/*/node_modules
pnpm install --frozen-lockfile
```

## Confidential-chain contracts

The web app and demo relying party install `zentity-contracts-519a8d3.tgz` from this directory. The archive is from commit `519a8d3becc8ebb9e1d441fcc02486fc11e14d0a` of `feat/guarded-revoke` in the Zentity contracts repository. Its SHA-256 is `a47c3e42d80731495b8a1352b21c8cf9394c337f76ea6640bc75fc4ecd39032a`.

This is the `@zentity/contracts` 0.10.0 candidate. Its package metadata still reports 0.9.0. When 0.10.0 is published, update both applications and the lockfile to use the published package. The confidential-chain deployment must use the version 3 registry and matching compliance contracts.

Registries with `revokeIdentityForAttestation` check the issuance ID when a revocation transaction executes. Base mirrors with `revokeAttestationForGeneration` check the observed compliance generation. The app logs the risk of revoking a replacement when it falls back to address-only revocation on older contracts such as `79579c0`.
