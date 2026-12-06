import json
body = """One defect to fix before merge, inline on `types.ts`: `getKeyAlg` misresolves P-384 and AKP rows that have no `alg`, which also makes `/jwks` publish a P-384 key as `EdDSA`. The bot threads found the same cause; the inline comment adds a reproduction.

The bot threads on `jwt.mdx:458` are also right. `sessionCookieCache: true` throws at startup unless `session.cookieCache.strategy` is `"jwt"` (`jwt/index.ts:79`), so the sentence should say to turn `sessionCookieCache` off to use `compact` or `jwe`.

Two notes on code outside this diff, which separate PRs against `main` will handle:

- ML-DSA ID tokens get a SHA-256 `at_hash` (inline on `resources.ts`). Release order matters for this one.
- `oauthProvider({ dpop: { signingAlgorithms } })` is typed as `JWSAlgorithms[]`, so this PR also makes ML-DSA DPoP proofs configurable, and they verify. The private-member lists in `core/src/oauth2/dpop.ts:26` and `oauth-provider/src/client-jwks.ts:18` don't include AKP's `priv`. A DPoP proof whose header `jwk` carries `priv` is still rejected, but only because jose refuses to verify with a private `CryptoKey`. Client JWKS rejects AKP keys as an unsupported type. Nothing to change in this PR.

Checked on a5094ef with Node 24.23 and OpenSSL 3.5: the `jwt/` suites pass (204 passed, 1 skipped, the no-ML-DSA runtime case), and the oauth-provider token, resources, metadata, and RS256 profile suites pass (223)."""

c1 = """`getKeyAlg` (`jwt/adapter.ts:33`) resolves a row without `alg` from its curve and otherwise falls back to `keyPairConfig.alg`. `ALG_BY_CURVE` has no `P-384` entry, and the function ignores the `alg` member that jose always exports on AKP keys. Rows from the plugin's own `createJwk` store `alg`, so this affects custom `adapter.getJwks` and `adapter.createJwk` keyrings that don't persist the column.

Reproduced on a5094ef with a custom keyring holding an EdDSA row (with `alg`) and ML-DSA-65 and ES384 rows without `alg`, default `keyPairConfig`:

- `/jwks` publishes `{"kid":"p384","kty":"EC","crv":"P-384","alg":"EdDSA"}`. Relying parties that honor `alg` can't verify that key's tokens. The AKP key is published correctly only because its own `alg` overwrites the computed one in the spread.
- `signJWT` with `signingKeyId: "mldsa"` throws `TypeError: JWK alg and alg option value mismatch`, and with `"p384"` throws `JOSENotSupported: Invalid or unsupported JWK "alg" (Algorithm) Parameter value`.
- `signingAlgorithm: "ML-DSA-65"` and `"ES384"` both throw `no key with alg ... found in JWKS`.
- `verifyJWT` returns `{ payload: null }` for valid tokens signed by either key.

Suggested fix: add `"P-384": "ES384"` to `ALG_BY_CURVE`, and return `jwk.alg` when `jwk.kty === "AKP"` and it is one of the ML-DSA values, before the default fallback. A row-without-`alg` case for each in `multi-alg.test.ts` would cover it."""

c2 = """Note on release order, not a request to grow this PR. With `jwt({ jwks: { keyPairConfig: { alg: "ML-DSA-65" } } })` and `oauthProvider`, ID tokens are signed with ML-DSA-65, but `computeOidcHash` (`oauth-provider/src/token.ts:309`) uses SHA-256 for every `alg` that isn't `EdDSA` and doesn't end in `384` or `512`. OpenID Connect Token Hash Algorithms 1.0 (draft 00) specifies SHAKE256 with 64 bytes of output, left half, for ML-DSA-44, ML-DSA-65, and ML-DSA-87.

Reproduced on a5094ef through `/oauth2/authorize` and `/oauth2/token`, with the ID token verified against `/jwks`:

```
header alg            ML-DSA-65
at_hash               E_EzkJXRdmKwiRFyd7VSwA                       (SHA-256, left 16 bytes)
SHAKE256-64, left 32  Zflywd3bMJeSdxjnVZbIZqZ4_fKP3EuSuYBlZBwCf3A
```

A relying party that follows the draft rejects these ID tokens. A separate PR against `main` will move `computeOidcHash` to the draft's table (closed #13068 had the same SHAKE256 change). If this PR ships in a release before that one, the JWT docs should say that an ML-DSA `keyPairConfig.alg` doesn't yet produce interoperable OAuth provider ID tokens."""

payload = {
    "commit_id": "a5094ef6727fd738331a243ad2f910517b65abf2",
    "body": body,
    "comments": [
        {"path": "packages/better-auth/src/plugins/jwt/types.ts", "line": 271, "side": "RIGHT", "body": c1},
        {"path": "packages/oauth-provider/src/resources.ts", "line": 30, "side": "RIGHT", "body": c2},
    ],
}
json.dump(payload, open("review-13098.json", "w"), indent=1)
