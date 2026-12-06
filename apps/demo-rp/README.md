# Zentity Demo RP

A demonstration Relying Party (RP) application that showcases Zentity's privacy-preserving identity verification via OAuth 2.1 with **progressive step-up authorization**.

## What This Demonstrates

This demo shows how Relying Parties consume the [Zentity OIDC Disclosure Profile](../../docs/(protocols)/disclosure-profile.md) via progressive step-up authorization:

1. **DCR**: All scenarios self-register via RFC 7591 Dynamic Client Registration
2. **Sign-in**: Standard + proof scopes only — no vault unlock needed
3. **Step-up**: Business action triggers incremental authorization for `identity.*` scopes — requires vault unlock + exact disclosure binding

The three scope families follow the disclosure profile contract:

- **Standard** (`openid`, `email`) — account claims, no vault
- **Proof** (`proof:*`) — non-PII verification status, generally id_token + userinfo (`proof:sybil` is access-token-only)
- **Identity** (`identity.*`) — vault-gated PII, userinfo only, single-consume

No admin pre-approval is required — the user controls data access at the consent page.

## Seven Scenarios

| Scenario | Sign-In Scopes | Step-Up Scopes | Step-Up Action |
|----------|---------------|----------------|----------------|
| **Velocity Bank** | `openid email proof:verification` | `identity.name` | Open Account |
| **Nova Exchange** | `openid email proof:verification` | `identity.nationality` | Start Trading |
| **Vino Delivery** | `openid email proof:age` | `identity.name identity.address` | Complete Purchase |
| **Relief Global** | `openid email proof:verification` | `identity.name identity.nationality` | Claim Aid |
| **VeriPass** | Digital credential wallet with OID4VP verifier | eIDAS 2.0, NIST 800-63-4 | SD-JWT VC, DCQL, OID4VP, OID4VCI |
| **Aether AI** | `/aether` | CIBA agent authorization | Purchase approval via backchannel auth |
| **x402** | `openid email proof:verification` | Proof-of-Human + Base mirror compliance | HTTP 402, `PAYMENT-SIGNATURE`, `isCompliant` |

## Quick Start

### 1. Start Zentity

```bash
cd apps/web && pnpm dev  # port 3000
```

### 2. Generate Dev Certificates (for OID4VP)

```bash
cd apps/demo-rp && pnpm exec tsx scripts/generate-dev-certs.ts
```

This creates x509 certificates in `.data/certs/` for the OID4VP `x509_hash:` Client Identifier prefix.

### 3. Initialize Database

```bash
cd apps/demo-rp && pnpm run db:setup  # creates .data/ + runs db:push
```

### 4. Start Demo RP

```bash
cd apps/demo-rp && pnpm dev  # port 3102
```

**Prerequisites:** Node.js 26+, pnpm 12+, `openssl` (for certificate generation)

### 5. Try It Out

Each scenario page shows a DCR registration step, then sign-in, then step-up.

**Bank (progressive flow):**

1. Navigate to <http://localhost:3102/bank>
2. Register with Zentity (DCR) → sign in → basic claims only
3. Click "Open Account" → consent for identity.name
4. See full verified claims vs. what stays private

**Exchange (progressive flow):**

1. Navigate to <http://localhost:3102/exchange>
2. Register → sign in → basic claims
3. Click "Start Trading" → consent for identity.nationality

**Wine (age-gated flow):**

1. Navigate to <http://localhost:3102/wine>
2. Add to cart → age gate dialog → register → sign in with proof:age
3. Checkout → step-up for identity.name + identity.address

**Aid (humanitarian flow):**

1. Navigate to <http://localhost:3102/aid>
2. Register → verify identity → basic claims
3. Complete verification → consent for identity.name + identity.nationality

**VeriPass (credential wallet + OID4VP):**

1. Navigate to <http://localhost:3102/veripass>
2. Register with Zentity (DCR) → sign in
3. Obtain a credential offer from Zentity Dashboard → Credentials → paste the offer URI
4. Select a verifier scenario → choose which claims to disclose → present credential

**Aether AI (CIBA agent):**

1. Navigate to <http://localhost:3102/aether>
2. Sign in with Zentity (DCR auto-registers)
3. Chat to request a purchase — Aether initiates a CIBA backchannel request
4. Approve/deny via push notification or approval page
5. Agent receives `authorization_details` and fulfills the purchase

Aether uses the `useCibaFlow` polling hook, architecturally distinct from the OAuth code flow used by other scenarios.

**x402 (payment + compliance):**

1. Navigate to <http://localhost:3102/x402>
2. Sign in with Zentity and connect a wallet
3. Select a regulated resource and run the flow
4. The RP returns `PAYMENT-REQUIRED`; the wallet signs `PAYMENT-SIGNATURE`
5. For an identity-gated resource, the RP's server obtains a client-mode Proof-of-Human token for the signed-in user from Zentity and checks it; the token never reaches the browser or the payment payload
6. On-chain resources check Base `IdentityRegistryMirror.isCompliant(payer, level)`

Agents use `GET /api/x402/access?resourceId=<id>` instead. The 402 carries `WWW-Authenticate: DPoP algs="ES256"`, the `auth-hints` extension naming Zentity's issuer, and `extensions.zentity = { info: { minIdentityStrength }, schema }`. The agent retries with `PAYMENT-SIGNATURE`, `Authorization: DPoP <merchant-mode Proof-of-Human token>`, and a DPoP proof. The route checks, in order: the token and proof (`verifyProofOfHumanPresentation`), the identity strength, the approved terms against the route and the payment, the facilitator's verification, the token's single use, and settlement. It records the PoH and DPoP proof `jti` values in the demo's database (`presentation_replay`), so every instance refuses a token or proof that another instance accepted. On-chain resources refuse agent tokens with `401 invalid_token`.

For the on-chain resource, the demo uses the Base Sepolia deployment manifest from `@zentity/contracts`. Set `BASE_SEPOLIA_IDENTITY_REGISTRY_MIRROR` only when you need to point at a different mirror deployment. If no package manifest or override is available, the demo reports `identity_registry_mirror_not_configured` instead of silently falling back to a mock.

### x402 User Journey

The `/x402` page demonstrates three payment-time access patterns. Each pattern starts with the same visible user flow: the user signs in with Zentity, connects a Base Sepolia wallet, selects a resource, and runs the request. The resource server then returns `402 Payment Required`, the wallet signs the x402 payment payload, and the client retries with `PAYMENT-SIGNATURE`.

| Resource | User precondition | Runtime journey | What the RP learns |
|----------|-------------------|-----------------|--------------------|
| Public API | Wallet can sign and pay | Payment-only retry. No Proof-of-Human token is requested. | Payment settlement result only |
| Verified Identity | User's identity strength is `documentary_full` or stronger | The 402 response advertises `extensions.zentity.info.minIdentityStrength`. The browser retries with the payment only; the RP's server obtains a client-mode Proof-of-Human token for the user, checks its audience, subject, and key, and compares its identity strength. | Identity strength, verification and humanity flags, and payment settlement result |
| Regulated Financial API | User's identity strength is `cryptographic_chip` and the wallet has a mirrored attestation on Base Sepolia | The server-side Proof-of-Human check, then the resource server verifies that the wallet which signed the payment is compliant through `IdentityRegistryMirror.isCompliant(payer, level)`. Agents cannot use this resource. | Proof result, Base mirror boolean, payer wallet address, and payment settlement result |

The important privacy boundary is that payment-time access does not disclose raw identity data. The resource server receives no document fields, proof hashes, commitments, FHE ciphertext handles, or decrypted attributes. For the on-chain scenario, the public mirror exposes only wallet address, active mirrored attestation state, and the contract's numeric compliance level, which stays on-chain.

Common failure states are visible in the protocol trace:

1. Missing payment header: the server returns `PAYMENT-REQUIRED`.
2. Missing or invalid Proof-of-Human token: the server rejects the retry before settlement.
3. Wallet mismatch: the server rejects on-chain checks when the caller-provided wallet differs from the payment payer.
4. Mirror not configured or unavailable: the server returns a chain configuration or availability error.
5. Insufficient mirrored compliance: the server rejects access before settlement.

## Schema Changes and Deployed Databases

The demo has no runtime migrations. After pulling schema changes, push the schema to each deployed database:

```bash
DATABASE_URL=... DATABASE_AUTH_TOKEN=... pnpm db:push
```

`db:push` prompts before it truncates a table, and `--force` skips the prompt. The push deletes every `vp_session` row. It keeps `validity_notice` rows and alters `receivedAt` in place, so rows written before the change keep the text `datetime('now')` and break the latest-notice lookup with `Invalid time value`. Delete them by hand against the deployed database:

```sql
DELETE FROM validity_notice WHERE typeof(receivedAt) = 'text';
```

Current cases that need a push:

- `vp_session`: `clientId` and `signedRequest` are `NOT NULL`, and `requestFetchedAt` is new.
- `validity_notice.receivedAt`: changed from text to integer.
- `dcr_client.registrationFingerprint`: a new nullable column. Each cached scenario client registers again on its next use, because it has no fingerprint yet.
- `presentation_replay`: a new table, where the x402 merchant records the Proof-of-Human and DPoP proof `jti` values it accepted. Push it before a release that serves x402 resources.

For the OAuth token transition release, push at the step the header of `apps/web/scripts/backfill-oauth-token-transition.ts` names, right before demo-rp deploys with the web service and the MCP server.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | 3102 | Server port |
| `NEXT_PUBLIC_APP_URL` | <http://localhost:3102> | Public URL |
| `NEXT_PUBLIC_ZENTITY_URL` | <http://localhost:3000> | Public Zentity URL. Links point here, VP verification expects `<url>/api/auth` as the credential issuer, and the status list is fetched from this origin, so the demo server must reach it |
| `BETTER_AUTH_SECRET` | demo-rp-secret... | Auth secret |
| `ZENTITY_URL` | <http://localhost:3000> | Zentity server URL |
| `OAUTH_DPOP_KEY_SEED` | Required in production | Seed (min 32 chars) for the DPoP key that binds Zentity sign-in tokens. Keep it stable and different from `ZPAY_DPOP_KEY_SEED`. Without it, development uses a key that changes on every restart |
| `DATABASE_URL` | file:./.data/demo-rp.db | SQLite database URL |
| `OIDC4VCI_WALLET_CLIENT_ID` | unset | Registered VeriPass wallet client ID |
| `OIDC4VCI_WALLET_CLIENT_SECRET` | unset | Server-only secret of the registered wallet client |
| `VERIFIER_CERT_PATH` | .data/certs/ | Path to x509 dev certificates |
| `VERIFIER_LEAF_PEM` | — | Base64 leaf certificate PEM (production) |
| `VERIFIER_CA_PEM` | — | Base64 CA certificate PEM (production) |
| `CRON_SECRET` | — | Bearer secret of at least 32 characters for the VeriPass expiry job. Set it in the demo-rp Vercel project. |
| `VERIFIER_LEAF_KEY_PEM` | — | Base64 leaf private key PEM (production) |
| `ZENTITY_JWKS_URL` | — | Override JWKS endpoint for VP token verification |
| `BASE_SEPOLIA_RPC_URL` | <https://sepolia.base.org> | Base Sepolia RPC for x402 mirror reads |
| `BASE_SEPOLIA_IDENTITY_REGISTRY_MIRROR` | Package manifest | Optional deployed `IdentityRegistryMirror` override for x402 on-chain checks |
| `X402_FACILITATOR_URL` | `@x402/core`'s public facilitator | x402 facilitator that verifies and settles payments; the E2E points it at a mock |
| `DATABASE_AUTH_TOKEN` | — | Turso auth token (for remote database) |

## Architecture

- **Next.js 16** with App Router
- **Better Auth** with the `genericOAuth` plugin for scenario sign-in and step-up. When an ID token includes `at_hash` alongside an access token, the callback checks the binding with the algorithm and public key that verified the ID token. An unsupported combination or mismatched digest rejects the sign-in. [OpenID Connect Token Hash Algorithms, draft 00](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0-00.html#section-2).
- **DPoP sign-in**: `genericOAuth` signs the code exchange and refresh with one key derived from `OAUTH_DPOP_KEY_SEED` and sends `dpop_jkt` on the authorization request. Userinfo, the agent bootstrap token exchange, validity pulls, and Proof-of-Human requests present the tokens with the same key. Sign-in does not use PAR: Zentity's PAR endpoint requires a `resource` indicator, which would change the access token audience
- **shadcn/ui** for components
- **SQLite** (via better-sqlite3) for session storage
- **All-DCR**: Every route scenario self-registers via RFC 7591 and persists the `client_id` in the `dcr_client` table keyed by `scenarioId`, with a SHA-256 fingerprint of the registration body. When the scenario's body changes (for example, Aether declaring `authorization_details_types: ["payment_authorization"]`), the cached client is registered again on its next use. Apply the schema with `pnpm run db:push` against the demo-rp database before deploying a release that adds a column

### OID4VCI Issuance Flow

Register VeriPass with Zentity using `client_secret_basic`, the pre-authorized code grant, and the `openid` scope. Set the wallet client ID and secret in the demo server environment. Create offers for that client ID. The wallet receives them through `/api/veripass/issue`.

1. Pre-authorized code grant: wallet exchanges code for DPoP-bound access token
2. Nonce: wallet requests a fresh `c_nonce` from Zentity's `POST /api/auth/oidc4vci/nonce`
3. Holder key generation: ephemeral Ed25519 keypair created client-side
4. Proof JWT: signed with holder key, carries the `c_nonce`
5. Credential storage: SD-JWT VC stored in `localStorage` (not DB, not session)

### Limitations

- **In-memory JAR cache**: VP session JAR JWTs are cached in-memory (single-use). This won't work in multi-instance deployments.
- **Same-device session binding**: `/vp/complete` validates the session cookie matches the VP session creator — cross-device flows are not supported.
- **Experimental: Digital Credentials API**: `dc-api.ts` contains an experimental W3C Digital Credentials API integration path (Chrome 128+ behind flag).

## OAuth Flow

```text
Demo RP                              Zentity
  |                                     |
  |── DCR /register ──────────────────→ |
  |← client_id ──────────────────────  |
  |                                     |
  |── Sign in (basic scopes) ────────→ |
  |                                     |── User authenticates
  |                                     |── Shows consent (basic)
  |← Redirect with code ───────────── |
  |── Exchange code ──────────────────→|
  |← Access token + claims ───────────|
  |                                     |
  | [User clicks business action]       |
  |                                     |
  |── Step-up (+ identity scopes) ───→ |
  |                                     |── Shows consent (identity)
  |← Redirect with code ───────────── |
  |── Exchange code ──────────────────→|
  |← Access token + userinfo-backed identity claims ─|
  |                                     |
  Display: basic → stepped-up claims
```

## OID4VP Verifier (VeriPass)

The `/veripass` page implements a digital credential wallet with an OID4VP verifier. Users receive an SD-JWT VC from Zentity via OID4VCI, then selectively disclose verification claims to four verifier scenarios:

| Verifier | Required Claims | Use Case |
|----------|----------------|----------|
| Border Control | `verified`, `verification_level`, `nationality_verified` | Travel eligibility check with nationality attestation |
| Background Check | `verified`, `verification_level`, `document_verified` | Employment-grade identity assurance screening |
| Age-Restricted Venue | `age_verification` | Minimal disclosure age proof |
| Financial Institution | `verified`, `verification_level`, `document_verified`, `liveness_verified`, `nationality_verified` | KYC-grade assurance without raw identity disclosure |

**Presentation flow:**

1. User selects a verifier scenario
2. A DCQL query is built from the scenario's required claims
3. A VP session is created with a JAR JWT signed using x5c chain (`client_id` is `x509_hash:<leaf certificate thumbprint>`). The session row stores the signed request, and the wallet can fetch it once from `/api/oid4vp/request` before the session expires. VeriPass clears the stored response decryption key when verification succeeds or fails. Requests after the five-minute deadline are rejected. A once-per-minute Vercel cron clears keys for abandoned sessions, including when no wallet returns. The minute schedule requires Vercel Pro or Enterprise. Other hosts must schedule the same authenticated GET to `/api/cron/expire-vp-sessions`.
4. The wallet selects disclosures matching the query and creates a VP token
5. The verifier receives the `direct_post.jwt` response (JARM with ECDH-ES P-256 encryption)
6. The SD-JWT presentation is verified (see below), with the session's `client_id` as the expected KB-JWT audience
7. Disclosed claims are extracted and displayed

### SD-JWT Presentation Verification

`verifyVpToken()` in `src/lib/verify.ts` verifies the presentation with `@sd-jwt/sd-jwt-vc`:

- The `vp_token` must answer the session's DCQL query. It is either the OpenID4VP 1.0 object, keyed by the credential query id (`identity_credential`) and holding exactly one presentation, or a bare presentation string. Both forms go through the same verification. An object keyed by any other id is rejected.
- The credential's `vct` must be one the query names in `vct_values`, and the credential must carry every claim path the query lists. Claims beyond the query, such as a scenario's optional claims, are accepted.
- The issuer JWT signature must verify against the Zentity JWKS, and its `iss` must be Zentity's auth issuer, `NEXT_PUBLIC_ZENTITY_URL` followed by `/api/auth`. The comparison uses the public URL, never `ZENTITY_URL`.
- The credential must carry a `status.status_list` reference, and the Token Status List it names must mark it valid. A revoked or suspended credential is rejected, and so is a credential without a status reference.
- The status list is fetched only from the issuer's origin. A reference to any other origin is rejected without a request. The fetch follows no redirects, skips caches, and fails after 5 seconds or 64 KiB. The list must be a `statuslist+jwt` token that the Zentity JWKS verifies, that names the same issuer, and whose `sub` is the referenced URI. When the list cannot be fetched or verified, the presentation is rejected.
- Every disclosure must match an `_sd` digest the issuer signed. Disclosures are also decoded strictly, so duplicate JSON member names are rejected.
- The KB-JWT (`typ: kb+jwt`) must be signed by the holder key in the credential's `cnf.jwk`, and its `sd_hash` must cover exactly the presented issuer JWT and disclosures.
- The KB-JWT `aud` must be the session's `client_id`, its `nonce` the session nonce, and its `iat` no older than 300 seconds.
- Time checks on the credential, the status list token, and the KB-JWT allow 30 seconds of clock skew, because the status list token is minted when it is fetched and wallets set the KB-JWT `iat` from their own clocks.

The session result holds only the claims the holder selectively disclosed, not the issuer's always-visible claims such as `iss`, `vct`, or `cnf`.

## How Step-Up Works

Step-up follows the disclosure profile's interaction rules:

1. Sign-in uses **standard + proof scopes** — consent only, no vault unlock
2. Step-up calls `signIn.social()` with `identity.*` scopes — triggers vault unlock + exact binding on Zentity's consent page
3. Zentity stages the PII ephemerally (5-minute TTL, single-consume) and delivers it through the userinfo-backed disclosure path
4. Once Better Auth links the provider account, the demo saves the disclosed claims under that scenario's provider ID. A later sign-in or step-up for the same account updates the claims Zentity returned.
5. Each scenario checks its own entry in `session.user.claims` for its `stepUpClaimKeys`. After you complete bank account opening, you can visit the exchange and return to the bank dashboard with the bank profile you already shared.

The disclosure semantics (vault requirement, delivery surface, binding rules) are enforced by Zentity's auth server, not by the RP. The RP just requests the right scopes.
