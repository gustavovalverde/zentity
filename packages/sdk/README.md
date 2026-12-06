# `@zentity/sdk`

Canonical Zentity integration package for agents, relying parties, and installed apps.

## Install

```bash
pnpm add @zentity/sdk
```

## Quickstart

```ts
import { createAgent } from "@zentity/sdk";
import {
  buildLoopbackClientRegistration,
  createFirstPartyAuthFileStorage,
  createInstalledClientAuth,
} from "@zentity/sdk/node";
import { createDpopClientFromKeyPair } from "@zentity/sdk/rp";

const issuerUrl = "http://localhost:3000/api/auth";
const installedAuth = createInstalledClientAuth({
  issuerUrl,
  storage: createFirstPartyAuthFileStorage({
    issuerUrl,
    namespace: "example-cli",
  }),
  clientRegistrationRequest: buildLoopbackClientRegistration({
    clientName: "Example CLI",
    grantTypes: ["authorization_code", "refresh_token"],
    scope: "openid email",
  }),
  loginScope: "openid email",
});

const session = await installedAuth.ensureOAuthSession();
const agent = createAgent({
  issuerUrl,
  clientId: session.clientId,
  dpopClient: await createDpopClientFromKeyPair(session.dpopKey),
});
```

The session's `accessToken` is the login token itself, bound to `session.dpopKey`, and `session.accountSub` is the subject UserInfo returns for it.

Installed apps that initiate CIBA should register as confidential clients with a per-install signing key. With `privateKeyJwt: true`, the SDK generates and persists an ES256 keypair, registers its public JWK, and exposes the private signing material on `InstalledOAuthSession.clientAuth`. Pass it to `createAgent` to sign CIBA assertions. The SDK uses the issuer URI advertised by discovery as `aud`, matching Zentity's configured private-key-JWT audience profile. The same key is used for PAR, code exchange, token exchange, and refresh.

`createFirstPartyAuthFileStorage` keeps this key beside the install's DPoP key and tokens in its issuer-scoped state file under `~/.zentity/<namespace>/first-party-auth/`, with directory mode `0700` and file mode `0600`. Keep that file across restarts so the registered client remains usable. Turning on `privateKeyJwt` for an install that previously used a public registration changes its registration metadata. The SDK creates a new confidential registration, clears tokens bound to the old client, and asks the user to sign in again. The existing file and its other installation keys remain in place.

```ts
const installedAuth = createInstalledClientAuth({
  issuerUrl,
  storage: createFirstPartyAuthFileStorage({ issuerUrl, namespace: "example-agent" }),
  clientRegistrationRequest: buildLoopbackClientRegistration({
    clientName: "Example agent",
    grantTypes: ["authorization_code", "refresh_token", "urn:openid:params:grant-type:ciba"],
    scope: "openid email",
  }),
  loginScope: "openid email",
  privateKeyJwt: true,
});

const session = await installedAuth.ensureOAuthSession();
const agent = createAgent({
  issuerUrl,
  clientId: session.clientId,
  clientAuth: session.clientAuth,
  dpopClient: await createDpopClientFromKeyPair(session.dpopKey),
});
```

## Agent Bootstrap

Zentity's token exchange issues only scopes the login token was granted. An agent that registers with Zentity therefore adds the bootstrap scopes from `@zentity/sdk/agent-contract` (`AGENT_BOOTSTRAP_SCOPES`) to `loginScope` and to the registration's `scope`, then exchanges the login token for a bootstrap token with `exchangeLoginToken` when it registers its host and sessions.

```ts
import { AGENT_BOOTSTRAP_SCOPES } from "@zentity/sdk/agent-contract";

const loginScope = ["openid email", ...AGENT_BOOTSTRAP_SCOPES].join(" ");

const installedAuth = createInstalledClientAuth({
  issuerUrl,
  storage: createFirstPartyAuthFileStorage({
    issuerUrl,
    namespace: "example-agent",
  }),
  clientRegistrationRequest: buildLoopbackClientRegistration({
    clientName: "Example agent",
    grantTypes: [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange",
    ],
    scope: loginScope,
  }),
  loginScope,
});

const bootstrap = await installedAuth.exchangeLoginToken({
  audience: deriveAppAudience(issuerUrl),
  scope: AGENT_BOOTSTRAP_SCOPES.join(" "),
});
```

## Agent Approvals

`agent.requestApproval` and `requestCibaApproval` resolve to a `CibaTokenSet`. Treat its `accessToken` as opaque: Zentity's access tokens name the user and the agent by pairwise identifiers meant for their audience, and carry no approval details for the client. The token set states the approval instead. `oversight` says how and when the user approved, for every approval. When a verified agent made the request, `capabilities`, `delegation`, and `aapClaimsVersion` say what the approval authorizes. `agent.requestCapability` reuses a token set only when a capability grant approved it (`oversight.method` is `capability_grant`), its `capabilities` name the action, and the later request asks for the same audience, scope, resource, and authorization details. A token set from a manual approval answers only the request the user saw, so the next call asks again.

## Confidential Clients

Zentity requires client authentication for CIBA. Register the client as confidential, then provide its credentials in `createAgent`'s `clientAuth` option. Use `clientAuth: { clientSecret }` for `client_secret_basic`, or pass `session.clientAuth` from an installed client registered with `privateKeyJwt: true` to sign `private_key_jwt` assertions. Use the method that matches the client's registration.

The lower-level `exchangeToken` (`@zentity/sdk/fpa`), `beginCibaApproval`, `pollCibaTokenOnce`, and `requestCibaApproval` functions also accept an optional `clientSecret`. With it, the request authenticates with `client_secret_basic` (RFC 6749 §2.3.1) and sends no `client_id` in the body. Without it, the request sends `client_id` without client authentication, which does not satisfy Zentity's CIBA requirement.

## Sub-paths

- `@zentity/sdk`: agent runtime helpers
- `@zentity/sdk/rp`: relying-party token verification, DPoP, proof-of-human, x402 helpers
- `@zentity/sdk/protocol`: shared protocol types such as `AccessTokenClaims` (what a resource server reads from a Zentity JWT access token) and `AgentAuthorization`
- `@zentity/sdk/agent-contract`: agent bootstrap scopes and the `agent-configuration` document schema shared by Zentity and agent runtimes
- `@zentity/sdk/fpa`: first-party app auth
- `@zentity/sdk/node`: Node/Bun installed-client helpers and file storage
- `@zentity/sdk/testing`: fixture keys, PoH token mocks, mock issuer

## DPoP Requests

Send DPoP-bound requests through `DpopClient.fetch`. The client signs a proof for each attempt and handles server nonces (RFC 9449 §8 and §9).

```ts
import { createDpopClient } from "@zentity/sdk/rp";

const dpopClient = await createDpopClient();

const tokenResponse = await dpopClient.fetch(tokenEndpoint, {
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ grant_type: "client_credentials" }),
});

const userInfo = await dpopClient.fetch(userInfoEndpoint, { accessToken });
```

The client handles nonces as follows:

- It remembers the latest `DPoP-Nonce` header from each origin, on success and error responses, and puts that nonce in the next proof for the origin.
- It retries a request once when the server answers `use_dpop_nonce` with a nonce the proof did not already carry. An authorization server sends this error in a 400 JSON body. A resource server sends it in a 401 `WWW-Authenticate: DPoP` challenge.
- It returns every other response unchanged, including errors such as `invalid_grant` that carry a `DPoP-Nonce` header, and a `use_dpop_nonce` error that repeats the nonce already sent.

With `accessToken` set, the proof carries the token hash (`ath`) and the request carries `Authorization: DPoP <accessToken>`.

Pass `fetch` to send the request through your own transport. The client calls it with `(url, init)` for each attempt, with the `DPoP` header added to your headers.

The retry sends the request body again. Pass a body that can be read twice, such as a string or `URLSearchParams`, not a stream.

Proofs use the request URL without its query and fragment as `htu` (RFC 9449 §4.2). The client drops a fragment instead of failing, because a fragment is never sent on the wire, so the proof still names the same origin and path as the request.

Each client keeps its own nonces, for the 100 origins that sent one most recently. When a server requires nonces, a new client needs one extra round trip to learn the nonce. Reuse one client per key instead of creating one per request.

## Verifying Tokens and DPoP Proofs

`createOpenIdTokenVerifier` verifies a signed token against the issuer's discovery document and JWKS. It checks the signature and issuer. The result includes the public `key` that verified the signature. Pass the audience you expect.

```ts
import { createOpenIdTokenVerifier } from "@zentity/sdk/rp";

const verifier = createOpenIdTokenVerifier({ issuerUrl });
const { payload } = await verifier.verify(accessToken, {
  audience: "https://rp.example",
});
```

Use the `algorithms` option to restrict accepted signatures. For example, `algorithms: ["ML-DSA-65"]` requires a runtime with ML-DSA-65 Web Crypto support. A mixed JWKS can also verify classical tokens on a runtime that only supports their signing algorithms.

This checks the token, not the request. A DPoP-bound access token (`cnf.jkt` set) must also arrive with a valid DPoP proof, so a relying party that accepts DPoP-bound tokens verifies the proof as RFC 9449 §4.3 requires:

- The proof is an ES256 `dpop+jwt` signed with the key in its own `jwk` header.
- `htm` and `htu` match the request method and URL without query and fragment, and `iat` is recent.
- `ath` is the SHA-256 hash of the access token, and the key's thumbprint equals the token's `cnf.jkt`.
- The `jti` has not been seen before, so a captured proof cannot be replayed.
- When the server requires nonces (RFC 9449 §8 and §9), the proof carries a current server-provided nonce.

The SDK signs DPoP proofs but does not verify them. Any RFC 9449 verifier works. With Better Auth, `verifyAccessTokenRequest` and `verifyDpopProof` from `@better-auth/core/oauth2` cover the first four checks, including replay protection, from the stable 1.7 line onward. Server-provided nonces need `@better-auth/core` 1.8.0-beta.8 or later, because stable 1.7 has no nonce support. A verifier must stay strict about `htu`: it rejects a proof whose `htu` carries a fragment, even though this client never produces one. The SDK's Proof-of-Human merchant checks below use the same Better Auth code for the proof.

## Proof of Human

`requestProofOfHumanToken` asks the issuer for a client-mode proof-of-human token with a DPoP-bound access token. A relying party that holds one for its own user verifies it with `createProofOfHumanTokenVerifier`, which checks the issuer signature and that the token's audience is the relying party's own `client_id`, and returns the claims.

```ts
import {
  createProofOfHumanTokenVerifier,
  requestProofOfHumanToken,
} from "@zentity/sdk/rp";

// `dpopClient` must hold the key the access token is bound to (its `cnf.jkt`).
// The issuer rejects a proof signed with any other key.
const result = await requestProofOfHumanToken({
  accessToken,
  dpopClient,
  proofOfHumanUrl: `${issuerUrl}/oauth2/proof-of-human`,
});

if (result.ok) {
  const verifier = createProofOfHumanTokenVerifier({
    audience: clientId,
    issuer: issuerUrl,
    jwksUrl,
  });
  const { poh } = await verifier.verify(result.token);
  const humanWithDocument =
    poh.humanity.proven && poh.identity.strength !== "none";
}
```

Read `result.unverifiedClaims` only to decide what to show. Rely on the verified `poh` claims for access decisions.

The proof-of-human token is bound to the requester's DPoP key through `cnf.jkt`, so the relying party compares `cnf.jkt` with the thumbprint of its own key. Without that check, anyone who captures the token can replay it.

## Accepting Proof-of-Human at an x402 Merchant

A merchant answers an unpaid request with `createPaymentRequired({ ..., wwwAuthenticate: PROOF_OF_HUMAN_CHALLENGE })`, the `auth-hints` extension from `buildAuthHintsExtension`, and the identity requirement from `buildZentityExtension({ minIdentityStrength })`, with `resource.url` the absolute request URL.

```ts
import {
  buildAuthHintsExtension,
  buildZentityExtension,
  createPaymentRequired,
  PROOF_OF_HUMAN_CHALLENGE,
} from "@zentity/sdk/rp";

return createPaymentRequired({
  accepts: {
    scheme: "exact",
    network: "eip155:84532",
    payTo,
    amount: "1",
    asset,
    maxTimeoutSeconds: 300,
    extra: { name: "USDC", version: "2" },
  },
  resource: { url: request.url },
  extensions: {
    "auth-hints": buildAuthHintsExtension({
      acceptIndexes: [0],
      authorizationServer: issuerUrl,
      tokenEndpoint: `${issuerUrl}/oauth2/token`,
    }),
    zentity: buildZentityExtension({ minIdentityStrength: "documentary_full" }),
  },
  wwwAuthenticate: PROOF_OF_HUMAN_CHALLENGE,
});
```

On the paid retry the merchant runs, in order:

1. `verifyProofOfHumanPresentation({ request, issuer, audience, jwks, replayStore })`: the token's signature, `iss`, `typ: poh+jwt`, `aud` (the merchant's origin), `exp`, and an unused `jti`, then the DPoP proof by the token's key, whose `jti` it records. The token itself is not spent yet.
2. `assertIdentityStrength(claims, minimum)`.
3. `assertApprovedRequirement(claims, routeRequirement, paymentPayload, resourceUrl)`: the approved requirement equals the route's and the payment's `accepted`, for this URL.
4. The facilitator's `/verify`.
5. `recordProofOfHumanUse(claims, replayStore)`, which spends the token.
6. The facilitator's `/settle`.

A failure throws `ProofOfHumanPresentationError` with `code`, `status`, and, for a 401, `wwwAuthenticate`. `createInMemoryProofOfHumanReplayStore()` serves one instance; share a store across instances.

## x402 Purchases

An agent pays an x402 merchant that requires a Zentity Proof-of-Human with `createX402Fetch()`, or with `agent.fetch(url, { x402: { maxAmount, maxIdentityStrength } })` from `createAgent()`.

The agent's CIBA client must be confidential. For a client registered with `client_secret_basic`, pass its secret through `clientAuth`:

```ts
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { createAgent } from "@zentity/sdk";

const agent = createAgent({
  clientId,
  clientAuth: { clientSecret },
  dpopClient,
  issuerUrl: "https://app.zentity.xyz/api/auth",
  loginHint,
  signAgentAssertion,
  x402SchemeClient: new ExactEvmScheme(signer),
});

const response = await agent.fetch(resourceUrl, {
  x402: { maxAmount: "1.00", maxIdentityStrength: "documentary_full" },
});
```

When the merchant answers `402 Payment Required`, the client checks the 402 before it asks the user, in this order:

1. A scheme client is configured. The SDK depends only on `@x402/core`; pass a `SchemeNetworkClient` such as `new ExactEvmScheme(signer)` from `@x402/evm/exact/client`.
2. `resource.url` is on the request's origin.
3. The `auth-hints` extension names the Zentity issuer as its `oauth2` authorization server.
4. The `zentity` extension (`{ info: { minIdentityStrength }, schema }`) names no `identityRegistryMirror`. Resources that check identity on-chain are not available to agents.
5. A requirement in a registered asset (Base Sepolia USDC) costs at most `maxAmount`, in display units. That bound replaces `@x402/core`'s default `$1` per-payment cap.
6. The merchant's `minIdentityStrength` is at most `maxIdentityStrength`.

The agent then asks the user to approve an `x402_purchase` with the merchant's requirement copied verbatim, under a DPoP key it generates for this purchase. It polls the CIBA token and mints a merchant-mode Proof-of-Human token with that key, checks that the token response returned exactly the details it sent, and only then signs the payment. The retry carries `PAYMENT-SIGNATURE`, `Authorization: DPoP <poh>`, and a DPoP proof by the purchase key; the payment payload carries no Zentity token.

A refusal throws `X402PurchaseError` with one of these codes: `payment_not_configured`, `merchant_mismatch`, `untrusted_issuer`, `unsupported_resource`, `payment_bounds_exceeded`, `identity_strength_bound_exceeded`, or `approval_mismatch`. Only `approval_mismatch` comes after Zentity is contacted.

`buildX402PurchaseAuthorization()` and `assertApprovedDetails()` are the two steps a caller with its own approval flow, such as the MCP server, runs around the CIBA request.

## Error Codes

`@zentity/sdk/protocol` exports the stable `SdkErrorCode` union. Runtime
errors that carry one of these codes expose it on their `code` property.

- `invalid_did_key_format`
- `token_refresh_failed`
- `use_dpop_nonce`

## Requirements

Node.js 24 or later. The package ships ESM and CommonJS builds with types for both, and the exports map resolves every sub-path. Resolve types with `moduleResolution` set to `bundler`, `node16`, or `nodenext`; the classic `node10` mode cannot read sub-path exports. The CommonJS build loads `jose`, which is ESM-only, so type-check CommonJS consumers with `module: "nodenext"`.

## Build Contract

Consume `@zentity/sdk` through its package exports, which point at `dist/`. The source tree uses bundler-mode TypeScript imports; downstream projects should not run `tsx`, `vitest`, or direct imports against `packages/sdk/src/*` unless their own tsconfig also uses bundler resolution.
