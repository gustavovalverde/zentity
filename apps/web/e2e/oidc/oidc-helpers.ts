import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";

import { createClient } from "@libsql/client";
import {
  type APIRequestContext,
  type APIResponse,
  expect,
  request as playwrightRequest,
} from "@playwright/test";
import { makeSignature } from "better-auth/crypto";
import { and, eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/libsql";
import {
  base64url,
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeJwt,
  exportJWK,
  generateKeyPair,
  type JWK,
  jwtVerify,
  SignJWT,
} from "jose";

import {
  identityBundles,
  identityVerifications,
} from "../../src/lib/db/schema/identity";
import { oidc4vciIssuedCredentials } from "../../src/lib/db/schema/oidc-credentials";
import { verificationChecks } from "../../src/lib/db/schema/privacy";
import { VERIFICATION_CHECK_TYPES } from "../../src/lib/identity/verification/compliance";

type DpopKeyPair = Awaited<ReturnType<typeof generateKeyPair>>;

export interface DpopBinding {
  dpopJwk: JWK;
  dpopKey: DpopKeyPair;
  jkt: string;
  /** The last `DPoP-Nonce` Zentity handed this key (RFC 9449 §8). */
  nonce?: string;
}

const RAW_BASE_URL =
  process.env.PLAYWRIGHT_TEST_BASE_URL ?? "http://localhost:3000";
const BASE_URL = RAW_BASE_URL.replace(/\/+$/, "");
const AUTH_BASE_URL = `${BASE_URL}/api/auth`;
const ISSUER = AUTH_BASE_URL;
const ORIGIN_HEADERS = {
  Origin: BASE_URL,
  "Content-Type": "application/json",
};
const OIDC4VCI_IDENTITY_CREDENTIAL_CONFIGURATION_ID = "identity_verification";
const OIDC4VCI_DEFERRED_CREDENTIAL_CONFIGURATION_ID =
  "identity_verification_deferred";
const OIDC4VCI_IDENTITY_VCT = "urn:credential:identity-verification:v1";
const OIDC4VCI_DEFERRED_VCT =
  "urn:credential:identity-verification:v1:deferred";

// --- Cookie Utilities ---

function buildCookieHeader(cookies: string | string[] | undefined): string {
  if (!cookies) {
    throw new Error("Missing set-cookie header from auth response");
  }
  const cookieStrings = Array.isArray(cookies) ? cookies : [cookies];
  const values = cookieStrings
    .map((cookie) => cookie.split(";")[0]?.trim())
    .filter(Boolean);
  if (!values.length) {
    throw new Error("Unable to parse session cookies");
  }
  return values.join("; ");
}

function readSetCookieHeader(response: APIResponse): string[] | undefined {
  const values = response
    .headersArray()
    .filter((header) => header.name.toLowerCase() === "set-cookie")
    .map((header) => header.value);
  return values.length ? values : undefined;
}

async function buildCookieHeaderFromContext(
  request: APIRequestContext
): Promise<string> {
  const state = await request.storageState();
  const values = state.cookies
    .map((cookie) => `${cookie.name}=${cookie.value}`)
    .filter(Boolean);
  if (!values.length) {
    throw new Error("No cookies available in request context");
  }
  return values.join("; ");
}

// --- Auth API Helpers ---

interface AuthResult {
  cookies: string[] | undefined;
  email?: string | null | undefined;
  userId?: string | undefined;
}

async function readAuthUser(
  response: Awaited<ReturnType<APIRequestContext["post"]>>
): Promise<{ userId?: string | undefined; email?: string | null | undefined }> {
  const body = (await response.json().catch(() => null)) as {
    user?: { id?: string; email?: string | null } | null;
  } | null;
  return {
    userId: body?.user?.id,
    email: body?.user?.email ?? null,
  };
}

function signUpViaApi(
  request: APIRequestContext,
  email: string,
  password: string,
  name: string
) {
  return request.post(`${AUTH_BASE_URL}/sign-up/email`, {
    data: { email, password, name },
    headers: ORIGIN_HEADERS,
  });
}

function signInAnonymousViaApi(request: APIRequestContext) {
  return request.post(`${AUTH_BASE_URL}/sign-in/anonymous`, {
    data: {},
    headers: ORIGIN_HEADERS,
  });
}

function signInViaApi(
  request: APIRequestContext,
  email: string,
  password: string
) {
  return request.post(`${AUTH_BASE_URL}/sign-in/email`, {
    data: { email, password },
    headers: ORIGIN_HEADERS,
  });
}

// --- Auth Strategy Functions ---

async function trySignUp(
  ctx: APIRequestContext,
  email: string,
  password: string,
  name: string
): Promise<AuthResult | null> {
  const res = await signUpViaApi(ctx, email, password, name);
  if (!res.ok()) {
    return null;
  }
  const cookies = readSetCookieHeader(res);
  const authUser = await readAuthUser(res);
  return { cookies, userId: authUser.userId, email: authUser.email };
}

async function trySignIn(
  ctx: APIRequestContext,
  email: string,
  password: string
): Promise<AuthResult | null> {
  const res = await signInViaApi(ctx, email, password);
  if (!res.ok()) {
    return null;
  }
  const cookies = readSetCookieHeader(res);
  const authUser = await readAuthUser(res);
  return { cookies, userId: authUser.userId, email: authUser.email };
}

async function tryAnonymous(ctx: APIRequestContext): Promise<AuthResult> {
  const res = await signInAnonymousViaApi(ctx);
  if (!res.ok()) {
    throw new Error(`Failed to sign in anonymously: ${await res.text()}`);
  }
  const cookies = readSetCookieHeader(res);
  const authUser = await readAuthUser(res);
  return { cookies, userId: authUser.userId, email: authUser.email };
}

async function resolveSessionUserId(
  ctx: APIRequestContext,
  cookieHeader: string
): Promise<{ userId: string; email: string | null }> {
  const res = await ctx.get(`${AUTH_BASE_URL}/get-session`, {
    headers: cookieHeader
      ? { Cookie: cookieHeader, Origin: BASE_URL }
      : { Origin: BASE_URL },
  });
  if (!res.ok()) {
    throw new Error(`Unable to resolve session user id: ${await res.text()}`);
  }
  const body = (await res.json()) as {
    user?: { id?: string; email?: string | null } | null;
  };
  const userId = body.user?.id;
  if (!userId) {
    throw new Error("Unable to resolve session user id");
  }
  return { userId, email: body.user?.email ?? null };
}

// --- Session Creation ---

let cachedIssuerSession: {
  cookieHeader: string;
  userId: string;
  email: string;
} | null = null;

export async function createIssuerSession(_request: APIRequestContext) {
  if (cachedIssuerSession) {
    return cachedIssuerSession;
  }

  const email = `oidc-e2e-${crypto.randomUUID()}@example.com`;
  const password = "TestPassword123!";
  const name = email.split("@")[0] ?? "oidc";
  const preferAnonymous =
    process.env.E2E_OIDC_ONLY === "true" &&
    process.env.E2E_OIDC_PREFER_ANON === "true";

  const authContext = await playwrightRequest.newContext({
    baseURL: BASE_URL,
    extraHTTPHeaders: ORIGIN_HEADERS,
    storageState: { cookies: [], origins: [] },
  });

  try {
    // Try auth strategies in order of preference
    let result: AuthResult | null = null;

    if (preferAnonymous) {
      result = await tryAnonymous(authContext);
    } else {
      result =
        (await trySignUp(authContext, email, password, name)) ??
        (await trySignIn(authContext, email, password)) ??
        (await tryAnonymous(authContext));
    }

    // Build cookie header from result or context
    let cookieHeader = result.cookies?.length
      ? buildCookieHeader(result.cookies)
      : "";
    if (!cookieHeader) {
      try {
        cookieHeader = await buildCookieHeaderFromContext(authContext);
      } catch {
        cookieHeader = "";
      }
    }

    // Resolve user ID if not already available
    let userId = result.userId;
    let resolvedEmail = result.email ?? email;

    if (!userId) {
      const session = await resolveSessionUserId(authContext, cookieHeader);
      userId = session.userId;
      resolvedEmail = session.email ?? resolvedEmail;
    }

    const finalCookieHeader =
      cookieHeader || (await buildCookieHeaderFromContext(authContext));

    cachedIssuerSession = {
      cookieHeader: finalCookieHeader,
      userId,
      email: resolvedEmail ?? email,
    };

    return cachedIssuerSession;
  } finally {
    await authContext.dispose();
  }
}

// --- OAuth/OIDC4VCI Helpers ---

/** A wallet registered through `/oauth2/create-client`, which is pairwise. */
export async function createWalletClient(
  request: APIRequestContext,
  cookieHeader: string
) {
  const res = await request.post(`${AUTH_BASE_URL}/oauth2/create-client`, {
    data: {
      redirect_uris: ["https://wallet.example/cb"],
      token_endpoint_auth_method: "client_secret_post",
      skip_consent: true,
      grant_types: ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
    },
    headers: {
      Cookie: cookieHeader,
      ...ORIGIN_HEADERS,
    },
  });
  expect(res.ok()).toBeTruthy();
  const body = (await res.json()) as {
    client_id?: string;
    client_secret?: string;
  };
  if (!(body.client_id && body.client_secret)) {
    throw new Error("Missing credentials from wallet client creation");
  }
  return { clientId: body.client_id, clientSecret: body.client_secret };
}

const CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";

export async function registerCibaClient(
  request: APIRequestContext,
  labelPrefix = "ciba-e2e",
  metadata: Record<string, unknown> = {}
) {
  const res = await request.post(`${AUTH_BASE_URL}/oauth2/register`, {
    data: {
      client_name: `${labelPrefix}-${crypto.randomUUID().slice(0, 8)}`,
      application_type: "web",
      redirect_uris: ["https://client.example.test/cb"],
      grant_types: [CIBA_GRANT_TYPE],
      token_endpoint_auth_method: "client_secret_post",
      backchannel_token_delivery_mode: "poll",
      ...metadata,
    },
    headers: ORIGIN_HEADERS,
  });
  expect(res.ok()).toBeTruthy();
  const body = (await res.json()) as {
    client_id: string;
    client_secret: string;
  };
  expect(body.client_secret).toBeTruthy();
  return { clientId: body.client_id, clientSecret: body.client_secret };
}

export async function createCredentialOffer(
  request: APIRequestContext,
  input: {
    cookieHeader: string;
    clientId: string;
    userId: string;
    credentialConfigurationId: string;
  }
) {
  await seedIssuerEvidence(input.userId);
  const res = await request.post(`${AUTH_BASE_URL}/oidc4vci/credential-offer`, {
    data: {
      client_id: input.clientId,
      userId: input.userId,
      credential_configuration_id: input.credentialConfigurationId,
    },
    headers: {
      Cookie: input.cookieHeader,
      ...ORIGIN_HEADERS,
    },
  });
  if (!res.ok()) {
    const body = await res.text();
    throw new Error(
      `Credential offer request failed (${res.status()} ${res.statusText()}): ${body}`
    );
  }
  const body = (await res.json()) as {
    credential_offer?: {
      grants?: {
        "urn:ietf:params:oauth:grant-type:pre-authorized_code"?: {
          "pre-authorized_code"?: string;
        };
      };
    };
  };
  const preAuthorizedCode =
    body.credential_offer?.grants?.[
      "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]?.["pre-authorized_code"];
  if (!preAuthorizedCode) {
    throw new Error("Missing pre-authorized code in credential offer");
  }
  return { preAuthorizedCode, offer: body.credential_offer };
}

export async function exchangePreAuthorizedCode(
  request: APIRequestContext,
  input: {
    preAuthorizedCode: string;
    clientId?: string;
    clientSecret?: string;
    dpopBinding?: DpopBinding;
  }
) {
  const form = new URLSearchParams();
  form.set(
    "grant_type",
    "urn:ietf:params:oauth:grant-type:pre-authorized_code"
  );
  form.set("pre-authorized_code", input.preAuthorizedCode);
  if (input.clientId) {
    form.set("client_id", input.clientId);
  }
  if (input.clientSecret) {
    form.set("client_secret", input.clientSecret);
  }

  return sendDpopRequest(
    input.dpopBinding ?? (await createDpopBinding()),
    { method: "POST", url: `${AUTH_BASE_URL}/oauth2/token` },
    (proof) =>
      request.post(`${AUTH_BASE_URL}/oauth2/token`, {
        data: form.toString(),
        headers: {
          Origin: BASE_URL,
          "Content-Type": "application/x-www-form-urlencoded",
          DPoP: proof,
        },
      })
  );
}

/** A fresh `c_nonce` from the OID4VCI Nonce Endpoint (§7). */
export async function fetchCNonce(request: APIRequestContext): Promise<string> {
  const res = await request.post(`${AUTH_BASE_URL}/oidc4vci/nonce`, {
    headers: { Origin: BASE_URL },
  });
  if (!res.ok()) {
    throw new Error(
      `Nonce request failed (${res.status()}): ${await res.text()}`
    );
  }
  const body = (await res.json()) as { c_nonce?: string };
  if (!body.c_nonce) {
    throw new Error("Nonce endpoint returned no c_nonce");
  }
  return body.c_nonce;
}

export async function createProofJwt(cNonce: string) {
  const holder = await generateKeyPair("EdDSA");
  const holderJwk = await exportJWK(holder.publicKey);
  const proofJwt = await new SignJWT({ nonce: cNonce })
    .setProtectedHeader({
      alg: "EdDSA",
      jwk: holderJwk,
      typ: "openid4vci-proof+jwt",
    })
    .setIssuedAt()
    .setAudience(ISSUER)
    .sign(holder.privateKey);

  return { proofJwt, holderJwk, holderKeyPair: holder };
}

export async function createKbJwt(input: {
  credential: string;
  nonce: string;
  aud: string;
  holderKeyPair: CryptoKeyPair;
}) {
  const sdHash = base64url.encode(
    new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(input.credential)
      )
    )
  );
  const holderJwk = await exportJWK(input.holderKeyPair.publicKey);

  return await new SignJWT({ nonce: input.nonce, sd_hash: sdHash })
    .setProtectedHeader({ alg: "EdDSA", typ: "kb+jwt", jwk: holderJwk })
    .setIssuedAt()
    .setAudience(input.aud)
    .sign(input.holderKeyPair.privateKey);
}

export async function issueCredential(
  request: APIRequestContext,
  input: {
    accessToken: string;
    dpopBinding?: DpopBinding | undefined;
    credentialConfigurationId?: string | undefined;
    credentialIdentifier?: string | undefined;
    format?: string | undefined;
    vct?: string | undefined;
    proofJwt: string;
  }
) {
  // Build request body - only include fields that are defined
  const data: Record<string, unknown> = {
    proofs: { jwt: [input.proofJwt] },
  };
  if (input.credentialConfigurationId !== undefined) {
    data.credential_configuration_id = input.credentialConfigurationId;
  }
  if (input.credentialIdentifier !== undefined) {
    data.credential_identifier = input.credentialIdentifier;
  }
  // Draft 11 format-based request
  if (input.format !== undefined) {
    data.format = input.format;
  }
  if (input.vct !== undefined) {
    data.vct = input.vct;
  }

  return sendDpopRequest(
    input.dpopBinding ?? (await createDpopBinding()),
    {
      method: "POST",
      url: `${AUTH_BASE_URL}/oidc4vci/credential`,
      accessToken: input.accessToken,
    },
    (proof) =>
      request.post(`${AUTH_BASE_URL}/oidc4vci/credential`, {
        data,
        headers: {
          Authorization: `DPoP ${input.accessToken}`,
          DPoP: proof,
          ...ORIGIN_HEADERS,
        },
      })
  );
}

export interface IssuedCredentialBody {
  credentials?: Array<{ credential?: string }>;
}

export function extractIssuedCredential(
  body: IssuedCredentialBody
): string | undefined {
  return body.credentials?.[0]?.credential;
}

export async function issueCredentialForPresentation(
  request: APIRequestContext,
  credentialConfigurationId = oidcConfig.identityCredentialConfigurationId,
  session?: { cookieHeader: string; userId: string }
) {
  const { cookieHeader, userId } =
    session ?? (await createIssuerSession(request));
  const { clientId, clientSecret } = await createWalletClient(
    request,
    cookieHeader
  );
  const dpopBinding = await createDpopBinding();
  const { preAuthorizedCode } = await createCredentialOffer(request, {
    cookieHeader,
    clientId,
    userId,
    credentialConfigurationId,
  });

  const tokenRes = await exchangePreAuthorizedCode(request, {
    preAuthorizedCode,
    clientId,
    clientSecret,
    dpopBinding,
  });
  expect(tokenRes.status()).toBe(200);
  const tokens = (await tokenRes.json()) as { access_token: string };

  const { proofJwt, holderKeyPair, holderJwk } = await createProofJwt(
    await fetchCNonce(request)
  );
  const credentialRes = await issueCredential(request, {
    accessToken: tokens.access_token,
    credentialConfigurationId,
    proofJwt,
    dpopBinding,
  });
  expect(credentialRes.status()).toBe(200);
  const issued = (await credentialRes.json()) as Parameters<
    typeof extractIssuedCredential
  >[0];
  const credential = extractIssuedCredential(issued);
  if (!credential) {
    throw new Error("missing credential in issuance response");
  }
  return { credential, holderKeyPair, holderJwk };
}

export async function fetchIssuerJwks(request: APIRequestContext) {
  const res = await request.get(`${AUTH_BASE_URL}/oauth2/jwks`);
  expect(res.ok()).toBeTruthy();
  const jwks = (await res.json()) as { keys?: JWK[] };
  if (!jwks.keys?.length) {
    throw new Error("Issuer JWKS missing keys");
  }
  return { keys: jwks.keys };
}

export async function verifyIssuedCredential(input: {
  credential: string;
  holderJwk: JWK;
  jwks: { keys: JWK[] };
  expectedVct: string;
  algorithms?: string[];
}) {
  const [sdJwt] = input.credential.split("~");
  if (!sdJwt) {
    throw new Error("Credential missing SD-JWT payload");
  }
  const jwkSet = createLocalJWKSet(input.jwks);
  const verified = await jwtVerify(sdJwt, jwkSet, {
    issuer: ISSUER,
    ...(input.algorithms ? { algorithms: input.algorithms } : {}),
  });
  const payload = verified.payload as Record<string, unknown>;
  // Holder binding is `cnf.jwk`; a subject would link the holder across
  // verifiers.
  expect(payload).not.toHaveProperty("sub");
  expect(payload.vct).toBe(input.expectedVct);

  // SD-JWT VC holder binding carries the key itself (`cnf.jwk`).
  const cnf = payload.cnf as { jwk?: JWK } | undefined;
  if (!cnf?.jwk) {
    throw new Error("Credential missing cnf.jwk holder binding");
  }
  expect(await calculateJwkThumbprint(cnf.jwk)).toBe(
    await calculateJwkThumbprint(input.holderJwk)
  );
  return payload;
}

export function openE2eDatabase() {
  const dbUrl =
    process.env.E2E_TURSO_DATABASE_URL ||
    process.env.TURSO_DATABASE_URL ||
    process.env.E2E_DATABASE_PATH;

  if (!dbUrl) {
    throw new Error("Missing database URL for E2E database lookups");
  }

  const url =
    dbUrl.startsWith("file:") || dbUrl.startsWith("libsql:")
      ? dbUrl
      : `file:${dbUrl}`;

  return createClient({
    url,
    timeout: 5000,
    ...(process.env.TURSO_AUTH_TOKEN === undefined
      ? {}
      : { authToken: process.env.TURSO_AUTH_TOKEN }),
  });
}

export async function seedIssuerEvidence(userId: string) {
  const client = openE2eDatabase();
  const db = drizzle(client);
  try {
    await db.transaction(async (tx) => {
      const existing = await tx
        .select({ verificationId: identityBundles.effectiveVerificationId })
        .from(identityBundles)
        .where(eq(identityBundles.userId, userId))
        .get();
      if (existing?.verificationId) {
        return;
      }
      const verificationId = crypto.randomUUID();
      await tx.insert(identityVerifications).values({
        id: verificationId,
        userId,
        method: "nfc_chip",
        status: "verified",
        chipNullifier: verificationId,
        verifiedAt: new Date().toISOString(),
      });
      await tx.insert(verificationChecks).values(
        VERIFICATION_CHECK_TYPES.map((checkType) => ({
          userId,
          verificationId,
          checkType,
          passed: true,
          source: "document_signal",
          evidenceRef: verificationId,
        }))
      );
      const snapshot = {
        effectiveVerificationId: verificationId,
        validityStatus: "verified",
        verificationExpiresAt: new Date(
          new Date().setUTCHours(48, 0, 0, 0)
        ).toISOString(),
      } as const;
      await tx
        .insert(identityBundles)
        .values({ userId, ...snapshot })
        .onConflictDoUpdate({
          target: identityBundles.userId,
          set: snapshot,
        });
    });
  } finally {
    client.close();
  }
}

/** The issued-credential row for the status list entry the credential names. */
export async function findIssuedCredentialRecord(credential: string) {
  const [sdJwt] = credential.split("~");
  const { status } = decodeJwt(sdJwt ?? "") as {
    status?: { status_list?: { idx?: number; uri?: string } };
  };
  const entry = status?.status_list;
  if (typeof entry?.idx !== "number" || !entry.uri) {
    throw new Error("Credential missing its status list entry");
  }
  const statusListId =
    new URL(entry.uri).searchParams.get("list_id") ?? "default";
  const client = openE2eDatabase();
  const db = drizzle(client, { schema: { oidc4vciIssuedCredentials } });

  try {
    const rows = await db
      .select({
        id: oidc4vciIssuedCredentials.id,
        status: oidc4vciIssuedCredentials.status,
        statusListId: oidc4vciIssuedCredentials.statusListId,
        statusListIndex: oidc4vciIssuedCredentials.statusListIndex,
        revokedAt: oidc4vciIssuedCredentials.revokedAt,
      })
      .from(oidc4vciIssuedCredentials)
      .where(
        and(
          eq(oidc4vciIssuedCredentials.statusListId, statusListId),
          eq(oidc4vciIssuedCredentials.statusListIndex, entry.idx)
        )
      )
      .limit(1);
    const row = rows[0];
    if (!row) {
      throw new Error("Issued credential record not found");
    }
    return row;
  } finally {
    client.close();
  }
}

// --- OID4VP Helpers ---

const VP_SESSION_TTL_MS = 5 * 60 * 1000;

/**
 * Stores the authorization request a `direct_post` response answers, as
 * Zentity's verifier would when it creates one. The response endpoint looks
 * it up by `state` and checks the nonce, DCQL query, and audience against it.
 */
export async function seedVpSession(input: {
  clientId: string;
  dcqlQuery: Record<string, unknown>;
  nonce: string;
  state: string;
}): Promise<void> {
  const client = openE2eDatabase();
  try {
    await client.execute({
      sql: `INSERT INTO haip_vp_session
        (id, session_id, nonce, state, dcql_query, response_uri, client_id,
         response_mode, request_object, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'direct_post', ?, ?, ?)`,
      args: [
        crypto.randomUUID(),
        crypto.randomUUID(),
        input.nonce,
        input.state,
        JSON.stringify(input.dcqlQuery),
        `${AUTH_BASE_URL}/oidc4vp/response`,
        input.clientId,
        "e2e-request-object",
        Date.now() + VP_SESSION_TTL_MS,
        Date.now(),
      ],
    });
  } finally {
    client.close();
  }
}

// --- CIBA Helpers ---

const WEB_ENV_FILE = join(
  typeof import.meta.dirname === "string"
    ? import.meta.dirname
    : dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  ".env"
);

/** The server's `PAIRWISE_SECRET`, from the environment or `apps/web/.env`. */
function pairwiseSecret(): string {
  const secret =
    process.env.PAIRWISE_SECRET ??
    parseEnv(readFileSync(WEB_ENV_FILE, "utf8")).PAIRWISE_SECRET;
  if (!secret) {
    throw new Error("PAIRWISE_SECRET is not configured for the E2E server");
  }
  return secret;
}

/**
 * The CIBA `login_hint` for a client: the pairwise subject it would have
 * received in an ID token, recorded as issued so Zentity can name the user
 * back, as an ID token does.
 */
export async function cibaLoginHint(
  clientId: string,
  userId: string
): Promise<string> {
  const client = openE2eDatabase();
  try {
    const result = await client.execute({
      sql: "SELECT sector_identifier FROM oauth_client WHERE client_id = ?",
      args: [clientId],
    });
    const sector = result.rows[0]?.sector_identifier;
    if (typeof sector !== "string") {
      throw new Error(`Client ${clientId} has no pairwise sector`);
    }
    const sub = await makeSignature(`${sector}.${userId}`, pairwiseSecret());
    // The running server writes to the same file; wait for its lock.
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute({
      sql: `INSERT OR IGNORE INTO pairwise_subject (sector, sub, subject_type, subject_id)
        VALUES (?, ?, 'user', ?)`,
      args: [sector, sub, userId],
    });
    return sub;
  } finally {
    client.close();
  }
}

/**
 * The request id the approval page and `/ciba/decision` take. The provider
 * stores only a SHA-256 hash of the `auth_req_id` the client receives.
 */
export async function findCibaRequestId(authReqId: string): Promise<string> {
  const authReqIdHash = crypto
    .createHash("sha256")
    .update(authReqId)
    .digest("base64url");
  const client = openE2eDatabase();

  try {
    const result = await client.execute({
      sql: "SELECT id FROM ciba_request WHERE auth_req_id = ? LIMIT 1",
      args: [authReqIdHash],
    });
    const id = result.rows[0]?.id;
    if (typeof id !== "string") {
      throw new Error("CIBA request not found");
    }
    return id;
  } finally {
    client.close();
  }
}

/** Records the signed-in user's decision on a CIBA request. */
export async function decideCibaRequest(
  request: APIRequestContext,
  input: {
    authReqId: string;
    cookieHeader: string;
    decision?: "approved" | "denied";
  }
): Promise<APIResponse> {
  return await request.post(`${AUTH_BASE_URL}/ciba/decision`, {
    data: {
      request_id: await findCibaRequestId(input.authReqId),
      decision: input.decision ?? "approved",
      channel: "page",
    },
    headers: { Cookie: input.cookieHeader, ...ORIGIN_HEADERS },
  });
}

// --- HAIP Helpers: DPoP and PAR ---

/**
 * Generate a DPoP proof JWT (RFC 9449).
 * Uses ES256 (P-256) as required by HAIP §7.
 */
export async function createDpopBinding(): Promise<DpopBinding> {
  const dpopKey = await generateKeyPair("ES256");
  const dpopJwk = await exportJWK(dpopKey.publicKey);
  const jkt = await calculateJwkThumbprint(dpopJwk);

  return { dpopKey, dpopJwk, jkt };
}

async function createDpopProof(input: {
  method: string;
  url: string;
  accessToken?: string;
  binding?: DpopBinding;
  nonce?: string | undefined;
}) {
  const binding = input.binding ?? (await createDpopBinding());

  const builder = new SignJWT({
    htm: input.method,
    htu: input.url,
    jti: crypto.randomUUID(),
    ...(input.accessToken
      ? {
          ath: crypto
            .createHash("sha256")
            .update(input.accessToken)
            .digest("base64url"),
        }
      : {}),
    ...(input.nonce ? { nonce: input.nonce } : {}),
  })
    .setProtectedHeader({
      alg: "ES256",
      typ: "dpop+jwt",
      jwk: binding.dpopJwk,
    })
    .setIssuedAt();

  const proof = await builder.sign(binding.dpopKey.privateKey);
  return { proof, ...binding };
}

const USE_DPOP_NONCE_CHALLENGE = /\berror="use_dpop_nonce"/;

async function asksForDpopNonce(response: APIResponse): Promise<boolean> {
  if (response.status() === 401) {
    return USE_DPOP_NONCE_CHALLENGE.test(
      response.headers()["www-authenticate"] ?? ""
    );
  }
  if (response.status() !== 400) {
    return false;
  }
  try {
    return (
      ((await response.json()) as { error?: unknown }).error ===
      "use_dpop_nonce"
    );
  } catch {
    return false;
  }
}

/**
 * Sends a DPoP request as a DPoP client does (RFC 9449 §8): the proof carries
 * the last nonce Zentity handed `binding`, the binding keeps the nonce each
 * response returns, and a `use_dpop_nonce` refusal is retried once with the
 * new nonce. `send` receives the proof for each attempt.
 */
export async function sendDpopRequest(
  binding: DpopBinding,
  input: { accessToken?: string; method: string; url: string },
  send: (dpopProof: string) => Promise<APIResponse>
): Promise<APIResponse> {
  const attempt = async () => {
    const { proof } = await createDpopProof({
      ...input,
      binding,
      nonce: binding.nonce,
    });
    const response = await send(proof);
    const nonce = response.headers()["dpop-nonce"];
    if (nonce) {
      binding.nonce = nonce;
    }
    return { response, nonce };
  };
  const first = await attempt();
  if (first.nonce && (await asksForDpopNonce(first.response))) {
    return (await attempt()).response;
  }
  return first.response;
}

export const oidcConfig = {
  baseUrl: BASE_URL,
  authBaseUrl: AUTH_BASE_URL,
  issuer: ISSUER,
  identityCredentialConfigurationId:
    OIDC4VCI_IDENTITY_CREDENTIAL_CONFIGURATION_ID,
  deferredCredentialConfigurationId:
    OIDC4VCI_DEFERRED_CREDENTIAL_CONFIGURATION_ID,
  identityVct: OIDC4VCI_IDENTITY_VCT,
  deferredVct: OIDC4VCI_DEFERRED_VCT,
};

export const originHeaders = ORIGIN_HEADERS;
