import { createHash, randomBytes, randomUUID } from "node:crypto";

import { decodeStatusListJwt, zStatusClaim } from "@owf/token-status-list";
import { type APIRequestContext, expect, test } from "@playwright/test";
import {
  createFirstPartyAuth,
  type StoredFirstPartyAuthState,
} from "@zentity/sdk/fpa";
import {
  createJwksTokenVerifier,
  requestTokenEndpoint,
  type TokenVerifier,
} from "@zentity/sdk/rp";
import { calculateJwkThumbprint, decodeProtectedHeader } from "jose";
import { createProxyServer } from "next/experimental/testmode/proxy.js";

import { ensureOpaquePasswordRegistration } from "../helpers/opaque-account";
import {
  createKbJwt,
  findIssuedCredentialRecord,
  issueCredentialForPresentation,
  oidcConfig,
  openE2eDatabase,
  originHeaders,
  verifyIssuedCredential,
} from "./oidc-helpers";

const RP_ORIGIN = "https://journey-rp.example.test";
const LOGOUT_URI = `${RP_ORIGIN}/logout`;
const RESOURCE = process.env.MCP_PUBLIC_URL ?? "http://localhost:3300";
const SCOPE = "openid offline_access";

const journeyCases = [
  {
    name: "classical",
    registration: {},
    idAlg: "RS256",
    atHash: (token: string) =>
      createHash("sha256")
        .update(token, "ascii")
        .digest()
        .subarray(0, 16)
        .toString("base64url"),
    logoutAlg: "RS256",
    credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    // The classical VCI plugin uses the newest signing key across both algorithms.
    credentialAlgs: ["RS256", "EdDSA"],
    vct: oidcConfig.identityVct,
  },
];

function reportJwt(label: string, token: string) {
  const jwt = token.split("~")[0] ?? "";
  const header = jwt.split(".")[0] ?? "";
  console.log(
    `${label}: alg=${decodeProtectedHeader(jwt).alg} token_bytes=${Buffer.byteLength(token)} protected_header_base64url_bytes=${Buffer.byteLength(header)}`
  );
}

async function provisionJourneyAccount(
  request: APIRequestContext,
  clientId: string
) {
  const email = `journey-${randomUUID()}@example.com`;
  const password = randomBytes(24).toString("base64url");
  const signUp = await request.post("/api/auth/sign-up/email", {
    data: { email, password, name: "Journey" },
    headers: originHeaders,
  });
  expect(signUp.status()).toBe(200);
  const {
    user: { id: userId },
  } = await signUp.json();
  const db = openE2eDatabase();
  try {
    // DCR cannot grant first-party trust. The fixture provisions only the new client and account.
    const rows = await db.batch(
      [
        {
          sql: "UPDATE oauth_client SET first_party = 1, skip_consent = 1 WHERE client_id = ?",
          args: [clientId],
        },
        { sql: "UPDATE user SET role = 'admin' WHERE id = ?", args: [userId] },
      ],
      "write"
    );
    expect(rows.map((row) => row.rowsAffected)).toEqual([1, 1]);
  } finally {
    db.close();
  }
  expect(
    (
      await request.post("/api/auth/sign-in/email", {
        data: { email, password },
        headers: originHeaders,
      })
    ).status()
  ).toBe(200);
  await ensureOpaquePasswordRegistration(request, password);
  const { cookies } = await request.storageState();
  return {
    email,
    password,
    userId,
    cookieHeader: cookies.map((c) => `${c.name}=${c.value}`).join("; "),
  };
}

async function verifyLogout(input: {
  idToken: string;
  clientId: string;
  sid: string;
  sub: string;
  verifier: TokenVerifier;
  alg: string;
  endpoint: string;
}) {
  let token: string | null = null;
  const requestId = randomUUID();
  const rp = await createProxyServer({
    async onFetch(testData, callback) {
      if (
        testData !== requestId ||
        callback.url !== LOGOUT_URI ||
        callback.method !== "POST"
      ) {
        return "abort";
      }
      token = new URLSearchParams(await callback.text()).get("logout_token");
      return new Response(null, { status: 204 });
    },
  });
  try {
    const response = await rp.fetchWith(
      input.endpoint,
      {
        method: "POST",
        body: new URLSearchParams({
          id_token_hint: input.idToken,
          client_id: input.clientId,
        }),
      },
      requestId
    );
    if (!response.ok) {
      const error = await response.json();
      throw new Error(
        `End session failed (${response.status}): ${error.error} ${error.error_description}`
      );
    }
    await expect.poll(() => Boolean(token)).toBe(true);
  } finally {
    rp.close();
  }
  if (!token) {
    throw new Error("Missing back-channel logout token");
  }
  const { payload } = await input.verifier.verify(token, {
    audience: input.clientId,
    typ: "logout+jwt",
    algorithms: [input.alg],
    requiredClaims: ["jti", "iat", "exp"],
  });
  expect(payload).toMatchObject({
    sid: input.sid,
    sub: input.sub,
    events: { "http://schemas.openid.net/event/backchannel-logout": {} },
  });
  expect(payload).not.toHaveProperty("nonce");
  reportJwt("logout", token);
}

async function checkCredential(
  request: APIRequestContext,
  session: { cookieHeader: string; userId: string },
  config: (typeof journeyCases)[number],
  jwksUri: string,
  verifier: TokenVerifier
) {
  const { credential, holderJwk, holderKeyPair } =
    await issueCredentialForPresentation(
      request,
      config.credentialConfigurationId,
      session
    );
  const keys = await request.get(jwksUri);
  expect(keys.status()).toBe(200);
  const payload = await verifyIssuedCredential({
    credential,
    holderJwk,
    expectedVct: config.vct,
    jwks: await keys.json(),
    algorithms: config.credentialAlgs,
  });
  reportJwt("credential", credential);
  const [issuerJwt, ...parts] = credential.split("~");
  expect(parts.pop()).toBe("");
  expect(payload._sd_alg).toBe("sha-256");
  expect(Array.isArray(payload._sd)).toBe(true);
  const claims = new Map<string, unknown>();
  for (const encoded of parts) {
    expect(payload._sd).toContain(
      createHash("sha256").update(encoded, "ascii").digest("base64url")
    );
    const [salt, name, value] = JSON.parse(
      Buffer.from(encoded, "base64url").toString("utf8")
    );
    expect(typeof salt).toBe("string");
    expect(typeof name).toBe("string");
    expect(claims.has(name)).toBe(false);
    claims.set(name, value);
  }
  expect(claims.get("verified")).toBe(false);
  expect(claims.has("verification_level")).toBe(true);
  expect(decodeProtectedHeader(issuerJwt ?? "").typ).toBe("dc+sd-jwt");
  const {
    status_list: { uri, idx },
  } = zStatusClaim.parse(payload.status);
  expect(new URL(uri).origin).toBe(oidcConfig.baseUrl);
  async function checkStatus(expected: number) {
    const response = await request.get(uri, {
      headers: { accept: "application/statuslist+jwt" },
      maxRedirects: 0,
    });
    expect(response.status()).toBe(200);
    const jwt = await response.text();
    await verifier.verify(jwt, {
      subject: uri,
      typ: "statuslist+jwt",
      algorithms: ["RS256"],
      requiredClaims: ["iat", "exp"],
    });
    expect(decodeStatusListJwt(jwt).statusList.getStatus(idx)).toBe(expected);
    reportJwt(`status[${expected}]`, jwt);
  }
  await checkStatus(0);
  const nonce = randomUUID();
  const kbJwt = await createKbJwt({
    credential,
    nonce,
    aud: oidcConfig.issuer,
    holderKeyPair,
  });
  const presented = await request.post(`${oidcConfig.issuer}/oidc4vp/verify`, {
    data: { vp_token: credential + kbJwt, nonce },
    headers: originHeaders,
  });
  expect(presented.status()).toBe(200);
  expect(await presented.json()).toMatchObject({
    verified: true,
    presentations: [
      { issuer: oidcConfig.issuer, status: 0, claims: { verified: false } },
    ],
  });
  reportJwt("holder binding", kbJwt);
  const record = await findIssuedCredentialRecord(credential);
  const revoked = await request.post(
    `${oidcConfig.issuer}/oidc4vci/credential/status`,
    {
      data: { credential_id: record.id, status: 1 },
      headers: { ...originHeaders, Cookie: session.cookieHeader },
    }
  );
  expect(revoked.ok()).toBe(true);
  await checkStatus(1);
}

test.use({
  extraHTTPHeaders: { Origin: oidcConfig.baseUrl },
  storageState: { cookies: [], origins: [] },
  trace: "off",
});
for (const config of journeyCases) {
  test(`${config.name} OAuth and credential journey`, async ({ request }) => {
    if (
      process.env.E2E_OIDC_ONLY !== "true" ||
      process.env.E2E_EXTERNAL_WEB_SERVER === "true"
    ) {
      throw new Error("Run pnpm test:e2e:journey with the managed OIDC server");
    }
    test.setTimeout(180_000);
    expect(process.env.E2E_TURSO_DATABASE_URL?.startsWith("file:")).toBe(true);
    let state: StoredFirstPartyAuthState | undefined;
    const client = createFirstPartyAuth({
      issuerUrl: oidcConfig.baseUrl,
      storage: {
        load: () => state,
        save: (next) => {
          state = next;
        },
      },
    });
    const discovery = await client.discover();
    expect(discovery.issuer).toBe(oidcConfig.issuer);
    const metadata = await request.get("/.well-known/openid-configuration");
    const { end_session_endpoint: logoutEndpoint } = await metadata.json();
    const {
      authorization_challenge_endpoint: challenge,
      jwks_uri: jwksUri,
      userinfo_endpoint: userinfo,
    } = discovery;
    if (!(challenge && jwksUri && userinfo && logoutEndpoint)) {
      throw new Error("Missing journey endpoint in discovery");
    }
    const verifier = createJwksTokenVerifier({
      issuer: oidcConfig.issuer,
      jwksUrl: jwksUri,
    });
    const clientId = await client.ensureClientRegistration({
      request: {
        client_name: `Journey ${config.name}`,
        redirect_uris: [`${RP_ORIGIN}/callback`],
        post_logout_redirect_uris: [`${RP_ORIGIN}/signed-out`],
        backchannel_logout_uri: LOGOUT_URI,
        backchannel_logout_session_required: true,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        scope: SCOPE,
        token_endpoint_auth_method: "none",
        ...config.registration,
      },
    });
    const account = await provisionJourneyAccount(request, clientId);
    const login = await client.authenticate({
      clientId,
      identifier: account.email,
      strategies: { password: { password: account.password } },
      scope: SCOPE,
    });
    expect(login.loginMethod).toBe("opaque");
    if (!(login.authSession && login.refreshToken && login.idToken)) {
      throw new Error("Missing first-party login tokens");
    }
    const { payload: identity, protectedHeader: original } =
      await verifier.verify(login.idToken, {
        audience: clientId,
        algorithms: [config.idAlg],
        requiredClaims: ["sub", "sid", "exp", "iat", "at_hash"],
      });
    expect(identity.at_hash).toBe(config.atHash(login.accessToken));
    const dpop = await client.getOrCreateDpopClient();
    const refresh = await requestTokenEndpoint(
      dpop,
      discovery.token_endpoint,
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: login.refreshToken,
      }),
      { clientId }
    );
    expect(refresh.response.status).toBe(200);
    const refreshed = refresh.body as {
      access_token: string;
      token_type: string;
    };
    expect(refreshed.token_type.toLowerCase()).toBe("dpop");
    const info = await dpop.fetch(userinfo, {
      accessToken: refreshed.access_token,
      fetch: (url, init) => {
        const headers = new Headers(init?.headers);
        for (const name of ["authorization", "dpop"]) {
          const value = headers.get(name);
          if (!value) {
            throw new Error(`Missing UserInfo ${name} header`);
          }
          console.log(
            `userinfo ${name}_value_bytes=${Buffer.byteLength(value)}`
          );
        }
        return fetch(url, init);
      },
    });
    expect(info.status).toBe(200);
    expect((await info.json()).sub).toBe(identity.sub);
    console.log(
      `login access_token_bytes=${Buffer.byteLength(login.accessToken)} refresh_token_bytes=${Buffer.byteLength(login.refreshToken)} refreshed_access_token_bytes=${Buffer.byteLength(refreshed.access_token)}`
    );

    const rotated = await request.post("/api/trpc/admin.rotateSigningKey", {
      data: { alg: config.idAlg },
      headers: originHeaders,
    });
    expect(rotated.status()).toBe(200);
    const {
      result: { data: rotation },
    } = await rotated.json();
    expect(rotation.retiredKids).toContain(original.kid);
    expect(rotation.newKid).not.toBe(original.kid);
    // The FPA SDK does not expose nonce. Re-enter the signed-in session with a fresh PKCE challenge.
    const pkce = await client.generatePkce();
    const nonce = randomUUID();
    const authorized = await dpop.fetch(challenge, {
      method: "POST",
      body: new URLSearchParams({
        auth_session: login.authSession,
        client_id: clientId,
        resource: RESOURCE,
        nonce,
        code_challenge: pkce.codeChallenge,
        code_challenge_method: pkce.codeChallengeMethod,
      }),
    });
    expect(authorized.status).toBe(200);
    const { authorization_code: code } = await authorized.json();
    const exchange = await client.exchangeAuthorizationCode({
      code,
      codeVerifier: pkce.codeVerifier,
      clientId,
      resource: RESOURCE,
    });
    if (!exchange.idToken) {
      throw new Error("Missing ID token for resource grant");
    }
    const afterRotation = createJwksTokenVerifier({
      issuer: oidcConfig.issuer,
      jwksUrl: jwksUri,
    });
    await afterRotation.verify(login.idToken, {
      audience: clientId,
      algorithms: [config.idAlg],
    });

    const { payload: id, protectedHeader } = await afterRotation.verify(
      exchange.idToken,
      {
        audience: clientId,
        algorithms: [config.idAlg],
        requiredClaims: ["sub", "sid", "iat", "exp"],
      }
    );
    expect(protectedHeader.kid).toBe(rotation.newKid);
    expect(id).toMatchObject({
      nonce,
      at_hash: config.atHash(exchange.accessToken),
      sub: identity.sub,
      sid: identity.sid,
    });
    const { payload: access } = await afterRotation.verify(
      exchange.accessToken,
      { audience: RESOURCE, algorithms: ["EdDSA"], typ: "at+jwt" }
    );
    expect(access.cnf).toEqual({
      jkt: await calculateJwkThumbprint(dpop.keyPair.publicJwk),
    });
    reportJwt("id", exchange.idToken);
    reportJwt("resource", exchange.accessToken);
    await verifyLogout({
      idToken: exchange.idToken,
      clientId,
      sid: id.sid as string,
      sub: id.sub as string,
      endpoint: logoutEndpoint,
      verifier: afterRotation,
      alg: config.logoutAlg,
    });
    await checkCredential(request, account, config, jwksUri, afterRotation);
  });
}
