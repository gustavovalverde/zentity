import { createHash, randomBytes, randomUUID } from "node:crypto";

import { type APIRequestContext, expect, test } from "@playwright/test";
import { decodeJwt } from "jose";

import {
  createDpopBinding,
  createIssuerSession,
  createProofJwt,
  fetchCNonce,
  issueCredential,
  oidcConfig,
  originHeaders,
  seedIssuerEvidence,
  sendDpopRequest,
} from "./oidc-helpers";

const { authBaseUrl, issuer } = oidcConfig;
const redirectUri = "https://mcp-host.example/callback";
const tokenUrl = `${authBaseUrl}/oauth2/token`;

async function registerClient(
  request: APIRequestContext,
  tokenEndpointAuthMethod: "none" | "client_secret_post",
  scope: string
) {
  const response = await request.post(`${authBaseUrl}/oauth2/register`, {
    data: {
      client_name: `OAuth test client ${randomUUID()}`,
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: tokenEndpointAuthMethod,
      grant_types: ["authorization_code"],
      scope,
    },
    headers: originHeaders,
  });
  expect(response.status()).toBe(201);
  return (await response.json()) as {
    client_id: string;
    client_secret?: string;
  };
}

function authorizeParameters(clientId: string, scope: string) {
  const verifier = randomBytes(32).toString("base64url");
  return {
    verifier,
    query: new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: redirectUri,
      scope,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state: randomUUID(),
    }),
  };
}

async function approve(
  request: APIRequestContext,
  consent: URL,
  cookieHeader: string
) {
  const response = await request.post(`${authBaseUrl}/oauth2/consent`, {
    data: { accept: true, oauth_query: consent.search.slice(1) },
    headers: { ...originHeaders, Cookie: cookieHeader },
  });
  expect(response.ok()).toBe(true);
  const { redirectURI, url } = (await response.json()) as {
    redirectURI?: string;
    url?: string;
  };
  return new URL(redirectURI ?? url ?? "");
}

test("a public MCP-style client completes PKCE authorization without PAR", async ({
  request,
}) => {
  const { cookieHeader } = await createIssuerSession(request);
  const client = await registerClient(request, "none", "openid");
  const { query, verifier } = authorizeParameters(client.client_id, "openid");

  const response = await request.get(
    `${authBaseUrl}/oauth2/authorize?${query}`,
    {
      headers: { Cookie: cookieHeader },
      maxRedirects: 0,
    }
  );
  expect(response.status()).toBe(302);
  const consent = new URL(response.headers().location ?? "", issuer);
  const callback =
    consent.pathname === "/oauth/consent"
      ? await approve(request, consent, cookieHeader)
      : consent;
  expect(callback.origin + callback.pathname).toBe(redirectUri);
  expect(callback.searchParams.get("state")).toBe(query.get("state"));
  const code = callback.searchParams.get("code");
  expect(
    code,
    callback.searchParams.get("error_description") ?? undefined
  ).toEqual(expect.any(String));

  const token = await request.post(tokenUrl, {
    headers: { Origin: new URL(issuer).origin },
    form: {
      grant_type: "authorization_code",
      client_id: client.client_id,
      code: code ?? "",
      code_verifier: verifier,
      redirect_uri: redirectUri,
    },
  });
  expect(token.ok()).toBe(true);
  expect(await token.json()).toMatchObject({
    access_token: expect.any(String),
  });
});

test("credential authorization requires PAR and shows the approved claims", async ({
  request,
}) => {
  const { cookieHeader, userId } = await createIssuerSession(request);
  await seedIssuerEvidence(userId);
  const scope = "openid identity_verification";
  const client = await registerClient(request, "client_secret_post", scope);
  const { query, verifier } = authorizeParameters(client.client_id, scope);

  const direct = await request.get(`${authBaseUrl}/oauth2/authorize?${query}`, {
    headers: { Cookie: cookieHeader },
    maxRedirects: 0,
  });
  const refusal = new URL(direct.headers().location ?? "", issuer);
  if (direct.status() === 302) {
    expect(refusal.searchParams.get("error")).toBe("invalid_request");
    expect(refusal.searchParams.get("error_description")).toContain("pushed");
  } else {
    expect(direct.status()).toBe(400);
    expect(await direct.json()).toMatchObject({
      error: "invalid_request",
      error_description: expect.stringContaining("pushed"),
    });
  }

  const pushed = await request.post(`${authBaseUrl}/oauth2/par`, {
    headers: { Origin: new URL(issuer).origin },
    form: {
      ...Object.fromEntries(query),
      client_secret: client.client_secret ?? "",
    },
  });
  const {
    request_uri: requestUri,
    error,
    error_description,
    code: errorCode,
  } = (await pushed.json()) as {
    request_uri: string;
    error?: string;
    error_description?: string;
    code?: string;
  };
  expect(pushed.status(), error_description ?? error ?? errorCode).toBe(201);
  const authorized = await request.get(`${authBaseUrl}/oauth2/authorize`, {
    params: { client_id: client.client_id, request_uri: requestUri },
    headers: { Cookie: cookieHeader },
    maxRedirects: 0,
  });
  expect(authorized.status()).toBe(302);
  const consent = new URL(authorized.headers().location ?? "", issuer);
  expect(consent.pathname).toBe("/oauth/consent");
  const rendered = await request.get(consent.href, {
    headers: { Cookie: cookieHeader },
  });
  expect(rendered.ok()).toBe(true);
  const consentHtml = await rendered.text();
  expect(consentHtml).toContain("Zentity Identity Credential");
  expect(consentHtml).toContain("Verification level");

  const callback = await approve(request, consent, cookieHeader);
  const code = callback.searchParams.get("code");
  expect(
    code,
    callback.searchParams.get("error_description") ?? undefined
  ).toEqual(expect.any(String));
  const dpopBinding = await createDpopBinding();
  const result = await sendDpopRequest(
    dpopBinding,
    { method: "POST", url: tokenUrl },
    (proof) =>
      request.post(tokenUrl, {
        form: {
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret ?? "",
          code: code ?? "",
          code_verifier: verifier,
          redirect_uri: redirectUri,
        },
        headers: { Origin: new URL(issuer).origin, DPoP: proof },
      })
  );
  expect(result.ok()).toBe(true);
  const tokens = (await result.json()) as { access_token: string };
  const claims = decodeJwt(tokens.access_token);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  expect(audiences).toContain(`${authBaseUrl}/oidc4vci/credential`);
  expect(claims.grant_id).toEqual(expect.any(String));

  const configurationId = oidcConfig.identityCredentialConfigurationId;
  const { proofJwt } = await createProofJwt(await fetchCNonce(request));
  const credential = await issueCredential(request, {
    accessToken: tokens.access_token,
    credentialConfigurationId: configurationId,
    dpopBinding,
    proofJwt,
  });
  expect(
    credential.status(),
    credential.ok() ? undefined : await credential.text()
  ).toBe(200);
});
