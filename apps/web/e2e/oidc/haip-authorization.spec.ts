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

test("credential authorization requires PAR and can retry Allow after a submit error", async ({
  page,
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
  const failedSubmit = await request.post(
    new URL("/oauth/consent/submit", consent).href,
    {
      form: {
        accept: "true",
        scope: "scope-that-was-not-requested",
        oauth_query: consent.search.slice(1),
      },
      headers: {
        Cookie: cookieHeader,
        Origin: consent.origin,
        Referer: consent.href,
      },
      maxRedirects: 0,
    }
  );
  expect(failedSubmit.status()).toBe(303);
  const retryUrl = new URL(failedSubmit.headers().location ?? "", issuer);
  expect(retryUrl.searchParams.get("consent_error")).toBe("consent_failed");

  const cookies = cookieHeader.split("; ").map((cookie) => {
    const separator = cookie.indexOf("=");
    return {
      name: cookie.slice(0, separator),
      value: cookie.slice(separator + 1),
      url: consent.origin,
    };
  });
  await page.context().addCookies(cookies);
  await page.goto(retryUrl.href);
  await expect(page.getByText("Scope not originally requested")).toBeVisible();
  await expect(page.getByText("Zentity Identity Credential")).toBeVisible();
  await expect(page.getByText("Verification level")).toBeVisible();
  const allow = page.getByRole("button", { name: "Allow" });
  await expect(allow).toBeEnabled();

  const submitUrl = new URL("/oauth/consent/submit", consent).href;
  // Capture the real form response without navigating to the test RP.
  await page.route(submitUrl, async (route) => {
    const response = await route.fetch({ maxRedirects: 0 });
    await route.fulfill({ response, status: 200 });
  });
  const [submitted] = await Promise.all([
    page.waitForResponse(submitUrl),
    allow.click(),
  ]);
  const callback = new URL(submitted.headers().location ?? "", issuer);
  expect(callback.origin + callback.pathname).toBe(redirectUri);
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
