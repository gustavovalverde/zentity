import { expect, test } from "@playwright/test";
import { decodeJwt } from "jose";

const TRAILING_SLASHES_REGEX = /\/+$/;

import {
  createCredentialOffer,
  createDpopBinding,
  createIssuerSession,
  createProofJwt,
  createWalletClient,
  exchangePreAuthorizedCode,
  extractIssuedCredential,
  fetchCNonce,
  fetchIssuerJwks,
  findIssuedCredentialRecord,
  issueCredential,
  oidcConfig,
  originHeaders,
  sendDpopRequest,
  verifyIssuedCredential,
} from "./oidc-helpers";

test.describe("OIDC4VCI issuer", () => {
  test("exposes issuer metadata", async ({ request }) => {
    const issuerUrl = new URL(oidcConfig.issuer);
    const issuerPath = issuerUrl.pathname.replace(TRAILING_SLASHES_REGEX, "");
    const issuerWellKnown = `${issuerUrl.origin}/.well-known/openid-credential-issuer${
      issuerPath && issuerPath !== "/" ? issuerPath : ""
    }`;
    const res = await request.get(issuerWellKnown);
    expect(res.ok()).toBeTruthy();
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.credential_issuer).toBe(oidcConfig.issuer);
    expect(body.credential_endpoint).toBe(
      `${oidcConfig.authBaseUrl}/oidc4vci/credential`
    );
    const authorizationServers = body.authorization_servers as
      | string[]
      | undefined;
    expect(authorizationServers?.[0]).toBe(oidcConfig.issuer);

    const oauthWellKnown = `${issuerUrl.origin}/.well-known/oauth-authorization-server${
      issuerPath && issuerPath !== "/" ? issuerPath : ""
    }`;
    const oauthMetadataRes = await request.get(oauthWellKnown);
    expect(oauthMetadataRes.ok()).toBeTruthy();
    const oauthMetadata = (await oauthMetadataRes.json()) as {
      token_endpoint?: string;
    };
    expect(oauthMetadata.token_endpoint).toBe(
      `${oidcConfig.authBaseUrl}/oauth2/token`
    );
  });

  test("issues a bound SD-JWT VC and verifies holder binding", async ({
    request,
  }) => {
    const { cookieHeader, userId } = await createIssuerSession(request);
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const { preAuthorizedCode } = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    });

    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      authorization_details?: Array<{
        credential_identifiers?: string[];
      }>;
    };

    expect(decodeJwt(tokens.access_token).sub).not.toBe(userId);

    const credentialIdentifier =
      tokens.authorization_details?.[0]?.credential_identifiers?.[0];
    const { proofJwt, holderJwk } = await createProofJwt(
      await fetchCNonce(request)
    );

    const credentialRes = await issueCredential(request, {
      accessToken: tokens.access_token,
      credentialConfigurationId: credentialIdentifier
        ? undefined
        : oidcConfig.identityCredentialConfigurationId,
      credentialIdentifier,
      proofJwt,
      dpopBinding,
    });
    expect(credentialRes.status()).toBe(200);
    const payload = (await credentialRes.json()) as Parameters<
      typeof extractIssuedCredential
    >[0];
    const credential = extractIssuedCredential(payload);
    expect(credential).toBeTruthy();

    const jwks = await fetchIssuerJwks(request);
    await verifyIssuedCredential({
      credential: credential ?? "",
      holderJwk,
      jwks,
      expectedVct: oidcConfig.identityVct,
    });
  });

  test("issues a credential to a registered wallet", async ({ request }) => {
    const { cookieHeader, userId } = await createIssuerSession(request);
    // Registered through `/oauth2/create-client`, so pairwise.
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const { preAuthorizedCode } = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    });

    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(200);
    const tokens = (await tokenRes.json()) as { access_token: string };
    const accessToken = decodeJwt(tokens.access_token);
    expect(accessToken.sub).not.toBe(userId);
    expect(accessToken.ba_sub).toEqual(expect.any(String));

    const { proofJwt, holderJwk } = await createProofJwt(
      await fetchCNonce(request)
    );
    const credentialRes = await issueCredential(request, {
      accessToken: tokens.access_token,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
      proofJwt,
      dpopBinding,
    });
    expect(credentialRes.status()).toBe(200);
    const credential = extractIssuedCredential(
      (await credentialRes.json()) as Parameters<
        typeof extractIssuedCredential
      >[0]
    );
    if (!credential) {
      throw new Error("missing credential in issuance response");
    }
    await verifyIssuedCredential({
      credential,
      holderJwk,
      jwks: await fetchIssuerJwks(request),
      expectedVct: oidcConfig.identityVct,
    });
    expect(credential).not.toContain(userId);
    expect(credential).not.toContain(String(accessToken.sub));
  });

  test("rejects Draft 11 format-based credential requests", async ({
    request,
  }) => {
    // OID4VCI 1.0 identifies the credential by credential_identifier or
    // credential_configuration_id; a Draft 11 format + vct request is refused.
    const { cookieHeader, userId } = await createIssuerSession(request);
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const { preAuthorizedCode } = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    });

    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(200);
    const tokens = (await tokenRes.json()) as { access_token: string };

    const { proofJwt } = await createProofJwt(await fetchCNonce(request));
    const credentialRes = await issueCredential(request, {
      accessToken: tokens.access_token,
      format: "dc+sd-jwt",
      vct: oidcConfig.identityVct,
      proofJwt,
      dpopBinding,
    });
    expect(credentialRes.status()).toBe(400);
    const errorBody = (await credentialRes.json()) as { error?: string };
    expect(errorBody.error).toBe("invalid_credential_request");
  });

  test("rejects reuse of a c_nonce", async ({ request }) => {
    const { cookieHeader, userId } = await createIssuerSession(request);
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const { preAuthorizedCode } = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    });

    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
    };

    const { proofJwt } = await createProofJwt(await fetchCNonce(request));

    const first = await issueCredential(request, {
      accessToken: tokens.access_token,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
      proofJwt,
      dpopBinding,
    });
    expect(first.status()).toBe(200);

    const nextOffer = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    });
    const nextToken = await exchangePreAuthorizedCode(request, {
      ...nextOffer,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(nextToken.status()).toBe(200);
    const nextTokens = (await nextToken.json()) as { access_token: string };

    const second = await issueCredential(request, {
      accessToken: nextTokens.access_token,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
      proofJwt,
      dpopBinding,
    });
    expect(second.status()).toBe(400);
    const errorBody = (await second.json()) as { error?: string };
    expect(errorBody.error).toBe("invalid_nonce");
  });

  test("rejects invalid pre-authorized codes", async ({ request }) => {
    const { cookieHeader } = await createIssuerSession(request);
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode: "not-a-real-code",
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(400);
    const body = (await tokenRes.json()) as { error?: string };
    expect(body.error).toBe("invalid_grant");
  });

  test("updates credential status via issuer admin endpoint", async ({
    request,
  }) => {
    const { cookieHeader, userId } = await createIssuerSession(request);
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const { preAuthorizedCode } = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
    });

    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
    };

    const { proofJwt } = await createProofJwt(await fetchCNonce(request));
    const credentialRes = await issueCredential(request, {
      accessToken: tokens.access_token,
      credentialConfigurationId: oidcConfig.identityCredentialConfigurationId,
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

    const record = await findIssuedCredentialRecord(credential);
    expect(record.status).toBe(0);

    const updateRes = await request.post(
      `${oidcConfig.authBaseUrl}/oidc4vci/credential/status`,
      {
        data: {
          credential_id: record.id,
          status: 1,
        },
        headers: {
          Cookie: cookieHeader,
          ...originHeaders,
        },
      }
    );
    expect(updateRes.ok()).toBeTruthy();

    const updated = await findIssuedCredentialRecord(credential);
    expect(updated.status).toBe(1);
    expect(updated.revokedAt).toBeTruthy();
  });

  test("supports deferred issuance for the deferred configuration", async ({
    request,
  }) => {
    const { cookieHeader, userId } = await createIssuerSession(request);
    const { clientId, clientSecret } = await createWalletClient(
      request,
      cookieHeader
    );
    const dpopBinding = await createDpopBinding();
    const { preAuthorizedCode } = await createCredentialOffer(request, {
      cookieHeader,
      clientId,
      userId,
      credentialConfigurationId: oidcConfig.deferredCredentialConfigurationId,
    });

    const tokenRes = await exchangePreAuthorizedCode(request, {
      preAuthorizedCode,
      clientId,
      clientSecret,
      dpopBinding,
    });
    expect(tokenRes.status()).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
    };

    const { proofJwt } = await createProofJwt(await fetchCNonce(request));
    const deferredRes = await issueCredential(request, {
      accessToken: tokens.access_token,
      credentialConfigurationId: oidcConfig.deferredCredentialConfigurationId,
      proofJwt,
      dpopBinding,
    });
    expect(deferredRes.status()).toBe(202);
    const deferredBody = (await deferredRes.json()) as {
      transaction_id?: string;
      interval?: number;
    };
    expect(deferredBody.transaction_id).toBeTruthy();

    const deferredUrl = `${oidcConfig.authBaseUrl}/oidc4vci/credential/deferred`;
    const requestDeferred = () =>
      sendDpopRequest(
        dpopBinding,
        {
          method: "POST",
          url: deferredUrl,
          accessToken: tokens.access_token,
        },
        (proof) =>
          request.post(deferredUrl, {
            data: { transaction_id: deferredBody.transaction_id },
            headers: {
              Authorization: `DPoP ${tokens.access_token}`,
              DPoP: proof,
              ...originHeaders,
            },
          })
      );

    const fulfillmentRes = await requestDeferred();
    expect(fulfillmentRes.status()).toBe(200);
    const fulfillmentBody = (await fulfillmentRes.json()) as Parameters<
      typeof extractIssuedCredential
    >[0];
    expect(extractIssuedCredential(fulfillmentBody)).toBeTruthy();

    const secondRes = await requestDeferred();
    expect(secondRes.status()).toBe(400);
    const secondBody = (await secondRes.json()) as { error?: string };
    expect(secondBody.error).toBe("invalid_transaction_id");
  });
});
