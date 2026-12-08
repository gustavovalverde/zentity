import type { VerificationReadModel } from "@/lib/identity/verification/read-model";

import { APIError } from "better-auth/api";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  findPairwiseClient: vi.fn(),
  signJwt: vi.fn(),
  getVerificationReadModel: vi.fn(),
  resolveSubForClientId: vi.fn(),
  verifyResourceRequest: vi.fn(),
}));

vi.mock("@/lib/auth/oidc/jwt-signer", () => ({
  signJwt: mocks.signJwt,
}));

vi.mock("@/lib/identity/verification/read-model", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@/lib/identity/verification/read-model")
  >()),
  getVerificationReadModel: mocks.getVerificationReadModel,
}));

vi.mock("@/lib/auth/oidc/pairwise", () => ({
  findPairwiseClient: mocks.findPairwiseClient,
  resolveSubForClient: (userId: string, client: { clientId: string }) =>
    mocks.resolveSubForClientId(userId, client.clientId),
}));

// Token validation runs in the provider behind this server-only endpoint; its
// DPoP, expiry, and revocation rules are covered by the integration suite.
vi.mock("@/lib/auth/auth-config", () => ({
  auth: { api: { verifyResourceRequest: mocks.verifyResourceRequest } },
}));

import { POST } from "./route";

const TEST_DPOP_JKT = "sha256-dpop-key-thumbprint";
const BASE64URL_JTI = /^[A-Za-z0-9_-]{22}$/;

function makeRequest(headers: Record<string, string> = {}): Request {
  return new Request("http://localhost/api/auth/oauth2/proof-of-human", {
    method: "POST",
    headers,
  });
}

function makeDpopRequest(headers: Record<string, string> = {}): Request {
  return makeRequest({
    authorization: "DPoP opaque-access-token",
    dpop: "test-dpop-proof",
    ...headers,
  });
}

function verifiedToken(
  overrides: {
    clientId?: string;
    dpopJkt?: string | null;
    scopes?: string[];
  } = {}
) {
  const dpopJkt =
    overrides.dpopJkt === undefined ? TEST_DPOP_JKT : overrides.dpopJkt;
  return {
    format: "opaque",
    token: "opaque-access-token",
    payload: {
      active: true,
      sub: "user-123",
      exp: Math.floor(Date.now() / 1000) + 3600,
      client_id: overrides.clientId ?? "client-a",
      scope: (overrides.scopes ?? ["openid", "poh"]).join(" "),
      ...(dpopJkt ? { cnf: { jkt: dpopJkt } } : {}),
    },
  };
}

function rejectToken() {
  mocks.verifyResourceRequest.mockRejectedValue(
    new APIError("UNAUTHORIZED", { error: "invalid_token" })
  );
}

function rejectMissingToken() {
  mocks.verifyResourceRequest.mockRejectedValue(
    new APIError("UNAUTHORIZED", { message: "access token required" })
  );
}

function makeVerifiedModel(
  overrides: Partial<VerificationReadModel> = {}
): VerificationReadModel {
  return {
    verificationId: "v-123",
    method: "ocr",
    verifiedAt: "2026-01-01T00:00:00Z",
    issuerCountry: null,
    compliance: {
      identity: {
        verified: true,
        method: "ocr",
        strength: "documentary_full",
      },
      humanity: {
        proven: false,
      },
      policy: {
        version: "v1.0",
        birthYearOffset: null,
        checks: {
          documentVerified: true,
          livenessVerified: true,
          ageVerified: true,
          faceMatchVerified: true,
          nationalityVerified: true,
          identityBound: true,
          sybilResistant: true,
        },
      },
    },
    checks: [],
    proofs: [],
    groupedIdentity: {
      effectiveVerificationId: "v-123",
      credentials: [
        {
          credentialId: "v-123",
          method: "ocr",
          status: "verified",
          verifiedAt: "2026-01-01T00:00:00Z",
          isEffective: true,
        },
      ],
    },
    humanityCredentials: [],
    bundle: {
      exists: true,
      fheKeyId: "fhe-1",
      policyVersion: null,
      attestationExpiresAt: null,
      verificationExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      updatedAt: null,
      validityStatus: "verified",
    },
    fhe: { complete: true, attributeTypes: [] },
    vault: { hasProfileSecret: true },
    onChainAttested: false,
    needsDocumentReprocessing: false,
    ...overrides,
  };
}

function setupVerifiedUser() {
  mocks.verifyResourceRequest.mockResolvedValue(verifiedToken());
  mocks.resolveSubForClientId.mockResolvedValue("pairwise-sub-for-client-a");
  mocks.getVerificationReadModel.mockResolvedValue(makeVerifiedModel());
  mocks.signJwt.mockResolvedValue("signed-poh-jwt");
}

describe("POST /api/auth/oauth2/proof-of-human", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.findPairwiseClient.mockImplementation((clientId: string) =>
      Promise.resolve({
        clientId,
        redirectUris: [],
        sectorIdentifier: `client/${clientId}`,
        subjectType: "pairwise",
      })
    );
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("returns a PoH JWT with orthogonal axes for a verified user", async () => {
    setupVerifiedUser();

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      token: "signed-poh-jwt",
      token_type: "DPoP",
      expires_in: 300,
    });

    expect(mocks.signJwt).toHaveBeenCalledOnce();
    const payload = mocks.signJwt.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(mocks.signJwt.mock.calls[0]?.[1]).toEqual({ typ: "poh+jwt" });
    expect(payload.iss).toBe("http://localhost:3000");
    expect(payload.sub).toBe("pairwise-sub-for-client-a");
    // Client mode: the token is for the client that presented the token.
    expect(payload.aud).toBe("client-a");
    expect(payload.jti).toEqual(expect.stringMatching(BASE64URL_JTI));
    expect((payload.exp as number) - (payload.iat as number)).toBe(300);
    expect(payload).not.toHaveProperty("authorization_details");
    expect(payload).not.toHaveProperty("act");
    expect(payload.scope).toBe("poh");
    expect(payload.cnf).toEqual({ jkt: TEST_DPOP_JKT });
    expect(payload.poh).toEqual({
      identity: {
        verified: true,
        strength: "documentary_full",
      },
      humanity: { proven: false },
      policy: { version: "v1.0" },
    });
    // `method` is intentionally NOT in the PoH JWT — forwarding OCR vs NFC
    // would let RPs discriminate by verification path.
    expect(
      (payload.poh as Record<string, unknown>).identity
    ).not.toHaveProperty("method");
    expect(payload.exp).toBeGreaterThan(payload.iat as number);

    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("issues only humanity claims when the identity is stale", async () => {
    setupVerifiedUser();
    const model = makeVerifiedModel();
    mocks.getVerificationReadModel.mockResolvedValue({
      ...model,
      bundle: {
        ...model.bundle,
        validityStatus: "stale",
        verificationExpiresAt: "2000-01-01T00:00:00.000Z",
      },
      compliance: {
        ...model.compliance,
        identity: { ...model.compliance.identity, verified: false },
        humanity: { proven: true },
      },
    });

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ expires_in: 300 });
    expect(mocks.signJwt.mock.calls[0]?.[0]).toMatchObject({
      poh: {
        identity: { verified: false, strength: "none" },
        humanity: { proven: true },
      },
    });
  });

  it.each([
    [true, "documentary_full"],
    [false, "documentary"],
  ] as const)(
    "caps client identity evidence for verified=%s and strength=%s",
    async (verified, strength) => {
      const now = new Date("2026-12-06T14:00:00.000Z");
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(now);
      setupVerifiedUser();
      const model = makeVerifiedModel();
      mocks.getVerificationReadModel.mockResolvedValue({
        ...model,
        bundle: {
          ...model.bundle,
          verificationExpiresAt: new Date(now.getTime() + 10_875).toISOString(),
        },
        compliance: {
          ...model.compliance,
          identity: { ...model.compliance.identity, verified, strength },
          humanity: { proven: true },
        },
      });

      const response = await POST(makeDpopRequest());

      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ expires_in: 10 });
      expect(mocks.signJwt.mock.calls[0]?.[0]).toMatchObject({
        exp: Math.floor(now.getTime() / 1000) + 10,
        poh: { identity: { verified, strength } },
      });
    }
  );

  it("returns 401 for missing authorization header", async () => {
    rejectMissingToken();
    const response = await POST(makeRequest());

    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toBe(
      'Bearer resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource", DPoP resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource", algs="ES256"'
    );
    await expect(response.json()).resolves.not.toHaveProperty("error");
  });

  it("returns 401 for malformed authorization header", async () => {
    rejectToken();
    const response = await POST(
      makeRequest({ authorization: "not-a-valid-header" })
    );

    expect(response.status).toBe(401);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("invalid_token");
  });

  it("returns 401 when token verification fails", async () => {
    rejectToken();

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(401);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("invalid_token");
  });

  it("returns 403 insufficient_scope when poh scope is missing", async () => {
    mocks.verifyResourceRequest.mockResolvedValue(
      verifiedToken({ scopes: ["openid", "email"] })
    );
    mocks.resolveSubForClientId.mockResolvedValue("pairwise-sub-for-client-a");

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(403);
    expect(response.headers.get("WWW-Authenticate")).toBe(
      'Bearer error="insufficient_scope", scope="poh", resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource", error_description="access token is missing required scope: poh"'
    );
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("insufficient_scope");
    expect(mocks.signJwt).not.toHaveBeenCalled();
  });

  it("rejects access tokens that lack a DPoP binding", async () => {
    mocks.verifyResourceRequest.mockResolvedValue(
      verifiedToken({ dpopJkt: null })
    );

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(401);
    expect(response.headers.get("WWW-Authenticate")).toBe(
      'DPoP error="invalid_token", error_description="access token must be DPoP-bound", resource_metadata="http://localhost:3000/.well-known/oauth-protected-resource", algs="ES256"'
    );
    expect(mocks.signJwt).not.toHaveBeenCalled();
  });

  it("rejects JWT access tokens audienced to another resource", async () => {
    mocks.verifyResourceRequest.mockResolvedValue({
      ...verifiedToken(),
      format: "jwt",
    });

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(401);
    expect(mocks.signJwt).not.toHaveBeenCalled();
  });

  it("returns 403 not_verified when neither identity nor humanity is present", async () => {
    mocks.verifyResourceRequest.mockResolvedValue(verifiedToken());
    mocks.resolveSubForClientId.mockResolvedValue("pairwise-sub-for-client-a");
    mocks.getVerificationReadModel.mockResolvedValue(
      makeVerifiedModel({
        verificationId: null,
        compliance: {
          identity: { verified: false, method: null, strength: "none" },
          humanity: { proven: false },
          policy: {
            version: "v1.0",
            birthYearOffset: null,
            checks: {
              documentVerified: false,
              livenessVerified: false,
              ageVerified: false,
              faceMatchVerified: false,
              nationalityVerified: false,
              identityBound: false,
              sybilResistant: false,
            },
          },
        },
      })
    );

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(403);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("not_verified");
    expect(mocks.signJwt).not.toHaveBeenCalled();
  });

  it("issues a humanity-only token (identity.verified=false, humanity.proven=true)", async () => {
    mocks.verifyResourceRequest.mockResolvedValue(verifiedToken());
    mocks.resolveSubForClientId.mockResolvedValue("pairwise-sub-for-client-a");
    mocks.getVerificationReadModel.mockResolvedValue(
      makeVerifiedModel({
        verificationId: null,
        method: null,
        compliance: {
          identity: { verified: false, method: null, strength: "none" },
          humanity: { proven: true },
          policy: {
            version: "v1.0",
            birthYearOffset: null,
            checks: {
              documentVerified: false,
              livenessVerified: false,
              ageVerified: false,
              faceMatchVerified: false,
              nationalityVerified: false,
              identityBound: false,
              sybilResistant: true,
            },
          },
        },
      })
    );
    mocks.signJwt.mockResolvedValue("signed-poh-jwt");

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(200);
    const payload = mocks.signJwt.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(payload.poh).toEqual({
      identity: { verified: false, strength: "none" },
      humanity: { proven: true },
      policy: { version: "v1.0" },
    });
  });

  it("issues a cryptographic_chip-strength token without leaking the method", async () => {
    mocks.verifyResourceRequest.mockResolvedValue(verifiedToken());
    mocks.resolveSubForClientId.mockResolvedValue("pairwise-sub-for-client-a");
    mocks.getVerificationReadModel.mockResolvedValue(
      makeVerifiedModel({
        method: "nfc_chip",
        compliance: {
          identity: {
            verified: true,
            method: "nfc_chip",
            strength: "cryptographic_chip",
          },
          humanity: { proven: false },
          policy: {
            version: "v1.0",
            birthYearOffset: null,
            checks: {
              documentVerified: true,
              livenessVerified: true,
              ageVerified: true,
              faceMatchVerified: true,
              nationalityVerified: true,
              identityBound: true,
              sybilResistant: true,
            },
          },
        },
      })
    );
    mocks.signJwt.mockResolvedValue("signed-poh-jwt");

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(200);
    const payload = mocks.signJwt.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(payload.poh).toEqual({
      identity: {
        verified: true,
        strength: "cryptographic_chip",
      },
      humanity: { proven: false },
      policy: { version: "v1.0" },
    });
    expect(
      (payload.poh as Record<string, unknown>).identity
    ).not.toHaveProperty("method");
  });

  it("projects the client's pairwise sub; different clients get different subs", async () => {
    mocks.resolveSubForClientId.mockImplementation(
      (userId: string, clientId: string) =>
        Promise.resolve(`pairwise-${clientId}-${userId}`)
    );
    mocks.getVerificationReadModel.mockResolvedValue(makeVerifiedModel());
    mocks.signJwt.mockResolvedValue("jwt");

    mocks.verifyResourceRequest.mockResolvedValue(
      verifiedToken({ clientId: "client-a" })
    );
    await POST(makeDpopRequest());
    mocks.verifyResourceRequest.mockResolvedValue(
      verifiedToken({ clientId: "client-b" })
    );
    await POST(makeDpopRequest());

    const [subA, subB] = mocks.signJwt.mock.calls.map(
      (call) => (call[0] as Record<string, unknown>).sub
    );
    expect(subA).toBe("pairwise-client-a-user-123");
    expect(subB).toBe("pairwise-client-b-user-123");
    expect(mocks.getVerificationReadModel).toHaveBeenCalledWith("user-123");
  });

  it("returns 401 when the token's client is unknown", async () => {
    mocks.verifyResourceRequest.mockResolvedValue(verifiedToken());
    mocks.findPairwiseClient.mockResolvedValue(null);

    const response = await POST(makeDpopRequest());

    expect(response.status).toBe(401);
    const body = (await response.json()) as { error: string };
    expect(body.error).toBe("invalid_token");
  });
});
