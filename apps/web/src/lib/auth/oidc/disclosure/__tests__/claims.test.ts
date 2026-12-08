import { beforeEach, describe, expect, it, vi } from "vitest";

vi.resetModules();

const mockGetVerificationReadModel = vi.fn();
const mockLoadVerificationReadModel = vi.fn();
const mockListActiveHumanityCredentials = vi.fn();

vi.doMock("@/lib/identity/verification/read-model", () => ({
  getVerificationReadModel: mockGetVerificationReadModel,
  loadVerificationReadModel: mockLoadVerificationReadModel,
}));

vi.doMock("@/lib/db/queries/humanity", () => ({
  listActiveHumanityCredentials: mockListActiveHumanityCredentials,
}));

const {
  buildOidcVerifiedClaims,
  buildProofClaims,
  consentScopesMatchApproved,
  computeConsentReferenceId,
  loadCredentialClaimsAndHumanity,
  resolveCredentialClaimEvidence,
} = await import("../claims");

function makeModel(overrides: Record<string, unknown> = {}) {
  return {
    method: "ocr",
    verificationId: "v-1",
    verifiedAt: "2026-01-02T00:00:00.000Z",
    issuerCountry: "USA",
    compliance: {
      identity: {
        verified: true,
        method: "ocr",
        strength: "documentary_full",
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
    checks: [],
    proofs: [],
    groupedIdentity: {
      effectiveVerificationId: "v-1",
      credentials: [
        {
          credentialId: "v-1",
          method: "ocr",
          status: "verified",
          verifiedAt: "2026-01-02T00:00:00.000Z",
          isEffective: true,
        },
      ],
    },
    bundle: {
      exists: true,
      fheKeyId: "fhe-1",
      policyVersion: "policy-1",
      attestationExpiresAt: "2030-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    },
    humanityCredentials: [],
    fhe: { complete: true, attributeTypes: [] },
    vault: { hasProfileSecret: true },
    onChainAttested: false,
    needsDocumentReprocessing: false,
    ...overrides,
  };
}

describe("oidc claim mapping", () => {
  beforeEach(() => {
    mockGetVerificationReadModel.mockResolvedValue(makeModel());
  });

  it("builds derived proof claims from verification data", async () => {
    const claims = await buildProofClaims("user-1");

    expect(claims).toMatchObject({
      verification_level: "documentary_full",
      verified: true,
      document_verified: true,
      liveness_verified: true,
      age_verification: true,
      nationality_verified: true,
      nationality_group: "GLOBAL",
      face_match_verified: true,
      identity_bound: true,
      sybil_resistant: true,
      policy_version: "policy-1",
      verification_time: "2026-01-02T00:00:00.000Z",
      attestation_expires_at: "2030-01-01T00:00:00.000Z",
    });
    expect(claims).not.toHaveProperty("issuer_id");
  });

  it("binds the level claim if the read model reports a higher level with humanity", async () => {
    const model = makeModel();
    const evidence = {
      id: "humanity-1",
      updatedAt: "2026-01-02T00:00:00.000Z",
      expiresAt: null,
    };
    mockListActiveHumanityCredentials.mockResolvedValueOnce([evidence]);
    mockLoadVerificationReadModel.mockResolvedValueOnce({
      ...model,
      bundle: {
        ...model.bundle,
        validityStatus: "verified",
        verificationExpiresAt: "2030-01-01T00:00:00.000Z",
      },
      compliance: {
        ...model.compliance,
        humanity: { proven: true },
      },
      checks: [
        {
          checkType: "document",
          passed: true,
          source: "proof",
          evidenceRef: "document-1",
        },
      ],
    });

    expect(
      await resolveCredentialClaimEvidence("user-1", [
        { name: "verification_level", mandatory: false },
      ])
    ).toMatchObject({
      claims: { verification_level: "documentary_full" },
      issuanceContext: { humanityEvidence: evidence },
    });
  });

  it("rounds a credential's timestamps down to the start of the UTC day", async () => {
    mockLoadVerificationReadModel.mockResolvedValueOnce(
      makeModel({
        verifiedAt: "2026-01-02T17:45:12.345Z",
        bundle: {
          exists: true,
          fheKeyId: "fhe-1",
          policyVersion: "policy-1",
          attestationExpiresAt: "2030-06-30T23:59:59.999Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
        },
      })
    );

    const { claims } = await loadCredentialClaimsAndHumanity("user-1", null);

    expect(claims).toMatchObject({
      verified: true,
      verification_time: "2026-01-02T00:00:00.000Z",
      attestation_expires_at: "2030-06-30T00:00:00.000Z",
    });
    expect(claims).not.toHaveProperty("sub");
  });

  it("leaves out a credential timestamp that does not parse", async () => {
    mockLoadVerificationReadModel.mockResolvedValueOnce(
      makeModel({ verifiedAt: "not a date" })
    );

    const { claims } = await loadCredentialClaimsAndHumanity("user-1", null);

    expect(claims).not.toHaveProperty("verification_time");
    expect(claims).toHaveProperty("attestation_expires_at");
  });

  it("returns verified_claims for OIDC4IDA when verified", async () => {
    const verifiedClaims = await buildOidcVerifiedClaims("user-1");

    expect(verifiedClaims).toMatchObject({
      verification: {
        trust_framework: "eidas",
        assurance_level: "documentary_full",
        policy_version: "policy-1",
        attestation_expires_at: "2030-01-01T00:00:00.000Z",
      },
      claims: {
        verification_level: "documentary_full",
        verified: true,
        document_verified: true,
        identity_bound: true,
      },
    });
  });

  it("builds chip-verified claims with correct check mappings", async () => {
    mockGetVerificationReadModel.mockResolvedValueOnce(
      makeModel({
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
              nationalityVerified: true,
              faceMatchVerified: true,
              identityBound: true,
              sybilResistant: true,
            },
          },
        },
      })
    );

    const claims = await buildProofClaims("user-chip");

    expect(claims).toMatchObject({
      verification_level: "cryptographic_chip",
      verified: true,
      chip_verified: true,
      chip_verification_method: "nfc",
      document_verified: true,
      liveness_verified: true,
      age_verification: true,
      nationality_verified: true,
      nationality_group: "GLOBAL",
      face_match_verified: true,
      identity_bound: true,
      sybil_resistant: true,
    });
  });

  it("builds chip-verified OIDC4IDA claims", async () => {
    mockGetVerificationReadModel.mockResolvedValueOnce(
      makeModel({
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
              nationalityVerified: true,
              faceMatchVerified: false,
              identityBound: true,
              sybilResistant: true,
            },
          },
        },
      })
    );

    const verifiedClaims = await buildOidcVerifiedClaims("user-chip");

    expect(verifiedClaims).toMatchObject({
      verification: {
        trust_framework: "eidas",
        assurance_level: "cryptographic_chip",
      },
      claims: {
        verification_level: "cryptographic_chip",
        verified: true,
        chip_verified: true,
        chip_verification_method: "nfc",
        face_match_verified: false,
      },
    });
  });

  it("returns null verified_claims when no assurance", async () => {
    mockGetVerificationReadModel.mockResolvedValueOnce(
      makeModel({
        method: null,
        verifiedAt: null,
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
              nationalityVerified: false,
              faceMatchVerified: false,
              identityBound: false,
              sybilResistant: false,
            },
          },
        },
      })
    );

    const verifiedClaims = await buildOidcVerifiedClaims("user-2");
    expect(verifiedClaims).toBeNull();
  });
});

describe("consent reference", () => {
  const secret = "consent-reference-test-key";
  const base = {
    clientId: "client-a",
    scopes: ["openid", "proof:age"],
    sessionId: "session-1",
  };

  it("is deterministic and ignores scope order", () => {
    expect(computeConsentReferenceId(secret, base)).toBe(
      computeConsentReferenceId(secret, {
        ...base,
        scopes: ["proof:age", "openid"],
      })
    );
  });

  it("differs per client, session, and scope set", () => {
    const reference = computeConsentReferenceId(secret, base);
    for (const changed of [
      { ...base, clientId: "client-b" },
      { ...base, sessionId: "session-2" },
      { ...base, scopes: ["openid"] },
    ]) {
      expect(computeConsentReferenceId(secret, changed)).not.toBe(reference);
    }
  });

  it("cannot be recomputed without the key", () => {
    expect(computeConsentReferenceId(secret, base)).not.toBe(
      computeConsentReferenceId("another-key", base)
    );
  });

  it("can isolate concurrent proof-only code consent by PKCE challenge", () => {
    const first = computeConsentReferenceId(secret, {
      ...base,
      codeChallenge: "challenge-one",
    });
    const second = computeConsentReferenceId(secret, {
      ...base,
      codeChallenge: "challenge-two",
    });
    expect(first).not.toBe(second);
  });
});

describe("consent scopes match", () => {
  it("accepts the same persisted storage scopes regardless of order", () => {
    expect(
      consentScopesMatchApproved(
        ["openid", "offline_access"],
        ["offline_access", "openid"]
      )
    ).toBe(true);
  });

  it("rejects an unsigned row whose persisted scopes exceed the approved code", () => {
    expect(
      consentScopesMatchApproved(["openid", "offline_access"], ["openid"])
    ).toBe(false);
  });
});
