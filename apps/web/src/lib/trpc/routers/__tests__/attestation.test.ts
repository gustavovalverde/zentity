/**
 * Integration tests for attestation router.
 */

import type { SecurityPosture } from "@zentity/sdk/protocol";
import type { Session } from "@/lib/auth/auth-config";

import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const { rateLimiters } = vi.hoisted(() => ({
  rateLimiters: [] as { reset: () => void }[],
}));
const mockIsWalletLinkedToUser = vi.fn();
const mockGetEnabledNetworks = vi.fn();
const mockGetNetworkById = vi.fn();
const mockCreateNetworkPublicClient = vi.fn();
const mockCanCreateProvider = vi.fn();
const mockCreateProvider = vi.fn();
const mockGetExplorerTxUrl = vi.fn();
const mockGetComplianceStatus = vi.fn();
const mockGetCurrentBlockchainAttestations = vi.fn();
const mockGetBlockchainAttestationByUserAndNetwork = vi.fn();
const mockGetOpenAttestationPermit = vi.fn();
const mockGetRegistryIssuance = vi.fn();
const mockGetBlockchainAttestationById = vi.fn();
const mockGetSessionWalletAddress = vi.fn();
const mockRecordAttestationIssuance = vi.fn();
const mockRecordAttestationSubmissionHint = vi.fn();
const mockIngestChainValidityEvents = vi.fn();
const mockVerifyTypedData = vi.fn();
const mockUpsertAttestationEvidence = vi.fn();
const mockGetSecurityPosture = vi.fn();

// All mocks must be hoisted before any imports
vi.mock(import("@/lib/blockchain/networks"), async (importOriginal) => ({
  ...(await importOriginal()),
  getEnabledNetworks: (...args: unknown[]) => mockGetEnabledNetworks(...args),
  getNetworkById: (...args: unknown[]) => mockGetNetworkById(...args),
  getExplorerTxUrl: (...args: unknown[]) => mockGetExplorerTxUrl(...args),
  createNetworkPublicClient: (...args) =>
    mockCreateNetworkPublicClient(...args),
}));

vi.mock("@/lib/blockchain/attestation/providers", () => ({
  canCreateProvider: (...args: unknown[]) => mockCanCreateProvider(...args),
  createProvider: (...args: unknown[]) => mockCreateProvider(...args),
}));

const mockGetVerificationReadModel = vi.fn();
const mockGetIdentityBundleByUserId = vi.fn();
const mockComputeProofSetHash = vi.fn();
vi.mock("@/lib/identity/verification/read-model", () => ({
  getVerificationReadModel: (...args: unknown[]) =>
    mockGetVerificationReadModel(...args),
}));

vi.mock("@/lib/blockchain/attestation/proof-set-hash", () => ({
  computeProofSetHash: (...args: unknown[]) => mockComputeProofSetHash(...args),
  bindAttestationIssuance: (p: string) => p,
}));

vi.mock("@/lib/db/queries/auth", () => ({
  isWalletLinkedToUser: (...args: unknown[]) =>
    mockIsWalletLinkedToUser(...args),
}));

vi.mock(import("@/lib/http/rate-limit"), async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    createRateLimiter: (options) => {
      const limiter = actual.createRealRateLimiter(options);
      rateLimiters.push(limiter);
      return limiter;
    },
  };
});

vi.mock(import("@/lib/db/queries/attestation"), async (importOriginal) => ({
  ...(await importOriginal()),
  getCurrentBlockchainAttestations: (...args: unknown[]) =>
    mockGetCurrentBlockchainAttestations(...args),
  getBlockchainAttestationByUserAndNetwork: (...args: unknown[]) =>
    mockGetBlockchainAttestationByUserAndNetwork(...args),
  getRegistryIssuance: (...args) => mockGetRegistryIssuance(...args),
  getOpenAttestationPermit: (...args) => mockGetOpenAttestationPermit(...args),
  getBlockchainAttestationById: (...args) =>
    mockGetBlockchainAttestationById(...args),
  hasPendingWalletRevocation: vi.fn().mockResolvedValue(false),
  recordAttestationIssuance: (...args) =>
    mockRecordAttestationIssuance(...args),
  recordAttestationSubmissionHint: (...args: unknown[]) =>
    mockRecordAttestationSubmissionHint(...args),
  upsertAttestationEvidence: (...args: unknown[]) =>
    mockUpsertAttestationEvidence(...args),
  deleteBlockchainAttestationsByUserId: vi.fn(),
}));

vi.mock("@/lib/identity/validity/chain-ingest", () => ({
  ingestChainValidityEvents: (...args: unknown[]) =>
    mockIngestChainValidityEvents(...args),
}));

vi.mock(import("viem"), async (importOriginal) => ({
  ...(await importOriginal()),
  verifyTypedData: (...args: unknown[]) => mockVerifyTypedData(...args),
}));

vi.mock(import("@/lib/auth/auth-context"), async (importOriginal) => ({
  ...(await importOriginal()),
  getSessionWalletAddress: (...args) => mockGetSessionWalletAddress(...args),
}));

vi.mock("@/lib/assurance/posture", () => ({
  getSecurityPosture: (...args: unknown[]) => mockGetSecurityPosture(...args),
}));

vi.mock("@/lib/db/queries/identity", () => ({
  getComplianceStatus: (...args: unknown[]) => mockGetComplianceStatus(...args),
  getIdentityBundleByUserId: (...args: unknown[]) =>
    mockGetIdentityBundleByUserId(...args),
}));

function createTier2Posture(): SecurityPosture {
  return {
    assurance: {
      tier: 2,
      tierName: "Verified",
      details: {
        isAuthenticated: true,
        hasSecuredKeys: true,
        chipVerified: false,
        documentVerified: true,
        livenessVerified: true,
        faceMatchVerified: true,
        zkProofsComplete: true,
        fheComplete: true,
        hasIncompleteProofs: false,
        missingProfileSecret: false,
        needsDocumentReprocessing: false,
        onChainAttested: false,
      },
    },
    auth: {
      id: "auth-context-1",
      loginMethod: "passkey",
      amr: ["pop", "user", "mfa"],
      authStrength: "strong",
      authenticatedAt: 1_700_000_000,
      sourceKind: "better_auth",
    },
    capabilities: {
      hasPasskeys: true,
      hasOpaqueAccount: true,
      hasWalletAuth: false,
    },
  };
}

function createTier1Posture(): SecurityPosture {
  return {
    assurance: {
      tier: 1,
      tierName: "Account",
      details: {
        isAuthenticated: true,
        hasSecuredKeys: true,
        chipVerified: false,
        documentVerified: false,
        livenessVerified: false,
        faceMatchVerified: false,
        zkProofsComplete: false,
        fheComplete: false,
        hasIncompleteProofs: false,
        missingProfileSecret: false,
        needsDocumentReprocessing: false,
        onChainAttested: false,
      },
    },
    auth: {
      id: "auth-context-2",
      loginMethod: "opaque",
      amr: ["pwd"],
      authStrength: "basic",
      authenticatedAt: 1_700_000_000,
      sourceKind: "better_auth",
    },
    capabilities: {
      hasPasskeys: false,
      hasOpaqueAccount: true,
      hasWalletAuth: false,
    },
  };
}

const authedSession = {
  user: { id: "test-user" },
  session: { id: "test-session" },
} as unknown as Session;

const WALLET_A = "0x0000000000000000000000000000000000000001";
const WALLET_B = "0x0000000000000000000000000000000000000002";
const IDENTITY_REGISTRY = "0x00000000000000000000000000000000000000aa";
const CONSENT_RECEIPT = `0x${"4".repeat(128)}1b`;
const TX_HASH = `0x${"1".repeat(64)}` as const;
const PROOF_SET_HASH = `0x${"a".repeat(64)}` as const;
const VERIFICATION_EXPIRES_AT = new Date(
  Date.now() + 30 * 60_000
).toISOString();

const CONSENT = {
  attributeMask: 12,
  deadline: Math.floor(Date.now() / 1000) + 3600,
  signature: CONSENT_RECEIPT,
};

function createPermit() {
  return {
    proofSetHash: `0x${"0".repeat(64)}`,
    policyVersion: 1,
    deadline: 1_700_000_000,
    v: 27,
    r: `0x${"2".repeat(64)}`,
    s: `0x${"3".repeat(64)}`,
  };
}

const encryptedAttributes = {
  complianceLevel: `0x${"a".repeat(64)}`,
  isBlacklisted: `0x${"b".repeat(64)}`,
  inputProof: "0x1234",
};

function createProviderMock(overrides: Record<string, unknown> = {}) {
  return {
    getAttestationStatus: vi.fn().mockResolvedValue({
      isAttested: false,
      nonce: 7n,
      revision: 0n,
      blockTimestamp: 1_700_000_000n,
    }),
    revokeAttestation: vi
      .fn()
      .mockResolvedValue({ status: "submitted", txHash: TX_HASH }),
    signPermit: vi.fn().mockResolvedValue({
      permit: createPermit(),
      permitHash: TX_HASH,
      encryptedAttributes,
    }),
    ...overrides,
  };
}

async function createCaller(session: Session | null) {
  const { attestationRouter } = await import("@/lib/trpc/routers/attestation");
  return attestationRouter.createCaller({
    req: new Request("http://localhost/api/trpc"),
    session,
    authenticatedWith: session ? "session_cookie" : null,
    requestId: "test-request-id",
    flowId: null,
    flowIdSource: "none",
  });
}

describe("attestation router", () => {
  beforeAll(() => {
    vi.resetModules();
  });

  beforeEach(() => {
    vi.clearAllMocks();
    for (const limiter of rateLimiters) {
      limiter.reset();
    }
    mockIsWalletLinkedToUser.mockResolvedValue(true);
    mockGetEnabledNetworks.mockReturnValue([]);
    mockGetExplorerTxUrl.mockImplementation(
      (_networkId: string, txHash: string) =>
        `https://sepolia.etherscan.io/tx/${txHash}`
    );
    mockGetNetworkById.mockReturnValue({
      id: "confidential_sepolia",
      name: "Zama Confidential Sepolia",
      chainId: 11_155_111,
      type: "confidential",
      features: ["encrypted"],
      explorer: "https://sepolia.etherscan.io",
      contracts: { identityRegistry: IDENTITY_REGISTRY },
      enabled: true,
    });
    mockCanCreateProvider.mockReturnValue(true);
    mockCreateProvider.mockReturnValue(createProviderMock());
    mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue(null);
    mockGetCurrentBlockchainAttestations.mockResolvedValue([]);
    mockRecordAttestationIssuance.mockResolvedValue(true);
    mockGetSessionWalletAddress.mockResolvedValue(null);
    mockGetRegistryIssuance.mockResolvedValue(null);
    mockGetBlockchainAttestationById.mockResolvedValue(null);
    mockVerifyTypedData.mockResolvedValue(true);
    // Default to Tier 2 + strong auth for most tests (attestation requirement)
    mockGetSecurityPosture.mockResolvedValue(createTier2Posture());
    mockGetIdentityBundleByUserId.mockResolvedValue({
      pepScreeningResult: "clear",
      sanctionsScreeningResult: "clear",
    });
    mockGetOpenAttestationPermit.mockResolvedValue(null);
    mockComputeProofSetHash.mockResolvedValue(PROOF_SET_HASH);
    // Default unified model for submit flow
    mockGetVerificationReadModel.mockResolvedValue({
      method: "ocr",
      verificationId: "v-1",
      verifiedAt: "2026-01-01T00:00:00.000Z",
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
      bundle: {
        exists: true,
        validityStatus: "verified",
        fheKeyId: "k-1",
        policyVersion: "v1",
        attestationExpiresAt: null,
        verificationExpiresAt: VERIFICATION_EXPIRES_AT,
        updatedAt: null,
      },
      humanityCredentials: [],
      fhe: { complete: true, attributeTypes: [] },
      vault: { hasProfileSecret: true },
      onChainAttested: false,
      needsDocumentReprocessing: false,
    });
  });

  it("returns networks with attestation status", async () => {
    mockGetEnabledNetworks.mockReturnValue([
      {
        id: "confidential_sepolia",
        name: "Zama Confidential Sepolia",
        chainId: 11_155_111,
        type: "confidential",
        features: ["encrypted"],
        explorer: "https://sepolia.etherscan.io",
        contracts: { identityRegistry: "0xABC" },
        enabled: true,
      },
    ]);
    mockGetCurrentBlockchainAttestations.mockResolvedValue([]);

    const caller = await createCaller(authedSession);
    const result = await caller.networks();

    expect(result.networks).toHaveLength(1);
    expect(result.networks[0]?.id).toBe("confidential_sepolia");
  });

  it("returns a newer open permit report alongside a confirmed issuance", async () => {
    const id = "confidential_sepolia";
    mockGetEnabledNetworks.mockReturnValue([
      {
        id,
        chainId: 11_155_111,
        contracts: { identityRegistry: IDENTITY_REGISTRY },
      },
    ]);
    mockGetCurrentBlockchainAttestations.mockResolvedValue([
      {
        networkId: id,
        status: "confirmed",
        issuedVerificationId: "v-1",
        submissionHash: null,
        txHash: TX_HASH,
      },
    ]);
    const submitted = `0x${"b".repeat(64)}`;
    mockGetOpenAttestationPermit.mockResolvedValue({
      id: "open",
      submissionHash: submitted,
    });
    const result = await (await createCaller(authedSession)).networks();
    expect(result.networks[0]).toMatchObject({
      attestation: { status: "confirmed", txHash: TX_HASH },
      openPermit: { submissionHash: submitted },
    });
  });

  it("returns a labeled explorer target for the reported submission before finality", async () => {
    const id = "confidential_sepolia";
    mockGetEnabledNetworks.mockReturnValue([
      { id, chainId: 11_155_111, contracts: { identityRegistry: "0xabc" } },
    ]);
    mockGetCurrentBlockchainAttestations.mockResolvedValue([
      {
        networkId: id,
        status: "submitted",
        submissionHash: TX_HASH,
        txHash: null,
      },
    ]);
    const result = await (await createCaller(authedSession)).networks();
    expect(result.networks[0]?.attestation).toMatchObject({
      status: "submitted",
      txHash: null,
      submissionHash: TX_HASH,
      submissionExplorerUrl: mockGetExplorerTxUrl(id, TX_HASH),
    });
  });

  it("reports current compliance separately from an expired attestation's transaction", async () => {
    mockGetVerificationReadModel.mockResolvedValue({
      bundle: { validityStatus: "stale" },
      compliance: { identity: { strength: "none" } },
    });
    mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue({
      status: "confirmed",
      txHash: TX_HASH,
    });
    const caller = await createCaller(authedSession);
    await expect(caller.networks()).resolves.toMatchObject({
      validityStatus: "stale",
      complianceTier: 0,
    });
    await expect(
      caller.status({ networkId: "confidential_sepolia" })
    ).resolves.toMatchObject({
      attested: false,
      transactionConfirmed: true,
      validityStatus: "stale",
      complianceTier: 0,
      attestation: { status: "evidence_expired", txHash: TX_HASH },
    });
  });

  it("reports registry confirmation while revocation is pending", async () => {
    mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue({
      status: "confirmed",
      issuedVerificationId: "v-1",
      txHash: TX_HASH,
      revocationRequestedAt: "2026-05-01T00:00:00.000Z",
    });
    await expect(
      (await createCaller(authedSession)).status({
        networkId: "confidential_sepolia",
      })
    ).resolves.toMatchObject({
      attested: false,
      transactionConfirmed: true,
      attestation: { status: "revocation_pending", txHash: TX_HASH },
    });
  });

  it("rejects submission when user lacks required tier", async () => {
    mockGetSecurityPosture.mockResolvedValue(createTier1Posture());

    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        consent: CONSENT,
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("rejects submission when network is unavailable", async () => {
    mockGetComplianceStatus.mockReturnValue({
      identity: {
        verified: true,
        method: "ocr",
        strength: "documentary_full",
      },
      humanity: { proven: false },
      policy: {
        version: "v1.0",
        birthYearOffset: 25,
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
    });
    mockGetNetworkById.mockReturnValue({
      id: "confidential_sepolia",
      enabled: false,
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        consent: CONSENT,
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  it("returns encrypted attributes for a permit without a birth year and records the proof set", async () => {
    const provider = createProviderMock();
    const proofSetHash = PROOF_SET_HASH;

    mockCreateProvider.mockReturnValue(provider);
    mockComputeProofSetHash.mockResolvedValue(proofSetHash);

    const caller = await createCaller(authedSession);
    const result = await caller.createPermit({
      consent: CONSENT,
      networkId: "confidential_sepolia",
      walletAddress: WALLET_A,
    });

    expect(result).toStrictEqual({
      issuanceId: expect.any(String),
      permit: createPermit(),
      encryptedAttributes,
      networkConfig: {
        chainId: 11_155_111,
        registryAddress: IDENTITY_REGISTRY,
      },
    });
    expect(provider.signPermit).toHaveBeenCalledWith(
      expect.objectContaining({
        userAddress: WALLET_A,
        proofSetHash,
        nonce: 7n,
        policyVersion: 1,
        verificationExpiresAt: VERIFICATION_EXPIRES_AT,
        identityData: { complianceLevel: 2, isBlacklisted: false },
      })
    );
    expect(mockRecordAttestationIssuance).toHaveBeenCalledExactlyOnceWith({
      id: expect.any(String),
      userId: "test-user",
      networkId: "confidential_sepolia",
      walletAddress: WALLET_A,
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY,
      verificationId: "v-1",
      commitment: proofSetHash,
      nonce: 7n,
      deadline: 1_700_000_000,
      permitHash: TX_HASH,
      consentReceipt: CONSENT.signature,
      consentScope: "0x0c",
    });
    expect(mockUpsertAttestationEvidence).toHaveBeenCalledExactlyOnceWith({
      userId: "test-user",
      verificationId: "v-1",
      policyVersion: expect.any(String),
      policyHash: expect.any(String),
    });
  });

  it.each([
    ["expired", "verified", -1],
    ["too close to expiry", "verified", 60_000],
    ["marked stale", "stale", 30 * 60_000],
  ])(
    "rejects %s evidence before signing",
    async (_label, validityStatus, expiryOffset) => {
      const provider = createProviderMock();
      mockCreateProvider.mockReturnValue(provider);
      const model = await mockGetVerificationReadModel();
      mockGetVerificationReadModel.mockResolvedValue({
        ...model,
        bundle: {
          ...model.bundle,
          validityStatus,
          verificationExpiresAt: new Date(
            Date.now() + expiryOffset
          ).toISOString(),
        },
      });
      const caller = await createCaller(authedSession);
      await expect(
        caller.createPermit({
          consent: CONSENT,
          networkId: "confidential_sepolia",
          walletAddress: WALLET_A,
        })
      ).rejects.toMatchObject({ code: "PRECONDITION_FAILED" });
      expect(provider.signPermit).not.toHaveBeenCalled();
    }
  );

  it("derives the deadline from the verification date for legacy bundles", async () => {
    const provider = createProviderMock();
    mockCreateProvider.mockReturnValue(provider);
    const model = await mockGetVerificationReadModel();
    const verifiedAt = new Date(
      Date.now() - 365 * 86_400_000 + 15 * 60_000
    ).toISOString();
    mockGetVerificationReadModel.mockResolvedValue({
      ...model,
      verifiedAt,
      bundle: { ...model.bundle, verificationExpiresAt: null },
    });
    const caller = await createCaller(authedSession);
    await caller.createPermit({
      consent: CONSENT,
      networkId: "confidential_sepolia",
      walletAddress: WALLET_A,
    });
    expect(provider.signPermit).toHaveBeenCalledWith(
      expect.objectContaining({
        verificationExpiresAt: new Date(
          Date.parse(verifiedAt) + 365 * 86_400_000
        ).toISOString(),
      })
    );
  });

  it("preserves the evidence-expiry error if the window closes during issuance", async () => {
    const provider = createProviderMock();
    const { AttestationEvidenceExpiryError } = await import(
      "@/lib/blockchain/attestation/permit-deadline"
    );
    provider.signPermit.mockRejectedValue(new AttestationEvidenceExpiryError());
    mockCreateProvider.mockReturnValue(provider);
    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        consent: CONSENT,
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).rejects.toMatchObject({ code: "PRECONDITION_FAILED" });
    expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
  });

  it.each([
    ["another user's linked wallet", "another-user"],
    ["an unlinked wallet", null],
  ])(
    "rejects %s before looking up chain state or signing",
    async (_label, owner) => {
      const provider = createProviderMock();
      mockCreateProvider.mockReturnValue(provider);
      mockIsWalletLinkedToUser.mockImplementation(
        async (userId, address) => address === WALLET_B && owner === userId
      );
      const caller = await createCaller(authedSession);
      await expect(
        caller.createPermit({
          consent: CONSENT,
          networkId: "confidential_sepolia",
          walletAddress: WALLET_B,
        })
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      expect(mockIsWalletLinkedToUser).toHaveBeenCalledExactlyOnceWith(
        "test-user",
        WALLET_B
      );
      expect(provider.getAttestationStatus).not.toHaveBeenCalled();
      expect(provider.signPermit).not.toHaveBeenCalled();
      expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
    }
  );

  it.each([null, PROOF_SET_HASH])(
    "refuses to confirm another account's on-chain attestation with issued commitment %s",
    async (issuedCommitment) => {
      const provider = createProviderMock({
        getAttestationStatus: vi.fn().mockResolvedValue({
          isAttested: true,
          proofSetHash: `0x${"b".repeat(64)}`,
        }),
      });
      mockCreateProvider.mockReturnValue(provider);
      mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue({
        id: "att-1",
        userId: "test-user",
        walletAddress: WALLET_A,
        issuedVerificationId: "v-1",
        issuedCommitment,
      });
      const caller = await createCaller(authedSession);
      await expect(
        caller.createPermit({
          consent: CONSENT,
          networkId: "confidential_sepolia",
          walletAddress: WALLET_A,
        })
      ).rejects.toMatchObject({ code: "CONFLICT" });
      expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
      expect(provider.signPermit).not.toHaveBeenCalled();
    }
  );

  it("limits registrar encryption attempts per user even when encryption fails", async () => {
    const provider = createProviderMock();
    provider.signPermit.mockRejectedValue(new Error("Relayer unavailable"));
    mockCreateProvider.mockReturnValue(provider);
    const caller = await createCaller(authedSession);
    const input = {
      networkId: "confidential_sepolia",
      walletAddress: WALLET_A,
    };
    for (let attempt = 0; attempt < 5; attempt++) {
      await expect(
        caller.createPermit({ ...input, consent: CONSENT })
      ).rejects.toThrow("Relayer unavailable");
    }
    await expect(
      caller.createPermit({ ...input, consent: CONSENT })
    ).rejects.toMatchObject({
      code: "TOO_MANY_REQUESTS",
    });
    expect(provider.signPermit).toHaveBeenCalledTimes(5);

    const otherCaller = await createCaller({
      ...authedSession,
      user: { ...authedSession.user, id: "another-user" },
    });
    await expect(
      otherCaller.createPermit({
        consent: CONSENT,
        ...input,
        walletAddress: WALLET_B,
      })
    ).rejects.toThrow("Relayer unavailable");
    expect(provider.signPermit).toHaveBeenCalledTimes(6);
  });

  it("returns an existing confirmation from the same verification", async () => {
    const provider = createProviderMock({
      getAttestationStatus: vi.fn().mockResolvedValue({
        isAttested: true,
        proofSetHash: PROOF_SET_HASH,
        attestationId: 7n,
      }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetRegistryIssuance.mockResolvedValue({
      userId: authedSession.user.id,
      issuedVerificationId: "v-1",
      status: "confirmed",
      chainAttestationId: "7",
      txHash: TX_HASH,
    });
    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        consent: CONSENT,
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).resolves.toMatchObject({ status: "confirmed", txHash: TX_HASH });
    expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
  });

  it.each([null, TX_HASH])(
    "blocks issuing a second permit while one is active (hint: %s)",
    async (submissionHash) => {
      mockGetOpenAttestationPermit.mockResolvedValue({ submissionHash });
      const caller = await createCaller(authedSession);
      await expect(
        caller.createPermit({
          consent: CONSENT,
          networkId: "confidential_sepolia",
          walletAddress: WALLET_A,
        })
      ).rejects.toMatchObject({ code: "CONFLICT" });
      expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
    }
  );

  it("blocks a new permit while a mismatched issuance is still active", async () => {
    const provider = createProviderMock({
      getAttestationStatus: vi.fn().mockResolvedValue({
        isAttested: true,
        proofSetHash: PROOF_SET_HASH,
        attestationId: 7n,
        nonce: 8n,
        revision: 3n,
        blockTimestamp: 1_700_000_000n,
      }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetRegistryIssuance.mockResolvedValue({
      userId: authedSession.user.id,
      issuedVerificationId: "v-1",
      status: "confirmed",
      revocationRequestedAt: "2026-04-22T12:00:00Z",
    });
    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        consent: CONSENT,
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).rejects.toMatchObject({ code: "CONFLICT" });
    expect(provider.signPermit).not.toHaveBeenCalled();
  });

  it("verifies consent before signing", async () => {
    mockVerifyTypedData.mockResolvedValueOnce(false);
    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        consent: CONSENT,
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
    expect(mockVerifyTypedData).toHaveBeenCalledWith(
      expect.objectContaining({
        primaryType: "UserConsent",
        message: expect.objectContaining({ revision: 0n, attributeMask: 12 }),
      })
    );
  });

  it("records an unindexed transaction as a hint and requests ingestion", async () => {
    mockGetBlockchainAttestationById.mockResolvedValue({
      id: "permit",
      userId: authedSession.user.id,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY,
      status: "pending",
    });
    const caller = await createCaller(authedSession);
    await expect(
      caller.recordSubmission({
        issuanceId: "permit",
        networkId: "confidential_sepolia",
        txHash: TX_HASH,
      })
    ).resolves.toMatchObject({ txHash: TX_HASH });
    expect(mockRecordAttestationSubmissionHint).toHaveBeenCalledExactlyOnceWith(
      "permit",
      TX_HASH
    );
    expect(mockIngestChainValidityEvents).toHaveBeenCalledExactlyOnceWith({
      networkId: "confidential_sepolia",
      registryAddress: IDENTITY_REGISTRY,
    });
    expect(mockUpsertAttestationEvidence).not.toHaveBeenCalled();
  });

  it("allows a wallet-authenticated session to attest only its signed wallet", async () => {
    const posture = createTier2Posture();
    mockGetSecurityPosture.mockResolvedValue({
      ...posture,
      assurance: { ...posture.assurance, tier: 3 },
      capabilities: {
        hasWalletAuth: true,
        hasPasskeys: false,
        hasOpaqueAccount: false,
      },
      auth: { ...posture.auth, loginMethod: "eip712", authStrength: "basic" },
    });
    mockGetSessionWalletAddress.mockResolvedValue(WALLET_A);
    const caller = await createCaller(authedSession);
    const input = {
      networkId: "confidential_sepolia",
      walletAddress: WALLET_A,
    };
    await expect(
      caller.createPermit({ ...input, consent: CONSENT })
    ).resolves.toHaveProperty("permit");
    await expect(
      caller.createPermit({
        consent: CONSENT,
        ...input,
        walletAddress: WALLET_B,
      })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refreshes a pending permit without a transaction report", async () => {
    mockGetBlockchainAttestationByUserAndNetwork
      .mockResolvedValueOnce({
        status: "pending",
        networkId: "confidential_sepolia",
        chainId: 11_155_111,
        registryAddress: IDENTITY_REGISTRY,
      })
      .mockResolvedValueOnce({ status: "expired" });
    const caller = await createCaller(authedSession);
    await expect(
      caller.refresh({ networkId: "confidential_sepolia" })
    ).resolves.toMatchObject({ status: "expired" });
    expect(mockIngestChainValidityEvents).toHaveBeenCalledExactlyOnceWith({
      networkId: "confidential_sepolia",
      registryAddress: IDENTITY_REGISTRY,
    });
  });
});
