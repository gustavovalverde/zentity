/**
 * Integration tests for attestation router.
 */

import type { SecurityPosture } from "@zentity/sdk/protocol";
import type { Session } from "@/lib/auth/auth-config";

import { eq } from "drizzle-orm";
import {
  encodeFunctionData,
  type Log,
  pad,
  parseAbi,
  toEventSelector,
  zeroHash,
} from "viem";
import { generatePrivateKey } from "viem/accounts";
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
const mockGetSubmittedBlockchainAttestation = vi.fn();
const mockListSubmittedBlockchainAttestations = vi.fn();
const mockGetRegistryIssuance = vi.fn();
const mockGetBlockchainAttestationById = vi.fn();
const mockGetSessionWalletAddress = vi.fn();
const mockRecordAttestationIssuance = vi.fn();
const mockUpdateBlockchainAttestationSubmitted = vi.fn();
const mockUpdateBlockchainAttestationFailed = vi.fn();
const mockRecordChainAttestationConfirmed = vi.fn();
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
  listSubmittedBlockchainAttestations: (...args) =>
    mockListSubmittedBlockchainAttestations(...args),
  getSubmittedBlockchainAttestation: (...args) =>
    mockGetSubmittedBlockchainAttestation(...args),
  getBlockchainAttestationById: (...args) =>
    mockGetBlockchainAttestationById(...args),
  hasPendingWalletRevocation: vi.fn().mockResolvedValue(false),
  recordAttestationIssuance: (...args) =>
    mockRecordAttestationIssuance(...args),
  updateBlockchainAttestationSubmitted: (...args: unknown[]) =>
    mockUpdateBlockchainAttestationSubmitted(...args),
  updateBlockchainAttestationFailed: (...args: unknown[]) =>
    mockUpdateBlockchainAttestationFailed(...args),
  upsertAttestationEvidence: (...args: unknown[]) =>
    mockUpsertAttestationEvidence(...args),
  deleteBlockchainAttestationsByUserId: vi.fn(),
}));

vi.mock("@/lib/identity/validity/transition", () => ({
  recordChainAttestationConfirmed: (...args: unknown[]) =>
    mockRecordChainAttestationConfirmed(...args),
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
const CONSENT_RECEIPT = `0x${"4".repeat(130)}`;
const TX_HASH = `0x${"1".repeat(64)}` as const;
const PROOF_SET_HASH = `0x${"a".repeat(64)}` as const;
const VERIFICATION_EXPIRES_AT = new Date(
  Date.now() + 30 * 60_000
).toISOString();

function createValidValidationResult(consent?: {
  attributeMask?: number;
  deadline?: number;
  signature?: string;
}) {
  return {
    verdict: "valid" as const,
    commitment: PROOF_SET_HASH,
    deadline: 1_700_000_000,
    consent: {
      attributeMask: consent?.attributeMask ?? 0x0c,
      deadline: consent?.deadline ?? 1_700_000_000,
      signature: (consent?.signature ?? CONSENT_RECEIPT) as `0x${string}`,
    },
  };
}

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
    getAttestationStatus: vi
      .fn()
      .mockResolvedValue({ isAttested: false, nonce: 7n }),
    revokeAttestation: vi
      .fn()
      .mockResolvedValue({ status: "submitted", txHash: TX_HASH }),
    signPermit: vi.fn().mockResolvedValue({
      permit: createPermit(),
      encryptedAttributes,
    }),
    checkTransaction: vi.fn().mockResolvedValue({
      confirmed: true,
      failed: false,
      blockNumber: 123,
      attestationId: 7n,
    }),
    validateAttestationTransaction: vi
      .fn()
      .mockResolvedValue(createValidValidationResult()),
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
    mockRecordAttestationIssuance.mockResolvedValue(true);
    mockGetSessionWalletAddress.mockResolvedValue(null);
    mockGetRegistryIssuance.mockResolvedValue(null);
    mockGetBlockchainAttestationById.mockResolvedValue(null);
    mockUpdateBlockchainAttestationSubmitted.mockResolvedValue(true);
    mockUpdateBlockchainAttestationFailed.mockImplementation(
      async (_id, _txHash, errorMessage) => ({ status: "failed", errorMessage })
    );
    mockRecordChainAttestationConfirmed.mockResolvedValue({
      status: "confirmed",
      eventCreated: true,
    });
    // Default to Tier 2 + strong auth for most tests (attestation requirement)
    mockGetSecurityPosture.mockResolvedValue(createTier2Posture());
    mockGetIdentityBundleByUserId.mockResolvedValue({
      pepScreeningResult: "clear",
      sanctionsScreeningResult: "clear",
    });
    mockGetSubmittedBlockchainAttestation.mockResolvedValue(null);
    mockListSubmittedBlockchainAttestations.mockResolvedValue([]);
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
        fheKeyId: "k-1",
        policyVersion: "v1",
        attestationExpiresAt: null,
        verificationExpiresAt: VERIFICATION_EXPIRES_AT,
        validityStatus: "verified",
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

  it("rejects submission when user lacks required tier", async () => {
    mockGetSecurityPosture.mockResolvedValue(createTier1Posture());

    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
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
    const verifiedAt = new Date(Date.now() - 60_000).toISOString();
    mockGetVerificationReadModel.mockResolvedValue({
      ...model,
      verifiedAt,
      bundle: { ...model.bundle, verificationExpiresAt: null },
    });
    const caller = await createCaller(authedSession);
    await caller.createPermit({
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
          networkId: "confidential_sepolia",
          walletAddress: WALLET_A,
        })
      ).rejects.toMatchObject({ code: "CONFLICT" });
      expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
      expect(mockRecordChainAttestationConfirmed).not.toHaveBeenCalled();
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
      await expect(caller.createPermit(input)).rejects.toThrow(
        "Relayer unavailable"
      );
    }
    await expect(caller.createPermit(input)).rejects.toMatchObject({
      code: "TOO_MANY_REQUESTS",
    });
    expect(provider.signPermit).toHaveBeenCalledTimes(5);

    const otherCaller = await createCaller({
      ...authedSession,
      user: { ...authedSession.user, id: "another-user" },
    });
    await expect(
      otherCaller.createPermit({ ...input, walletAddress: WALLET_B })
    ).rejects.toThrow("Relayer unavailable");
    expect(provider.signPermit).toHaveBeenCalledTimes(6);
  });

  it("syncs local state when the on-chain attestation matches the account evidence", async () => {
    const provider = createProviderMock({
      getAttestationStatus: vi.fn().mockResolvedValue({
        isAttested: true,
        proofSetHash: PROOF_SET_HASH,
        blockNumber: 321,
        attestationId: 7n,
      }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetRegistryIssuance.mockResolvedValue({
      id: "att-1",
      userId: "test-user",
      walletAddress: WALLET_A,
      issuedVerificationId: "v-1",
      issuedCommitment: PROOF_SET_HASH,
      permitDeadline: null,
      status: "submitted",
      txHash: TX_HASH,
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.createPermit({
        networkId: "confidential_sepolia",
        walletAddress: WALLET_A,
      })
    ).resolves.toMatchObject({
      status: "confirmed",
      alreadyAttested: true,
      txHash: TX_HASH,
    });

    expect(mockRecordAttestationIssuance).not.toHaveBeenCalled();
    expect(provider.checkTransaction).toHaveBeenCalledExactlyOnceWith(
      TX_HASH,
      WALLET_A
    );
    expect(mockRecordChainAttestationConfirmed).toHaveBeenCalledWith(
      expect.objectContaining({
        commitment: PROOF_SET_HASH,
        blockNumber: 123,
        chainAttestationId: "7",
        txHash: TX_HASH,
      })
    );
  });

  it.each([null, "8"])(
    "verifies the saved receipt when the active ID changes and the stored ID is %s",
    async (storedId) => {
      const provider = createProviderMock({
        getAttestationStatus: vi.fn().mockResolvedValue({
          isAttested: true,
          proofSetHash: PROOF_SET_HASH,
          blockNumber: 321,
          attestationId: 8n,
        }),
      });
      mockCreateProvider.mockReturnValue(provider);
      mockGetRegistryIssuance.mockResolvedValue({
        id: "att-1",
        userId: "test-user",
        walletAddress: WALLET_A,
        issuedVerificationId: "v-1",
        issuedCommitment: PROOF_SET_HASH,
        status: "submitted",
        txHash: TX_HASH,
        chainAttestationId: storedId,
      });

      const caller = await createCaller(authedSession);
      await expect(
        caller.createPermit({
          networkId: "confidential_sepolia",
          walletAddress: WALLET_A,
        })
      ).rejects.toMatchObject({ code: "CONFLICT" });
      expect(provider.checkTransaction).toHaveBeenCalledExactlyOnceWith(
        TX_HASH,
        WALLET_A
      );
      expect(mockRecordChainAttestationConfirmed).not.toHaveBeenCalled();
    }
  );

  it.each(["pending", "confirmed"])(
    "requires receipt or audited assertion before accepting a %s hashless issuance",
    async (status) => {
      const provider = createProviderMock({
        getAttestationStatus: vi.fn().mockResolvedValue({
          isAttested: true,
          attestationId: 8n,
          proofSetHash: PROOF_SET_HASH,
        }),
      });
      mockCreateProvider.mockReturnValue(provider);
      mockGetRegistryIssuance.mockResolvedValue({
        walletAddress: WALLET_A,
        userId: authedSession.user.id,
        issuedVerificationId: "v-1",
        issuedCommitment: PROOF_SET_HASH,
        chainAttestationId: status === "confirmed" ? "8" : null,
        id: "hashless-issuance",
        status,
      });
      const caller = await createCaller(authedSession);
      await expect(
        caller.createPermit({
          networkId: "confidential_sepolia",
          walletAddress: WALLET_A,
        })
      ).rejects.toMatchObject({ code: "CONFLICT" });
      expect(provider.checkTransaction).not.toHaveBeenCalled();
      expect(mockRecordChainAttestationConfirmed).not.toHaveBeenCalled();
    }
  );

  it("allows a retry after the previous lifetime failure threshold", async () => {
    const provider = createProviderMock();
    mockCreateProvider.mockReturnValue(provider);
    mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue({
      id: "att-1",
      userId: "test-user",
      walletAddress: WALLET_A,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      status: "failed",
      txHash: TX_HASH,
      blockNumber: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      confirmedAt: null,
      revokedAt: null,
      errorMessage: "boom",
      retryCount: 5,
    });

    const caller = await createCaller(authedSession);
    await caller.createPermit({
      networkId: "confidential_sepolia",
      walletAddress: WALLET_B,
    });

    expect(mockRecordAttestationIssuance).toHaveBeenCalledExactlyOnceWith({
      id: expect.any(String),
      userId: "test-user",
      networkId: "confidential_sepolia",
      walletAddress: WALLET_B,
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY,
      verificationId: "v-1",
      commitment: PROOF_SET_HASH,
      nonce: 7n,
      deadline: 1_700_000_000,
    });
  });

  it("rejects non-attestation transaction hashes during recordSubmission", async () => {
    const provider = createProviderMock({
      validateAttestationTransaction: vi
        .fn()
        .mockResolvedValue({ verdict: "invalid" }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetBlockchainAttestationById.mockResolvedValue({
      id: "att-1",
      userId: "test-user",
      walletAddress: WALLET_A,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      status: "pending",
      issuedVerificationId: "issued-v-1",
      issuedCommitment: PROOF_SET_HASH,
      permitDeadline: 1_700_000_000,
      txHash: null,
      blockNumber: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      confirmedAt: null,
      revokedAt: null,
      errorMessage: null,
      retryCount: 0,
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.recordSubmission({
        issuanceId: "att-1",
        consentReceipt: CONSENT_RECEIPT,
        networkId: "confidential_sepolia",
        txHash: TX_HASH,
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });

    expect(mockUpdateBlockchainAttestationSubmitted).not.toHaveBeenCalled();
  });

  it("records fresh submissions while the server RPC is still indexing them", async () => {
    const provider = createProviderMock({
      validateAttestationTransaction: vi
        .fn()
        .mockResolvedValue({ verdict: "pending_lookup" }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetBlockchainAttestationById.mockResolvedValue({
      id: "att-1",
      userId: "test-user",
      walletAddress: WALLET_A,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      status: "pending",
      issuedVerificationId: "issued-v-1",
      issuedCommitment: PROOF_SET_HASH,
      permitDeadline: 1_700_000_000,
      txHash: null,
      blockNumber: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      confirmedAt: null,
      revokedAt: null,
      errorMessage: null,
      retryCount: 0,
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.recordSubmission({
        issuanceId: "att-1",
        consentReceipt: CONSENT_RECEIPT,
        networkId: "confidential_sepolia",
        txHash: TX_HASH,
      })
    ).resolves.toMatchObject({
      status: "submitted",
      txHash: TX_HASH,
      validationPending: true,
    });

    expect(mockUpdateBlockchainAttestationSubmitted).toHaveBeenCalledWith(
      "att-1",
      TX_HASH,
      expect.any(Object)
    );
  });

  it("rejects submissions that omit the consent receipt", async () => {
    const caller = await createCaller(authedSession);
    await expect(
      caller.recordSubmission({
        issuanceId: "att-1",
        networkId: "confidential_sepolia",
        txHash: TX_HASH,
      } as {
        issuanceId: string;
        networkId: string;
        txHash: string;
        consentReceipt: string;
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });

    expect(mockUpdateBlockchainAttestationSubmitted).not.toHaveBeenCalled();
  });

  it("rejects submissions whose consent receipt differs from the on-chain signature", async () => {
    const onChainSignature = `0x${"a".repeat(130)}`;
    const provider = createProviderMock({
      validateAttestationTransaction: vi.fn().mockResolvedValue(
        createValidValidationResult({
          signature: onChainSignature,
        })
      ),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetBlockchainAttestationById.mockResolvedValue({
      id: "att-1",
      userId: "test-user",
      walletAddress: WALLET_A,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      status: "pending",
      issuedVerificationId: "issued-v-1",
      issuedCommitment: PROOF_SET_HASH,
      permitDeadline: 1_700_000_000,
      txHash: null,
      blockNumber: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      confirmedAt: null,
      revokedAt: null,
      errorMessage: null,
      retryCount: 0,
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.recordSubmission({
        issuanceId: "att-1",
        consentReceipt: CONSENT_RECEIPT,
        networkId: "confidential_sepolia",
        txHash: TX_HASH,
      })
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      message:
        "Consent receipt does not match the signature submitted on-chain.",
    });

    expect(mockUpdateBlockchainAttestationSubmitted).not.toHaveBeenCalled();
    expect(mockUpsertAttestationEvidence).not.toHaveBeenCalled();
  });

  it("records consent against the outstanding issuance after re-verification", async () => {
    const provider = createProviderMock({
      validateAttestationTransaction: vi
        .fn()
        .mockResolvedValue(createValidValidationResult()),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockGetBlockchainAttestationById.mockResolvedValue({
      id: "att-1",
      userId: "test-user",
      walletAddress: WALLET_A,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      status: "pending",
      issuedVerificationId: "issued-v-1",
      issuedCommitment: PROOF_SET_HASH,
      permitDeadline: 1_700_000_000,
      txHash: null,
      blockNumber: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      confirmedAt: null,
      revokedAt: null,
      errorMessage: null,
      retryCount: 0,
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.recordSubmission({
        issuanceId: "att-1",
        networkId: "confidential_sepolia",
        txHash: TX_HASH,
        consentReceipt: CONSENT_RECEIPT,
      })
    ).resolves.toMatchObject({
      status: "submitted",
      txHash: TX_HASH,
    });

    expect(mockGetVerificationReadModel).not.toHaveBeenCalled();
    expect(mockUpsertAttestationEvidence).toHaveBeenCalledWith(
      {
        userId: "test-user",
        verificationId: "issued-v-1",
        consentReceipt: CONSENT_RECEIPT,
        consentScope: "0x0c",
      },
      expect.any(Object)
    );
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
    await expect(caller.createPermit(input)).resolves.toHaveProperty("permit");
    await expect(
      caller.createPermit({ ...input, walletAddress: WALLET_B })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refreshes the submitted issuance even if another permit is current", async () => {
    const submitted = {
      id: "submitted-issuance",
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      status: "submitted",
      txHash: TX_HASH,
      walletAddress: WALLET_A,
      issuedCommitment: PROOF_SET_HASH,
      permitDeadline: 1_700_000_000,
    };
    const provider = createProviderMock({
      getAttestationStatus: vi.fn().mockResolvedValue({
        isAttested: true,
        proofSetHash: PROOF_SET_HASH,
        attestationId: 7n,
      }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockListSubmittedBlockchainAttestations.mockResolvedValueOnce([submitted]);
    mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue({
      id: "other-issuance",
      status: "pending",
    });

    const caller = await createCaller(authedSession);
    await expect(
      caller.refresh({ networkId: "confidential_sepolia" })
    ).resolves.toMatchObject({ status: "confirmed" });
    expect(provider.checkTransaction).toHaveBeenCalledExactlyOnceWith(
      TX_HASH,
      WALLET_A
    );
    expect(mockRecordChainAttestationConfirmed).toHaveBeenCalledWith(
      expect.objectContaining({
        attestation: submitted,
        chainAttestationId: "7",
      })
    );
  });

  it.each([true, false])(
    "holds a successful legacy receipt for reconciliation (known selector: %s)",
    async (knownSelector) => {
      const txHash: `0x${string}` = knownSelector
        ? TX_HASH
        : `0x${"3".repeat(64)}`;
      const chainAttestationId = knownSelector ? 6n : 7n;
      let activeAttestationId = chainAttestationId;
      const { db } = await import("@/lib/db/connection");
      const {
        attestationReconciliationResolutions,
        blockchainAttestations,
        identityBundles,
        identityVerifications,
      } = await import("@/lib/db/schema/identity");
      const { createTestUser } = await import("@/test-utils/db-test-utils");
      const userId = await createTestUser();
      const submitted = await db
        .insert(blockchainAttestations)
        .values({
          userId,
          registryAddress: IDENTITY_REGISTRY.toLowerCase(),
          networkId: "confidential_sepolia",
          chainId: 11_155_111,
          status: "submitted",
          txHash,
          walletAddress: WALLET_A,
        })
        .returning()
        .get();
      // The deployed @zentity/contracts 0.9.0 ABI includes four plaintext fields
      // and four ciphertext handles.
      const abi = parseAbi([
        "function attestWithPermit((uint8,uint16,uint8,bool,bytes32,uint32,uint256,uint8,bytes32,bytes32),uint8,bytes32,bytes32,uint8,uint256,(bytes32,bytes32,bytes32,bytes32,bytes))",
      ]);
      const call = encodeFunctionData({
        abi,
        functionName: "attestWithPermit",
        args: [
          [
            25,
            840,
            3,
            false,
            PROOF_SET_HASH,
            1,
            1_700_000_000n,
            27,
            zeroHash,
            zeroHash,
          ],
          0,
          zeroHash,
          zeroHash,
          0,
          0n,
          [zeroHash, zeroHash, zeroHash, zeroHash, "0x"],
        ],
      });
      expect(call.slice(0, 10)).toBe("0x16b592d8");
      const { AttestationProvider } = await vi.importActual<
        typeof import("@/lib/blockchain/attestation/providers")
      >("@/lib/blockchain/attestation/providers");
      const provider = new AttestationProvider({
        ...mockGetNetworkById(),
        registrarPrivateKey: generatePrivateKey(),
        rpcUrl: "http://localhost:8545",
      });
      const client = provider.getWalletClient();
      vi.spyOn(provider, "getWalletClient").mockReturnValue(client);
      const block = {
        blockHash: zeroHash,
        blockNumber: 54n,
        transactionIndex: 0,
      };
      const transaction = {
        ...block,
        from: WALLET_A,
        to: IDENTITY_REGISTRY,
      } as const;
      const issuanceLog: Log<bigint, number, false> = {
        ...block,
        address: IDENTITY_REGISTRY,
        topics: [toEventSelector("IdentityAttested(address)"), pad(WALLET_A)],
        data: "0x",
        removed: false,
        logIndex: 0,
        transactionHash: txHash,
      };
      const receipt = vi
        .spyOn(client, "getTransactionReceipt")
        .mockResolvedValue({
          ...transaction,
          status: "success",
          type: "legacy",
          contractAddress: null,
          effectiveGasPrice: 1n,
          gasUsed: 200_000n,
          cumulativeGasUsed: 200_000n,
          transactionHash: txHash,
          logsBloom: "0x",
          logs: [issuanceLog],
        });
      vi.spyOn(client, "readContract").mockResolvedValue(chainAttestationId);
      vi.spyOn(client, "getContractEvents").mockResolvedValue([
        {
          ...issuanceLog,
          args: { user: WALLET_A },
          eventName: "IdentityAttested",
        },
      ]);
      const getTransaction = vi
        .spyOn(client, "getTransaction")
        .mockResolvedValue({
          ...transaction,
          hash: txHash,
          type: "legacy",
          typeHex: "0x0",
          gas: 200_000n,
          gasPrice: 1n,
          nonce: 0,
          r: zeroHash,
          s: zeroHash,
          v: 27n,
          value: 0n,
          input: knownSelector ? call : "0xdeadbeef",
        });
      mockCreateNetworkPublicClient.mockReturnValue({
        getBlock: vi
          .fn()
          .mockResolvedValue({ number: 54n, timestamp: 1_699_999_999n }),
        readContract: vi.fn().mockImplementation(({ functionName }) => {
          return Promise.resolve(
            functionName === "proofSetHashes"
              ? PROOF_SET_HASH
              : activeAttestationId
          );
        }),
      });
      mockCreateProvider.mockReturnValue(provider);
      mockGetBlockchainAttestationById.mockImplementation((id) =>
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, id))
          .get()
      );
      mockListSubmittedBlockchainAttestations.mockResolvedValueOnce([
        submitted,
      ]);
      mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue({
        id: "other-issuance",
        status: "pending",
      });

      const actual = await vi.importActual<
        typeof import("@/lib/identity/validity/transition")
      >("@/lib/identity/validity/transition");
      mockRecordChainAttestationConfirmed.mockImplementationOnce(
        actual.recordChainAttestationConfirmed
      );
      const caller = await createCaller(authedSession);
      await expect(
        caller.refresh({ networkId: "confidential_sepolia" })
      ).resolves.toMatchObject({
        status: knownSelector ? "confirmed" : "submitted",
        reconciliationRequired: true,
      });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, submitted.id))
          .get()
      ).resolves.toMatchObject({
        status: knownSelector ? "confirmed" : "submitted",
        issuedCommitment: knownSelector ? PROOF_SET_HASH : null,
        chainAttestationId: knownSelector ? String(chainAttestationId) : null,
        issuedVerificationId: null,
        reconciliationReason: knownSelector
          ? "legacy_unmatched"
          : "receipt_unmatched",
      });
      expect(mockUpdateBlockchainAttestationFailed).not.toHaveBeenCalled();
      expect(receipt).toHaveBeenCalledExactlyOnceWith({ hash: txHash });
      if (!knownSelector) {
        const { adminRouter } = await import("@/lib/trpc/routers/admin");
        const { walletAddresses } = await import("@/lib/db/schema/auth");
        const verificationId = crypto.randomUUID();
        await db
          .insert(identityVerifications)
          .values({
            id: verificationId,
            userId,
            method: "ocr",
            status: "verified",
          })
          .run();
        await db
          .insert(identityBundles)
          .values({
            userId,
            effectiveVerificationId: verificationId,
            validityStatus: "verified",
          })
          .run();
        await db
          .insert(walletAddresses)
          .values({
            userId,
            address: WALLET_A,
            chainId: 11_155_111,
          })
          .run();
        const admin = adminRouter.createCaller({
          req: new Request("http://localhost/api/trpc"),
          session: {
            ...authedSession,
            user: { ...authedSession.user, role: "admin" },
          } as unknown as Session,
          authenticatedWith: "session_cookie",
          requestId: "test-operator",
          flowId: null,
          flowIdSource: "none",
        });
        const input = {
          kind: "receipt" as const,
          issuanceId: submitted.id,
          verificationId,
          evidenceReference: "case-54",
          txHash,
          registryEntry: {
            commitment: PROOF_SET_HASH,
            chainAttestationId: String(chainAttestationId),
          },
        };
        await expect(
          admin.resolveAttestationReconciliation({
            ...input,
            txHash: zeroHash,
          })
        ).rejects.toMatchObject({ code: "CONFLICT" });
        activeAttestationId = 12n;
        await expect(
          admin.resolveAttestationReconciliation({
            ...input,
            allowOperatorAssertion: true,
            registryEntry: { ...input.registryEntry, chainAttestationId: "12" },
          })
        ).rejects.toMatchObject({ code: "CONFLICT" });
        await expect(
          db
            .select()
            .from(attestationReconciliationResolutions)
            .where(
              eq(attestationReconciliationResolutions.issuanceId, submitted.id)
            )
            .get()
        ).resolves.toBeUndefined();
        await expect(
          db
            .select()
            .from(blockchainAttestations)
            .where(eq(blockchainAttestations.id, submitted.id))
            .get()
        ).resolves.toMatchObject({
          txHash,
          chainAttestationId: null,
          reconciliationReason: "receipt_unmatched",
        });
        activeAttestationId = chainAttestationId;
        await expect(
          admin.resolveAttestationReconciliation(input)
        ).resolves.toMatchObject({
          status: "submitted",
        });
        await expect(
          db
            .select()
            .from(attestationReconciliationResolutions)
            .where(
              eq(attestationReconciliationResolutions.issuanceId, submitted.id)
            )
            .get()
        ).resolves.toMatchObject({
          evidenceReference: "case-54",
          evidenceSource: "transaction_receipt",
          actorId: authedSession.user.id,
          verificationId,
          txHash,
        });

        await db
          .update(attestationReconciliationResolutions)
          .set({ evidenceSource: "registry" })
          .where(
            eq(attestationReconciliationResolutions.issuanceId, submitted.id)
          )
          .run();

        const loadIssuance = () =>
          db
            .select()
            .from(blockchainAttestations)
            .where(eq(blockchainAttestations.id, submitted.id))
            .get();
        const { holdUnmatchedAttestationReceipt } = await vi.importActual<
          typeof import("@/lib/db/queries/attestation")
        >("@/lib/db/queries/attestation");
        await holdUnmatchedAttestationReceipt(submitted.id, txHash);
        const resolved = await loadIssuance();
        expect(resolved).toMatchObject({
          status: "submitted",
          reconciliationReason: null,
          issuedVerificationId: verificationId,
        });
        mockListSubmittedBlockchainAttestations.mockResolvedValueOnce([
          resolved,
        ]);
        mockRecordChainAttestationConfirmed.mockImplementationOnce(
          actual.recordChainAttestationConfirmed
        );
        await expect(
          caller.refresh({ networkId: "confidential_sepolia" })
        ).resolves.toMatchObject({
          status: "confirmed",
        });
        expect(getTransaction).toHaveBeenCalledTimes(2);
        expect(getTransaction).toHaveBeenCalledWith({ hash: txHash });
        expect(receipt).toHaveBeenCalledTimes(4);
        await expect(loadIssuance()).resolves.toMatchObject({
          status: "confirmed",
          reconciliationReason: null,
          issuedVerificationId: verificationId,
          chainAttestationId: String(chainAttestationId),
          issuedCommitment: PROOF_SET_HASH,
        });
      }
    }
  );

  it("reports the persisted submission hold when a mined receipt fails", async () => {
    const { db } = await import("@/lib/db/connection");
    const { blockchainAttestations } = await import("@/lib/db/schema/identity");
    const { createTestUser } = await import("@/test-utils/db-test-utils");
    const userId = await createTestUser();
    const [submission] = await db
      .insert(blockchainAttestations)
      .values({
        userId,
        networkId: "confidential_sepolia",
        chainId: 11_155_111,
        walletAddress: WALLET_A,
        registryAddress: IDENTITY_REGISTRY.toLowerCase(),
        status: "submitted",
        txHash: TX_HASH,
        reconciliationReason: "receipt_unmatched",
      })
      .returning();
    if (!submission) {
      throw new Error("Missing test submission");
    }
    const load = () =>
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, submission.id))
        .get();
    const queries = await vi.importActual<
      typeof import("@/lib/db/queries/attestation")
    >("@/lib/db/queries/attestation");
    mockUpdateBlockchainAttestationFailed.mockImplementationOnce(
      queries.updateBlockchainAttestationFailed
    );
    mockGetBlockchainAttestationById.mockImplementationOnce(load);
    mockListSubmittedBlockchainAttestations.mockResolvedValueOnce([submission]);
    mockGetCurrentBlockchainAttestations.mockResolvedValueOnce([submission]);
    mockGetEnabledNetworks.mockReturnValueOnce([mockGetNetworkById()]);
    mockCreateProvider.mockReturnValue(
      createProviderMock({
        checkTransaction: vi
          .fn()
          .mockResolvedValue({ confirmed: false, failed: true }),
      })
    );

    const caller = await createCaller(authedSession);
    const held = { status: "submitted", reconciliationRequired: true };
    await expect(
      caller.refresh({ networkId: submission.networkId })
    ).resolves.toEqual(held);
    await expect(caller.networks()).resolves.toMatchObject({
      networks: [{ attestation: held }],
    });
    await expect(load()).resolves.toMatchObject({
      status: "submitted",
      reconciliationReason: "receipt_unmatched",
      txHash: TX_HASH,
    });
  });

  it("refreshes all reverted submissions behind a confirmed issuance", async () => {
    const networkId = "confidential_sepolia";
    const confirmed = { id: "winner", networkId, status: "confirmed" };
    const siblings = [TX_HASH, `0x${"b".repeat(64)}`].map((txHash, index) => ({
      id: `loser-${index}`,
      txHash,
      walletAddress: WALLET_A,
      networkId,
      chainId: 11_155_111,
      registryAddress: IDENTITY_REGISTRY.toLowerCase(),
      status: "submitted",
    }));
    mockGetEnabledNetworks.mockReturnValue([mockGetNetworkById(networkId)]);
    mockGetCurrentBlockchainAttestations.mockResolvedValue([confirmed]);
    mockGetSubmittedBlockchainAttestation.mockResolvedValue(siblings[0]);
    mockGetBlockchainAttestationByUserAndNetwork.mockResolvedValue(confirmed);
    mockListSubmittedBlockchainAttestations.mockResolvedValueOnce(siblings);
    mockCreateProvider.mockReturnValue(
      createProviderMock({
        checkTransaction: vi
          .fn()
          .mockResolvedValue({ confirmed: false, failed: true }),
      })
    );

    const caller = await createCaller(authedSession);
    await expect(caller.networks()).resolves.toMatchObject({
      networks: [
        {
          hasSubmittedAttestations: true,
          attestation: { id: confirmed.id, status: confirmed.status },
        },
      ],
    });
    await expect(caller.refresh({ networkId })).resolves.toEqual({
      status: "confirmed",
    });
    for (const { id, txHash } of siblings) {
      expect(mockUpdateBlockchainAttestationFailed).toHaveBeenCalledWith(
        id,
        txHash,
        "Transaction reverted"
      );
    }
    expect(mockUpdateBlockchainAttestationFailed).toHaveBeenCalledTimes(2);
  });

  it.each([
    { commitment: `0x${"b".repeat(64)}`, attestationId: 7n },
    { commitment: PROOF_SET_HASH, attestationId: 8n },
  ])(
    "rejects a receipt for a different on-chain issuance (ID $attestationId)",
    async ({ commitment, attestationId }) => {
      mockCreateProvider.mockReturnValue(
        createProviderMock({
          getAttestationStatus: vi.fn().mockResolvedValue({
            isAttested: true,
            proofSetHash: commitment,
            attestationId,
          }),
        })
      );
      mockListSubmittedBlockchainAttestations.mockImplementation(
        async (_userId, _networkId, afterId) =>
          afterId
            ? []
            : [
                {
                  id: "att-1",
                  registryAddress: IDENTITY_REGISTRY.toLowerCase(),
                  networkId: "confidential_sepolia",
                  chainId: 11_155_111,
                  userId: "test-user",
                  walletAddress: WALLET_A,
                  status: "submitted",
                  txHash: TX_HASH,
                  issuedCommitment: PROOF_SET_HASH,
                  permitDeadline: 1_700_000_000,
                },
              ]
      );
      const caller = await createCaller(authedSession);
      await expect(
        caller.refresh({ networkId: "confidential_sepolia" })
      ).resolves.toMatchObject({ status: "failed" });
      expect(mockRecordChainAttestationConfirmed).not.toHaveBeenCalled();
    }
  );

  it("keeps a mined transaction submitted when the registry read fails", async () => {
    mockCreateProvider.mockReturnValue(
      createProviderMock({
        getAttestationStatus: vi
          .fn()
          .mockRejectedValue(new Error("RPC timeout")),
      })
    );
    mockListSubmittedBlockchainAttestations.mockImplementation(
      async (_userId, _networkId, afterId) =>
        afterId
          ? []
          : [
              {
                id: "att-1",
                registryAddress: IDENTITY_REGISTRY.toLowerCase(),
                networkId: "confidential_sepolia",
                chainId: 11_155_111,
                status: "submitted",
                txHash: TX_HASH,
              },
            ]
    );
    const caller = await createCaller(authedSession);
    await expect(
      caller.refresh({ networkId: "confidential_sepolia" })
    ).resolves.toEqual({ status: "submitted", pending: true });
    expect(mockUpdateBlockchainAttestationFailed).not.toHaveBeenCalled();
  });

  it("expires a transaction with no receipt after the submission window", async () => {
    mockCreateProvider.mockReturnValue(
      createProviderMock({
        checkTransaction: vi
          .fn()
          .mockResolvedValue({ confirmed: false, failed: false }),
      })
    );
    mockListSubmittedBlockchainAttestations.mockImplementation(
      async (_userId, _networkId, afterId) =>
        afterId
          ? []
          : [
              {
                id: "att-1",
                registryAddress: IDENTITY_REGISTRY.toLowerCase(),
                networkId: "confidential_sepolia",
                chainId: 11_155_111,
                status: "submitted",
                txHash: TX_HASH,
                submittedAt: new Date(Date.now() - 16 * 60_000).toISOString(),
              },
            ]
    );
    const caller = await createCaller(authedSession);
    await expect(
      caller.refresh({ networkId: "confidential_sepolia" })
    ).resolves.toMatchObject({ status: "failed" });
    expect(mockUpdateBlockchainAttestationFailed).toHaveBeenCalledWith(
      "att-1",
      TX_HASH,
      expect.stringContaining("15 minutes")
    );
  });

  it("keeps pending receipts submitted and fails the row on a mined revert", async () => {
    const checkTransaction = vi
      .fn()
      .mockResolvedValueOnce({ confirmed: false, failed: false })
      .mockResolvedValueOnce({
        confirmed: false,
        failed: true,
        error: "Transaction reverted",
      });
    mockCreateProvider.mockReturnValue(
      createProviderMock({ checkTransaction })
    );
    mockListSubmittedBlockchainAttestations.mockImplementation(
      async (_userId, _networkId, afterId) =>
        afterId
          ? []
          : [
              {
                id: "att-1",
                registryAddress: IDENTITY_REGISTRY.toLowerCase(),
                networkId: "confidential_sepolia",
                chainId: 11_155_111,
                status: "submitted",
                txHash: TX_HASH,
              },
            ]
    );

    const caller = await createCaller(authedSession);
    await expect(
      caller.refresh({ networkId: "confidential_sepolia" })
    ).resolves.toEqual({ status: "submitted", pending: true });
    expect(mockUpdateBlockchainAttestationFailed).not.toHaveBeenCalled();
    await expect(
      caller.refresh({ networkId: "confidential_sepolia" })
    ).resolves.toEqual({ status: "failed", error: "Transaction reverted" });
    expect(
      mockUpdateBlockchainAttestationFailed
    ).toHaveBeenCalledExactlyOnceWith("att-1", TX_HASH, "Transaction reverted");
  });

  it("fails refresh when the receipt succeeds without an active attestation", async () => {
    const provider = createProviderMock({
      checkTransaction: vi.fn().mockResolvedValue({
        confirmed: true,
        failed: false,
        blockNumber: 456,
      }),
      getAttestationStatus: vi
        .fn()
        .mockResolvedValue({ isAttested: false, nonce: 7n }),
    });
    mockCreateProvider.mockReturnValue(provider);
    mockListSubmittedBlockchainAttestations.mockImplementation(
      async (_userId, _networkId, afterId) =>
        afterId
          ? []
          : [
              {
                id: "att-1",
                registryAddress: IDENTITY_REGISTRY.toLowerCase(),
                networkId: "confidential_sepolia",
                chainId: 11_155_111,
                userId: "test-user",
                walletAddress: WALLET_A,
                status: "submitted",
                txHash: TX_HASH,
                blockNumber: null,
                createdAt: "2026-01-01T00:00:00.000Z",
                updatedAt: "2026-01-01T00:00:00.000Z",
                confirmedAt: null,
                revokedAt: null,
                errorMessage: null,
                retryCount: 0,
              },
            ]
    );

    const caller = await createCaller(authedSession);
    await expect(
      caller.refresh({
        networkId: "confidential_sepolia",
      })
    ).resolves.toMatchObject({ status: "failed" });

    expect(mockUpdateBlockchainAttestationFailed).toHaveBeenCalledWith(
      "att-1",
      TX_HASH,
      "The successful transaction does not match this account's active issued attestation."
    );
  });
});
