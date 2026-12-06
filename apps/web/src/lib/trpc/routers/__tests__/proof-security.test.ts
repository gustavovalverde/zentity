import type { Session } from "@/lib/auth/auth-config";

import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import { POLICY_VERSION } from "@/lib/blockchain/attestation/policy";
import {
  dobToDaysSince1900,
  getTodayDobDays,
  minAgeYearsToDays,
} from "@/lib/identity/verification/birth-year";
import {
  HASH_TO_FIELD_INFO,
  hashToFieldHexFromString,
} from "@/lib/privacy/zk/hash-to-field";
import { getTodayAsInt } from "@/lib/privacy/zk/noir/prover";

const mockGetAccountIdentity = vi.fn();
const mockReconcileIdentityBundle = vi.fn();
const mockGetComplianceStatus = vi.fn();
const mockUpdateIdentityBundleAttestationState = vi.fn();
const mockVerifyNoirProof = vi.fn();
const mockConsumeChallenge = vi.fn();
const mockCreateChallenge = vi.fn();
const mockGetActiveChallengeCount = vi.fn();
const mockGetProofSessionById = vi.fn();
const mockGetProofTypesByUserVerificationAndSession = vi.fn();
const mockGetProofHashesByUserVerificationAndSession = vi.fn();
const mockCloseProofSession = vi.fn();
const mockCreateProofSession = vi.fn();
const mockGetActiveCredentialBindingCommitments = vi.fn();
const mockInsertProofArtifact = vi.fn();
const mockGetLatestSignedClaimByUserTypeAndVerification = vi.fn();
const mockUpsertAttestationEvidence = vi.fn();
const mockMaterializeVerificationChecks = vi.fn();
const mockScheduleFheEncryption = vi.fn();
const mockRecordValidityTransition = vi.fn();

vi.mock("@/lib/db/queries/identity", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/db/queries/identity")>();
  return {
    ...actual,
    getAccountIdentity: (...args: unknown[]) => mockGetAccountIdentity(...args),
    reconcileIdentityBundle: (...args: unknown[]) =>
      mockReconcileIdentityBundle(...args),
    updateIdentityBundleAttestationState: (...args: unknown[]) =>
      mockUpdateIdentityBundleAttestationState(...args),
  };
});

vi.mock("@/lib/identity/verification/read-model", async (importOriginal) => {
  const actual =
    await importOriginal<
      typeof import("@/lib/identity/verification/read-model")
    >();
  return {
    ...actual,
    getComplianceStatus: (...args: unknown[]) =>
      mockGetComplianceStatus(...args),
  };
});

vi.mock("@/lib/privacy/zk/noir/verifier", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/privacy/zk/noir/verifier")>();
  return {
    ...actual,
    verifyNoirProof: (...args: unknown[]) => mockVerifyNoirProof(...args),
  };
});

vi.mock("@/lib/privacy/zk/challenge-store", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/privacy/zk/challenge-store")>();
  return {
    ...actual,
    consumeChallenge: (...args: unknown[]) => mockConsumeChallenge(...args),
    createChallenge: (...args: unknown[]) => mockCreateChallenge(...args),
    getActiveChallengeCount: (...args: unknown[]) =>
      mockGetActiveChallengeCount(...args),
  };
});

vi.mock("@/lib/db/queries/privacy", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/db/queries/privacy")>();
  return {
    ...actual,
    getProofSessionById: (...args: unknown[]) =>
      mockGetProofSessionById(...args),
    getProofTypesByUserVerificationAndSession: (...args: unknown[]) =>
      mockGetProofTypesByUserVerificationAndSession(...args),
    getProofHashesByUserVerificationAndSession: (...args: unknown[]) =>
      mockGetProofHashesByUserVerificationAndSession(...args),
    closeProofSession: (...args: unknown[]) => mockCloseProofSession(...args),
    createProofSession: (...args: unknown[]) => mockCreateProofSession(...args),
    getActiveCredentialBindingCommitments: (...args: unknown[]) =>
      mockGetActiveCredentialBindingCommitments(...args),
    insertProofArtifact: (...args: unknown[]) =>
      mockInsertProofArtifact(...args),
    getLatestSignedClaimByUserTypeAndVerification: (...args: unknown[]) =>
      mockGetLatestSignedClaimByUserTypeAndVerification(...args),
  };
});

vi.mock("@/lib/db/queries/attestation", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/db/queries/attestation")>();
  return {
    ...actual,
    upsertAttestationEvidence: (...args: unknown[]) =>
      mockUpsertAttestationEvidence(...args),
  };
});

vi.mock("@/lib/identity/verification/materialize", async (importOriginal) => {
  const actual =
    await importOriginal<
      typeof import("@/lib/identity/verification/materialize")
    >();
  return {
    ...actual,
    materializeVerificationChecks: (...args: unknown[]) =>
      mockMaterializeVerificationChecks(...args),
  };
});

vi.mock("@/lib/privacy/fhe/encryption", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/privacy/fhe/encryption")>();
  return {
    ...actual,
    scheduleFheEncryption: (...args: unknown[]) =>
      mockScheduleFheEncryption(...args),
  };
});

vi.mock("@/lib/identity/validity/transition", () => ({
  recordValidityTransition: (...args: unknown[]) =>
    mockRecordValidityTransition(...args),
}));

const authedUserSession = {
  user: { id: "user-123" },
  session: { id: "session-123" },
} as unknown as Session;

const alternateUserSession = {
  user: { id: "user-456" },
  session: { id: "session-456" },
} as unknown as Session;

const nonce = "123";
async function contextField(
  value: string,
  info:
    | typeof HASH_TO_FIELD_INFO.IDENTITY_MSG_SENDER
    | typeof HASH_TO_FIELD_INFO.IDENTITY_AUDIENCE
): Promise<string> {
  const mapped = await hashToFieldHexFromString(value, info);
  return BigInt(mapped).toString();
}
const browserAudience = "http://localhost:3000";
const baseCommitment = "3";
const bindingCommitment = "2";
const isBound = "1";
const proofSessionId = "11111111-1111-4111-8111-111111111111";
const expectedNormalizedNonce = (() => {
  const raw = BigInt(nonce);
  const limit = BigInt(2) ** BigInt(128);
  return (raw % limit).toString(16).padStart(32, "0");
})();

let msgSenderHash = "";
let audienceHash = "";
let browserAudienceHash = "";
let validProofArgs: {
  circuitType: "identity_binding";
  proof: string;
  proofSessionId: string;
  publicInputs: string[];
};
let validProofArgsBrowserAudience: {
  circuitType: "identity_binding";
  proof: string;
  proofSessionId: string;
  publicInputs: string[];
};

async function createCaller(
  session: Session | null,
  options: { url?: string; headers?: HeadersInit } = {}
) {
  const { zkRouter } = await import("@/lib/trpc/routers/zk");
  return zkRouter.createCaller({
    req: new Request(options.url ?? "http://localhost/api/trpc", {
      ...(options.headers === undefined ? {} : { headers: options.headers }),
    }),
    session,
    requestId: "test-request-id",
    flowId: null,
    flowIdSource: "none",
  });
}

describe("proof router replay and context binding", () => {
  beforeAll(async () => {
    await import("@/lib/trpc/routers/zk");
  }, 120_000);

  beforeEach(async () => {
    [msgSenderHash, audienceHash, browserAudienceHash] = await Promise.all([
      contextField("user-123", HASH_TO_FIELD_INFO.IDENTITY_MSG_SENDER),
      contextField("http://localhost", HASH_TO_FIELD_INFO.IDENTITY_AUDIENCE),
      contextField(browserAudience, HASH_TO_FIELD_INFO.IDENTITY_AUDIENCE),
    ]);

    validProofArgs = {
      proof: "cHJvdG9wcm90b2RvY3Rvcg==",
      publicInputs: [
        nonce,
        msgSenderHash,
        audienceHash,
        baseCommitment,
        bindingCommitment,
        isBound,
      ],
      circuitType: "identity_binding",
      proofSessionId,
    };

    validProofArgsBrowserAudience = {
      ...validProofArgs,
      publicInputs: [
        nonce,
        msgSenderHash,
        browserAudienceHash,
        baseCommitment,
        bindingCommitment,
        isBound,
      ],
    };

    vi.clearAllMocks();
    mockGetAccountIdentity.mockResolvedValue({
      bundle: null,
      effectiveVerification: {
        id: "ver-1",
        status: "verified",
      },
      groupedCredentials: [],
    });
    mockVerifyNoirProof.mockResolvedValue({
      isValid: true,
      verificationTimeMs: 7,
      circuitType: "identity_binding",
      noirVersion: null,
      circuitHash: null,
      circuitId: "ultrahonk:vk",
      bytecodeHash: "bytecode",
      verificationKeyHash: "vk",
      verificationKeyPoseidonHash: null,
      bbVersion: "6.0.0",
      evidence: {
        version: 2,
        proofSystem: "UltraHonk",
        verifiedAt: "2026-12-01T00:00:00.000Z",
        expiresAt: "2027-12-01T00:00:00.000Z",
        verifier: { library: "@aztec-foundation/bb.js", version: "6.0.0" },
        circuits: [
          {
            circuitId: "ultrahonk:vk",
            circuitVersion: "bytecode",
            verificationKeyHash: "vk",
            proofHash: "verified-proof-digest",
            publicInputsHash: "verified-public-inputs-digest",
          },
        ],
      },
    });
    mockGetProofSessionById.mockResolvedValue({
      id: proofSessionId,
      userId: "user-123",
      verificationId: "ver-1",
      msgSender: "user-123",
      audience: "http://localhost",
      policyVersion: POLICY_VERSION,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      closedAt: null,
    });
    mockGetProofTypesByUserVerificationAndSession.mockResolvedValue([
      "identity_binding",
    ]);
    mockGetProofHashesByUserVerificationAndSession.mockResolvedValue([]);
    mockCloseProofSession.mockResolvedValue(undefined);
    mockCreateProofSession.mockResolvedValue(undefined);
    mockGetActiveCredentialBindingCommitments.mockResolvedValue([
      baseCommitment,
    ]);
    mockGetActiveChallengeCount.mockResolvedValue(1);
    mockReconcileIdentityBundle.mockResolvedValue({
      changed: false,
      credentialSuperseded: false,
      effectiveVerification: null,
      effectiveVerificationId: "ver-1",
      verificationExpiresAt: null,
      previousEffectiveVerificationId: "ver-1",
      previousValidityStatus: "verified",
      validityStatus: "verified",
    });
    mockRecordValidityTransition.mockResolvedValue(undefined);
    mockGetComplianceStatus.mockResolvedValue({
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
    });
    mockUpdateIdentityBundleAttestationState.mockResolvedValue(undefined);
    mockInsertProofArtifact.mockResolvedValue(undefined);
    mockUpsertAttestationEvidence.mockResolvedValue(undefined);
    mockMaterializeVerificationChecks.mockResolvedValue(undefined);
    mockScheduleFheEncryption.mockResolvedValue(undefined);
    mockCreateChallenge.mockImplementation(
      async (
        circuitType: string,
        binding: {
          userId: string;
          msgSender: string;
          audience: string;
          proofSessionId?: string;
        }
      ) => ({
        nonce: "challenge-nonce",
        circuitType,
        userId: binding.userId,
        msgSender: binding.msgSender,
        audience: binding.audience,
        proofSessionId: binding.proofSessionId,
        createdAt: 1,
        expiresAt: 2,
      })
    );
  });

  it("uses a challenge once for a proof and rejects replay", async () => {
    mockConsumeChallenge
      .mockResolvedValueOnce({
        nonce,
        circuitType: "identity_binding",
        userId: "user-123",
        msgSender: "user-123",
        audience: "http://localhost",
        createdAt: 1,
        expiresAt: 2,
      })
      .mockResolvedValueOnce(null);

    const caller = await createCaller(authedUserSession);
    const first = await caller.verifyProof(validProofArgs);
    expect(first.isValid).toBe(true);

    await expect(caller.verifyProof(validProofArgs)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });

    expect(mockConsumeChallenge).toHaveBeenCalledTimes(2);
    expect(mockConsumeChallenge).toHaveBeenNthCalledWith(
      1,
      expectedNormalizedNonce,
      "identity_binding",
      {
        userId: "user-123",
        msgSender: "user-123",
        audience: "http://localhost",
        proofSessionId,
      }
    );
    expect(mockConsumeChallenge).toHaveBeenNthCalledWith(
      2,
      expectedNormalizedNonce,
      "identity_binding",
      {
        userId: "user-123",
        msgSender: "user-123",
        audience: "http://localhost",
        proofSessionId,
      }
    );
  });

  it("rejects proofs when challenge is missing for a different caller context", async () => {
    mockConsumeChallenge.mockResolvedValue(null);
    mockGetProofSessionById.mockResolvedValueOnce({
      id: proofSessionId,
      userId: "user-456",
      verificationId: "ver-1",
      msgSender: "user-456",
      audience: "http://localhost",
      policyVersion: POLICY_VERSION,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      closedAt: null,
    });
    const attackerMsgSenderHash = await contextField(
      "user-456",
      HASH_TO_FIELD_INFO.IDENTITY_MSG_SENDER
    );

    const attacker = await createCaller(alternateUserSession);
    await expect(
      attacker.verifyProof({
        ...validProofArgs,
        publicInputs: [
          nonce,
          attackerMsgSenderHash,
          audienceHash,
          baseCommitment,
          bindingCommitment,
          isBound,
        ],
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });

    expect(mockConsumeChallenge).toHaveBeenCalledWith(
      expectedNormalizedNonce,
      "identity_binding",
      {
        userId: "user-456",
        msgSender: "user-456",
        audience: "http://localhost",
        proofSessionId,
      }
    );
  });

  it("rejects proofs when challenge nonce does not map to an active challenge", async () => {
    mockConsumeChallenge.mockResolvedValue(null);

    const caller = await createCaller(authedUserSession);
    await expect(
      caller.verifyProof({
        ...validProofArgs,
        publicInputs: [
          "9999999999",
          msgSenderHash,
          audienceHash,
          baseCommitment,
          bindingCommitment,
          isBound,
        ],
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  it("rejects proofs when identity binding msg_sender hash mismatches caller", async () => {
    const mismatchedMsgSenderHash = await contextField(
      "user-999",
      HASH_TO_FIELD_INFO.IDENTITY_MSG_SENDER
    );
    const caller = await createCaller(authedUserSession);
    await expect(
      caller.verifyProof({
        ...validProofArgs,
        publicInputs: [
          nonce,
          mismatchedMsgSenderHash,
          audienceHash,
          baseCommitment,
          bindingCommitment,
          isBound,
        ],
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });

    expect(mockConsumeChallenge).not.toHaveBeenCalled();
  });

  it("uses Origin header audience for identity binding context", async () => {
    mockGetProofSessionById.mockResolvedValueOnce({
      id: proofSessionId,
      userId: "user-123",
      verificationId: "ver-1",
      msgSender: "user-123",
      audience: browserAudience,
      policyVersion: POLICY_VERSION,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      closedAt: null,
    });
    mockConsumeChallenge.mockResolvedValueOnce({
      nonce,
      circuitType: "identity_binding",
      userId: "user-123",
      msgSender: "user-123",
      audience: browserAudience,
      createdAt: 1,
      expiresAt: 2,
    });

    const caller = await createCaller(authedUserSession, {
      url: "http://localhost/api/trpc",
      headers: { origin: browserAudience },
    });
    const result = await caller.verifyProof(validProofArgsBrowserAudience);
    expect(result.isValid).toBe(true);

    expect(mockConsumeChallenge).toHaveBeenCalledWith(
      expectedNormalizedNonce,
      "identity_binding",
      {
        userId: "user-123",
        msgSender: "user-123",
        audience: browserAudience,
        proofSessionId,
      }
    );
  });

  it("binds challenge audience from Origin header", async () => {
    mockGetProofSessionById.mockResolvedValueOnce({
      id: proofSessionId,
      userId: "user-123",
      verificationId: "ver-1",
      msgSender: "user-123",
      audience: browserAudience,
      policyVersion: POLICY_VERSION,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      closedAt: null,
    });
    const caller = await createCaller(authedUserSession, {
      url: "http://localhost/api/trpc",
      headers: { origin: browserAudience },
    });

    const result = await caller.createChallenge({
      circuitType: "face_match",
      proofSessionId,
    });

    expect(result.circuitType).toBe("face_match");
    expect(mockCreateChallenge).toHaveBeenCalledWith(
      "face_match",
      expect.objectContaining({
        userId: "user-123",
        msgSender: "user-123",
        audience: browserAudience,
        proofSessionId,
      })
    );
  });

  it("binds challenge audience from forwarded headers when Origin is missing", async () => {
    mockGetProofSessionById.mockResolvedValueOnce({
      id: proofSessionId,
      userId: "user-123",
      verificationId: "ver-1",
      msgSender: "user-123",
      audience: "https://verify.example.com",
      policyVersion: POLICY_VERSION,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      closedAt: null,
    });
    const caller = await createCaller(authedUserSession, {
      url: "http://internal/api/trpc",
      headers: {
        "x-forwarded-host": "verify.example.com",
        "x-forwarded-proto": "https",
      },
    });

    await caller.createChallenge({
      circuitType: "identity_binding",
      proofSessionId,
    });

    expect(mockCreateChallenge).toHaveBeenCalledWith(
      "identity_binding",
      expect.objectContaining({
        userId: "user-123",
        msgSender: "user-123",
        audience: "https://verify.example.com",
        proofSessionId,
      })
    );
  });

  it("rejects age proofs when min_age_days exceeds uint32 range", async () => {
    const caller = await createCaller(authedUserSession);

    const overflowMinAgeDays = (BigInt(2) ** BigInt(32) + BigInt(1)).toString();

    await expect(
      caller.verifyProof({
        circuitType: "age_verification",
        proof: "cHJvdG9wcm90b2RvY3Rvcg==",
        publicInputs: [
          getTodayDobDays().toString(),
          overflowMinAgeDays,
          "1",
          "1",
          "1",
        ],
        proofSessionId,
        verificationId: "ver-1",
      })
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      message: expect.stringContaining("min_age_days"),
    });

    expect(mockVerifyNoirProof).not.toHaveBeenCalled();
    expect(mockConsumeChallenge).not.toHaveBeenCalled();
  });

  it("rejects storing age proofs when min_age_days exceeds uint32 range", async () => {
    const caller = await createCaller(authedUserSession);

    const overflowMinAgeDays = (BigInt(2) ** BigInt(32) + BigInt(1)).toString();

    await expect(
      caller.storeProof({
        circuitType: "age_verification",
        proof: "cHJvdG9wcm90b2RvY3Rvcg==",
        publicSignals: [
          getTodayDobDays().toString(),
          overflowMinAgeDays,
          "1",
          "1",
          "1",
        ],
        generationTimeMs: 10,
        proofSessionId,
        verificationId: "ver-1",
      })
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      message: expect.stringContaining("min_age_days"),
    });

    expect(mockVerifyNoirProof).not.toHaveBeenCalled();
    expect(mockConsumeChallenge).not.toHaveBeenCalled();
  });

  it("rejects storing non-binding proofs until identity binding is stored", async () => {
    mockGetProofTypesByUserVerificationAndSession.mockResolvedValue([]);
    const caller = await createCaller(authedUserSession);

    await expect(
      caller.storeProof({
        circuitType: "age_verification",
        proof: "cHJvdG9wcm90b2RvY3Rvcg==",
        publicSignals: [getTodayDobDays().toString(), "6570", "1", "1", "1"],
        generationTimeMs: 10,
        proofSessionId,
        verificationId: "ver-1",
      })
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      message: expect.stringContaining("Identity binding proof is required"),
    });

    expect(mockVerifyNoirProof).not.toHaveBeenCalled();
    expect(mockConsumeChallenge).not.toHaveBeenCalled();
  });

  it.each([
    ["age_verification", 5],
    ["doc_validity", 4],
    ["nationality_membership", 4],
    ["face_match", 4],
    ["identity_binding", 6],
  ] as const)(
    "storeProof rejects %s when public signals are below minimum",
    async (circuitType, minPublicInputs) => {
      const caller = await createCaller(authedUserSession);

      await expect(
        caller.storeProof({
          circuitType,
          proof: "cHJvdG9wcm90b2RvY3Rvcg==",
          publicSignals: Array.from({ length: minPublicInputs - 1 }, () => "1"),
          generationTimeMs: 10,
          proofSessionId,
          verificationId: "ver-1",
        })
      ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    }
  );

  it("reconciles the identity bundle before reading verification status after proof storage", async () => {
    mockConsumeChallenge.mockResolvedValue({
      nonce,
      circuitType: "identity_binding",
      userId: "user-123",
      msgSender: "user-123",
      audience: "http://localhost",
      proofSessionId,
      createdAt: 1,
      expiresAt: 2,
    });
    mockGetProofSessionById.mockResolvedValue({
      id: proofSessionId,
      userId: "user-123",
      verificationId: "ver-2",
      msgSender: "user-123",
      audience: "http://localhost",
      policyVersion: POLICY_VERSION,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
      closedAt: null,
    });
    mockGetProofTypesByUserVerificationAndSession.mockResolvedValue([
      "identity_binding",
      "age_verification",
      "doc_validity",
      "nationality_membership",
      "face_match",
    ]);

    const caller = await createCaller(authedUserSession);

    await caller.storeProof({
      circuitType: "identity_binding",
      proof: "cHJvdG9wcm90b2RvY3Rvcg==",
      publicSignals: [
        nonce,
        msgSenderHash,
        audienceHash,
        baseCommitment,
        bindingCommitment,
        isBound,
      ],
      generationTimeMs: 10,
      proofSessionId,
      verificationId: "ver-2",
    });

    expect(mockInsertProofArtifact).toHaveBeenCalledWith(
      expect.objectContaining({
        verificationEvidence: {
          version: 2,
          proofSystem: "UltraHonk",
          verifiedAt: expect.any(String),
          expiresAt: expect.any(String),
          verifier: { library: "@aztec-foundation/bb.js", version: "6.0.0" },
          circuits: [
            {
              circuitId: "ultrahonk:vk",
              circuitVersion: "bytecode",
              verificationKeyHash: "vk",
              proofHash: "verified-proof-digest",
              publicInputsHash: "verified-public-inputs-digest",
            },
          ],
        },
      }),
      expect.anything()
    );
    expect(mockMaterializeVerificationChecks).toHaveBeenCalledWith(
      "user-123",
      "ver-2",
      expect.anything()
    );
    expect(mockReconcileIdentityBundle).toHaveBeenCalledWith(
      "user-123",
      expect.anything()
    );
    expect(mockGetComplianceStatus).toHaveBeenCalledWith("user-123");
    const reconcileCallOrder =
      mockReconcileIdentityBundle.mock.invocationCallOrder[0];
    const verificationStatusCallOrder =
      mockGetComplianceStatus.mock.invocationCallOrder[0];
    expect(reconcileCallOrder).toBeDefined();
    expect(verificationStatusCallOrder).toBeDefined();
    if (
      reconcileCallOrder === undefined ||
      verificationStatusCallOrder === undefined
    ) {
      throw new Error("Expected reconcile and compliance status call order");
    }
    expect(reconcileCallOrder).toBeLessThan(verificationStatusCallOrder);
    expect(mockUpdateIdentityBundleAttestationState).toHaveBeenCalledWith({
      userId: "user-123",
      policyVersion: POLICY_VERSION,
      issuerId: expect.any(String),
    });
  });
});

const DATE_WINDOW_MESSAGE = /device's date doesn't match ours/;

describe("proof date window", () => {
  // Reaching the signed-claim lookup means the date check passed.
  const PAST_DATE_CHECK_MESSAGE = "Missing signed ocr_result claim";
  const MIN_AGE_DAYS = minAgeYearsToDays(18).toString();

  function daysOf(isoDate: string): string {
    const days = dobToDaysSince1900(isoDate);
    if (days === undefined) {
      throw new Error(`Invalid test date ${isoDate}`);
    }
    return days.toString();
  }

  function publicInputsFor(
    circuitType: "age_verification" | "doc_validity",
    isoDate: string
  ): string[] {
    return circuitType === "age_verification"
      ? [daysOf(isoDate), MIN_AGE_DAYS, "1", "1", "1"]
      : [isoDate.replaceAll("-", ""), "1", "1", "1"];
  }

  async function verifyDated(
    circuitType: "age_verification" | "doc_validity",
    publicInputs: string[]
  ) {
    const caller = await createCaller(authedUserSession);
    return caller.verifyProof({
      circuitType,
      proof: "cHJvdG9wcm90b2RvY3Rvcg==",
      publicInputs,
      proofSessionId,
      verificationId: "ver-1",
    });
  }

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    mockGetLatestSignedClaimByUserTypeAndVerification.mockResolvedValue(null);
    mockGetProofSessionById.mockResolvedValue({
      id: proofSessionId,
      userId: "user-123",
      verificationId: "ver-1",
      msgSender: "user-123",
      audience: "http://localhost",
      policyVersion: POLICY_VERSION,
      createdAt: 0,
      expiresAt: Number.MAX_SAFE_INTEGER,
      closedAt: null,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  describe.each(["age_verification", "doc_validity"] as const)(
    "%s",
    (circuitType) => {
      it.each([
        ["today", "2026-03-01T12:00:00Z", "2026-03-01"],
        ["yesterday", "2026-03-01T12:00:00Z", "2026-02-28"],
        [
          "yesterday across a year boundary",
          "2027-01-01T00:00:05Z",
          "2026-12-31",
        ],
      ])("accepts a proof dated %s", async (_label, serverNow, proofDate) => {
        vi.setSystemTime(new Date(serverNow));

        await expect(
          verifyDated(circuitType, publicInputsFor(circuitType, proofDate))
        ).rejects.toThrow(PAST_DATE_CHECK_MESSAGE);
      });

      it.each([
        ["two days ago", "2026-03-01T12:00:00Z", "2026-02-27"],
        ["tomorrow", "2026-03-01T12:00:00Z", "2026-03-02"],
        [
          "tomorrow across a year boundary",
          "2026-12-31T23:59:59Z",
          "2027-01-01",
        ],
      ])("rejects a proof dated %s", async (_label, serverNow, proofDate) => {
        vi.setSystemTime(new Date(serverNow));

        await expect(
          verifyDated(circuitType, publicInputsFor(circuitType, proofDate))
        ).rejects.toMatchObject({
          code: "BAD_REQUEST",
          message: expect.stringMatching(DATE_WINDOW_MESSAGE),
        });
        expect(
          mockGetLatestSignedClaimByUserTypeAndVerification
        ).not.toHaveBeenCalled();
        expect(mockVerifyNoirProof).not.toHaveBeenCalled();
      });

      it("accepts a proof generated before UTC midnight and stored after it", async () => {
        vi.setSystemTime(new Date("2026-02-28T23:59:58Z"));
        const clientDate =
          circuitType === "age_verification"
            ? getTodayDobDays().toString()
            : getTodayAsInt().toString();
        const publicInputs =
          circuitType === "age_verification"
            ? [clientDate, MIN_AGE_DAYS, "1", "1", "1"]
            : [clientDate, "1", "1", "1"];

        vi.setSystemTime(new Date("2026-03-01T00:00:02Z"));

        await expect(verifyDated(circuitType, publicInputs)).rejects.toThrow(
          PAST_DATE_CHECK_MESSAGE
        );
      });
    }
  );

  it.each(["20260230", "2026031", "0"])(
    "rejects doc_validity current_date %s that is not a calendar date",
    async (currentDate) => {
      vi.setSystemTime(new Date("2026-03-01T12:00:00Z"));

      await expect(
        verifyDated("doc_validity", [currentDate, "1", "1", "1"])
      ).rejects.toMatchObject({
        code: "BAD_REQUEST",
        message: expect.stringMatching(DATE_WINDOW_MESSAGE),
      });
    }
  );
});
