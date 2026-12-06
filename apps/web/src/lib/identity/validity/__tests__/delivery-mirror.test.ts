import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import { eq, sql } from "drizzle-orm";
import { maxUint256, zeroHash } from "viem";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mockWriteMirrorCompliance = vi.fn();
const mockWriteMirrorRevocation = vi.fn();

const mockRevokeAttestation = vi.fn();
const mockConfirmRevocation = vi.fn();
const mockRegistryStatus = vi.fn();
const mockCheckTransaction = vi.fn();
const mockValidateAttestationTransaction = vi.fn();
const registryAddress = "0x0000000000000000000000000000000000000001";
const walletAddress = "0x0000000000000000000000000000000000000003";
const commitment = `0x${"a".repeat(64)}`;
const txHash = `0x${"b".repeat(64)}`;
const revocationTxHash = `0x${"d".repeat(64)}`;
const mockNetwork = {
  chainId: 11_155_111,
  contracts: { identityRegistry: registryAddress },
};
vi.mock("@/lib/blockchain/attestation/providers", () => ({
  canCreateProvider: () => true,
  createProvider: () => ({
    getAttestationStatus: mockRegistryStatus,
    checkTransaction: mockCheckTransaction,
    validateAttestationTransaction: mockValidateAttestationTransaction,
    revokeAttestation: mockRevokeAttestation,
    confirmRevocation: mockConfirmRevocation,
  }),
}));

vi.mock("@/lib/blockchain/networks", () => ({
  getNetworkById: () => mockNetwork,
  getBaseSepoliaMirrorConfig: () => ({
    id: "base_sepolia",
    name: "Base Sepolia",
    chainId: 84_532,
    rpcUrl: "https://sepolia.base.org",
    registrarPrivateKey: "0xregistrar",
    type: "mirror",
    contracts: {
      identityRegistryMirror: "0x0000000000000000000000000000000000000001",
    },
    explorer: "https://sepolia.basescan.org",
    enabled: true,
  }),
}));

vi.mock("@/lib/blockchain/attestation/mirror-writer", () => ({
  writeMirrorCompliance: (...args: unknown[]) =>
    mockWriteMirrorCompliance(...args),
  writeMirrorRevocation: (...args: unknown[]) =>
    mockWriteMirrorRevocation(...args),
}));

import { db } from "@/lib/db/connection";
import {
  getCurrentMirrorComplianceLevel,
  hasPendingWalletRevocation,
} from "@/lib/db/queries/attestation";
import {
  createVerification,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import {
  attestationReconciliationResolutions,
  blockchainAttestations,
  identityValidityDeliveries,
} from "@/lib/db/schema/identity";
import { verificationChecks } from "@/lib/db/schema/privacy";
import { deliverPendingValidityDeliveries } from "@/lib/identity/validity/delivery";
import {
  recordChainAttestationConfirmed,
  recordValidityTransition,
} from "@/lib/identity/validity/transition";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

describe("identity validity mirror deliveries", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    mockNetwork.contracts.identityRegistry = registryAddress;
    await resetDatabase();
    mockCheckTransaction.mockReset().mockResolvedValue({
      confirmed: false,
      failed: false,
    });
    mockValidateAttestationTransaction.mockReset().mockResolvedValue({
      verdict: "valid",
      commitment,
    });
    mockRevokeAttestation.mockResolvedValue(revocationTxHash);
    mockConfirmRevocation.mockResolvedValue(undefined);
    mockWriteMirrorCompliance.mockResolvedValue({ status: "submitted" });
    mockWriteMirrorRevocation.mockResolvedValue({ status: "submitted" });
  });

  async function seedConfirmedAttestation() {
    const userId = await createTestUser();
    const verificationId = crypto.randomUUID();
    const attestationId = crypto.randomUUID();

    await createVerification({
      id: verificationId,
      userId,
      method: "ocr",
      status: "verified",
      dedupKey: `dedup-${userId}`,
      verifiedAt: "2026-04-22T12:00:00Z",
    });
    await reconcileIdentityBundle(userId);
    await db
      .insert(blockchainAttestations)
      .values({
        id: attestationId,
        userId,
        status: "confirmed",
        chainId: 11_155_111,
        registryAddress,
        walletAddress,
        networkId: "confidential_sepolia",
      })
      .run();

    return { attestationId, userId, verificationId };
  }

  async function createOperator() {
    const { adminRouter } = await import("@/lib/trpc/routers/admin");
    const operatorId = await createTestUser();
    return {
      operatorId,
      operator: adminRouter.createCaller({
        req: new Request("http://localhost/api/trpc"),
        authenticatedWith: "session_cookie",
        requestId: "operator-test",
        flowId: null,
        flowIdSource: "none",
        session: {
          user: { id: operatorId, role: "admin" },
          session: { id: "operator-session" },
        } as unknown as Session,
      }),
    };
  }

  function loadResolutions(issuanceId: string) {
    return db
      .select()
      .from(attestationReconciliationResolutions)
      .where(eq(attestationReconciliationResolutions.issuanceId, issuanceId))
      .all();
  }

  it.each(["receipt", "superseded receipt", "operator"] as const)(
    "adds registry evidence from a later %s without changing the binding audit",
    async (source) => {
      const { userId, verificationId, attestationId } =
        await seedConfirmedAttestation();
      await db
        .update(blockchainAttestations)
        .set({
          status: "submitted",
          txHash,
          submittedAt: new Date().toISOString(),
        })
        .where(eq(blockchainAttestations.id, attestationId))
        .run();
      const { eventId } = await revokeIdentity(
        userId,
        "admin",
        "fraud",
        "admin"
      );
      const run = () =>
        deliverPendingValidityDeliveries({
          eventId: eventId ?? "",
          targets: ["blockchain_attestation_revocation"],
        });
      mockRegistryStatus.mockResolvedValue({
        isAttested: false,
        attestationId: 0n,
        proofSetHash: zeroHash,
      });
      await expect(run()).resolves.toMatchObject({ retrying: 1 });
      const { operator, operatorId } = await createOperator();
      const resolve = operator.resolveAttestationReconciliation;
      const binding = {
        kind: "verification_binding" as const,
        issuanceId: attestationId,
        verificationId,
        evidenceReference: "case-binding",
      };
      await expect(resolve(binding)).rejects.toMatchObject({
        code: "PRECONDITION_FAILED",
      });
      await expect(loadResolutions(attestationId)).resolves.toEqual([]);
      await expect(
        resolve({ ...binding, allowOperatorAssertion: true })
      ).resolves.toMatchObject({ status: "revocation_pending" });
      const [original] = await loadResolutions(attestationId);
      expect(original).toMatchObject({
        kind: "verification_binding",
        evidenceSource: "operator_assertion",
        actorId: operatorId,
        evidenceReference: "case-binding",
        chainAttestationId: null,
        commitment: null,
      });

      mockRegistryStatus.mockResolvedValue({
        isAttested: true,
        attestationId: source === "superseded receipt" ? 8n : 7n,
        proofSetHash: commitment,
      });
      if (source === "operator") {
        mockCheckTransaction.mockResolvedValue({
          confirmed: true,
          attestationId: 7n,
          blockNumber: 54,
        });
        const updated = {
          ...binding,
          evidenceReference: "case-registry",
          registryEntry: { commitment, chainAttestationId: "7" },
        };
        await expect(resolve(updated)).resolves.toMatchObject({
          status: "revocation_pending",
        });
        await expect(resolve(updated)).resolves.toMatchObject({
          status: "revocation_pending",
        });
      } else {
        mockCheckTransaction.mockResolvedValue({
          confirmed: true,
          attestationId: 7n,
          blockNumber: 54,
        });
        mockValidateAttestationTransaction.mockResolvedValue({
          verdict: "valid",
          commitment,
        });
      }
      await expect(run()).resolves.toMatchObject({ delivered: 1 });
      if (source === "superseded receipt") {
        expect(mockRevokeAttestation).not.toHaveBeenCalled();
        expect(mockConfirmRevocation).not.toHaveBeenCalled();
      } else {
        expect(mockRevokeAttestation).toHaveBeenCalledExactlyOnceWith(
          walletAddress,
          7n
        );
        expect(mockConfirmRevocation).toHaveBeenCalledExactlyOnceWith(
          revocationTxHash
        );
      }
      await expect(loadResolutions(attestationId)).resolves.toEqual([
        expect.objectContaining({
          kind: "registry_evidence",
          evidenceSource: "transaction_receipt",
          actorId: source === "operator" ? operatorId : null,
          evidenceReference: source === "operator" ? "case-registry" : txHash,
          verificationId,
          commitment,
          chainAttestationId: "7",
        }),
        original,
      ]);
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, attestationId))
          .get()
      ).resolves.toMatchObject({
        status: "revoked",
        chainAttestationId: "7",
        reconciliationReason: null,
        issuedVerificationId: verificationId,
      });
    }
  );

  it("requires an audited assertion to bind a hashless hold even when the wallet entry agrees", async () => {
    const { verificationId, attestationId } = await seedConfirmedAttestation();
    await db
      .update(blockchainAttestations)
      .set({ status: "pending", reconciliationReason: "legacy_unmatched" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      attestationId: 7n,
      proofSetHash: commitment,
    });
    const { operator, operatorId } = await createOperator();
    const evidence = {
      kind: "verification_binding" as const,
      issuanceId: attestationId,
      verificationId,
      evidenceReference: "case-hashless",
      registryEntry: { commitment, chainAttestationId: "7" },
    };

    await expect(
      operator.resolveAttestationReconciliation(evidence)
    ).rejects.toMatchObject({ code: "PRECONDITION_FAILED" });
    await expect(loadResolutions(attestationId)).resolves.toEqual([]);
    await expect(
      operator.resolveAttestationReconciliation({
        ...evidence,
        allowOperatorAssertion: true,
      })
    ).resolves.toMatchObject({ status: "confirmed" });
    await expect(loadResolutions(attestationId)).resolves.toEqual([
      expect.objectContaining({
        actorId: operatorId,
        chainAttestationId: "7",
        evidenceSource: "operator_assertion",
        evidenceReference: "case-hashless",
        txHash: null,
      }),
    ]);
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      status: "confirmed",
      chainAttestationId: "7",
      txHash: null,
    });
    expect(mockCheckTransaction).not.toHaveBeenCalled();
  });

  it("skips a delivery closed by reconciliation after the worker reads the batch", async () => {
    const { userId, verificationId, attestationId } =
      await seedConfirmedAttestation();
    const boundVerificationId = crypto.randomUUID();
    await createVerification({
      id: boundVerificationId,
      userId,
      method: "ocr",
      status: "verified",
    });
    await db
      .update(blockchainAttestations)
      .set({
        issuedCommitment: commitment,
        chainAttestationId: "7",
        reconciliationReason: "legacy_ambiguous",
      })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const { event } = await db.transaction((tx) =>
      recordValidityTransition({
        executor: tx,
        userId,
        verificationId,
        eventKind: "revoked",
        source: "admin",
      })
    );
    const started = Promise.withResolvers<void>();
    const resume = Promise.withResolvers<void>();
    const active = {
      isAttested: true,
      attestationId: 7n,
      proofSetHash: commitment,
    };
    mockRegistryStatus
      .mockResolvedValue(active)
      .mockImplementationOnce(async () => {
        started.resolve();
        await resume.promise;
        return active;
      });
    const worker = deliverPendingValidityDeliveries({
      eventId: event.id,
      targets: ["blockchain_attestation_revocation"],
    });
    try {
      await started.promise;
      const { operator } = await createOperator();
      await expect(
        operator.resolveAttestationReconciliation({
          kind: "verification_binding",
          issuanceId: attestationId,
          verificationId: boundVerificationId,
          evidenceReference: "case-stale-delivery",
          allowOperatorAssertion: true,
        })
      ).resolves.toMatchObject({
        status: "confirmed",
        notApplicableDeliveries: 2,
      });
    } finally {
      resume.resolve();
      await worker;
    }
    expect(mockRevokeAttestation).not.toHaveBeenCalled();
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      status: "confirmed",
      issuedVerificationId: boundVerificationId,
    });
    await expect(
      db
        .select()
        .from(identityValidityDeliveries)
        .where(eq(identityValidityDeliveries.eventId, event.id))
        .all()
    ).resolves.toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          target: "blockchain_attestation_revocation",
          status: "delivered",
          attemptCount: 0,
        }),
      ])
    );
  });

  it.each([
    { mismatch: "unissued registry ID", expectedCode: "CONFLICT" },
    { mismatch: "wallet", expectedCode: "CONFLICT" },
    { mismatch: "commitment", expectedCode: "CONFLICT" },
    { mismatch: "other wallet's recorded ID", expectedCode: "CONFLICT" },
    { mismatch: "uint256 overflow", expectedCode: "BAD_REQUEST" },
  ])(
    "rejects binding evidence with $mismatch before closing deliveries",
    async ({ mismatch, expectedCode }) => {
      const { userId, verificationId, attestationId } =
        await seedConfirmedAttestation();
      const previousVerificationId = crypto.randomUUID();
      await createVerification({
        id: previousVerificationId,
        userId,
        method: "ocr",
        status: "revoked",
      });
      await db
        .update(blockchainAttestations)
        .set({ reconciliationReason: "legacy_unmatched", blockNumber: 54 })
        .where(eq(blockchainAttestations.id, attestationId))
        .run();
      const { event } = await db.transaction((tx) =>
        recordValidityTransition({
          executor: tx,
          userId,
          verificationId: previousVerificationId,
          eventKind: "revoked",
          source: "admin",
        })
      );
      const unissued = mismatch === "unissued registry ID";
      const assertedId = unissued ? "8" : "7";
      const active = {
        isAttested: !unissued,
        attestationId: unissued ? 0n : 7n,
        proofSetHash: unissued ? zeroHash : commitment,
        latestAttestationId: 7n,
      };
      if (mismatch === "other wallet's recorded ID") {
        await db
          .insert(blockchainAttestations)
          .values({
            userId,
            walletAddress: "0x0000000000000000000000000000000000000004",
            chainId: 11_155_111,
            networkId: "confidential_sepolia",
            registryAddress,
            chainAttestationId: "7",
            status: "confirmed",
          })
          .run();
      }
      mockRegistryStatus.mockResolvedValue({
        ...active,
        attestationId: mismatch === "wallet" ? 9n : active.attestationId,
        proofSetHash:
          mismatch === "commitment" ? zeroHash : active.proofSetHash,
      });
      const { operator } = await createOperator();
      await expect(
        operator.resolveAttestationReconciliation({
          kind: "verification_binding",
          issuanceId: attestationId,
          verificationId,
          evidenceReference: "case-conflict",
          allowOperatorAssertion: true,
          registryEntry: {
            commitment,
            chainAttestationId:
              mismatch === "uint256 overflow"
                ? String(maxUint256 + 1n)
                : assertedId,
          },
        })
      ).rejects.toMatchObject({ code: expectedCode });
      if (unissued || mismatch === "wallet" || mismatch === "commitment") {
        expect(mockRegistryStatus).toHaveBeenCalledExactlyOnceWith(
          walletAddress,
          54n
        );
      } else {
        expect(mockRegistryStatus).not.toHaveBeenCalled();
      }
      await expect(loadResolutions(attestationId)).resolves.toEqual([]);
      await expect(
        db
          .select()
          .from(identityValidityDeliveries)
          .where(eq(identityValidityDeliveries.eventId, event.id))
          .all()
      ).resolves.toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            target: "blockchain_attestation_revocation",
            status: "pending",
          }),
        ])
      );
    }
  );

  it("schedules and delivers a Base mirror compliance write for chain confirmations", async () => {
    const { attestationId, userId, verificationId } =
      await seedConfirmedAttestation();

    const recorded = await recordValidityTransition({
      userId,
      verificationId,
      eventKind: "verified",
      source: "chain",
      sourceNetwork: "confidential_sepolia",
      sourceEventId: "0xtx:1",
    });
    if (!recorded) {
      throw new Error("expected the chain event to be recorded");
    }
    const { event } = recorded;

    const deliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, event.id))
      .all();

    expect(deliveries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          target: "mirror_compliance_write",
          targetKey: attestationId,
          status: "pending",
        }),
      ])
    );

    await deliverPendingValidityDeliveries({
      eventId: event.id,
      targets: ["mirror_compliance_write"],
    });

    expect(mockWriteMirrorCompliance).toHaveBeenCalledWith(attestationId);
  });

  it("schedules Base mirror compliance writes for non-chain validity changes", async () => {
    const { attestationId, userId, verificationId } =
      await seedConfirmedAttestation();

    const { event } = await recordValidityTransition({
      userId,
      verificationId,
      eventKind: "verified",
      source: "system",
    });

    const deliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, event.id))
      .all();

    expect(deliveries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          target: "mirror_compliance_write",
          targetKey: attestationId,
          status: "pending",
        }),
      ])
    );

    await deliverPendingValidityDeliveries({
      eventId: event.id,
      targets: ["mirror_compliance_write"],
    });

    expect(mockWriteMirrorCompliance).toHaveBeenCalledWith(attestationId);
  });

  it("derives the mirror compliance level from current verification checks", async () => {
    const { attestationId, userId, verificationId } =
      await seedConfirmedAttestation();

    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(0);

    await db
      .insert(verificationChecks)
      .values(
        [
          "document",
          "age",
          "liveness",
          "face_match",
          "nationality",
          "identity_binding",
          "sybil_resistant",
        ].map((checkType, index) => ({
          id: crypto.randomUUID(),
          userId,
          verificationId,
          checkType,
          passed: index < 4,
          source: "test",
        }))
      )
      .run();

    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(2);

    const { event: staleEvent } = await recordValidityTransition({
      userId,
      verificationId,
      eventKind: "stale",
      source: "system",
      occurredAt: "2026-04-22T13:00:00Z",
      reason: "verification_freshness_expired",
      bundleSnapshot: {
        effectiveVerificationId: verificationId,
        freshnessCheckedAt: "2026-04-22T13:00:00Z",
        verificationExpiresAt: "2026-04-22T12:30:00Z",
        validityStatus: "stale",
        revokedAt: null,
        revokedBy: null,
        revokedReason: null,
      },
    });

    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(0);

    const staleDeliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, staleEvent.id))
      .all();

    expect(staleDeliveries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          target: "mirror_compliance_write",
          targetKey: attestationId,
          status: "pending",
        }),
      ])
    );
  });

  it("revokes both issuances after replacing the wallet and verification", async () => {
    const { userId, verificationId, attestationId } =
      await seedConfirmedAttestation();
    const priorWallet = "0x0000000000000000000000000000000000000003";
    const newWallet = "0x0000000000000000000000000000000000000004";
    const newVerificationId = crypto.randomUUID();
    await createVerification({
      id: newVerificationId,
      userId,
      method: "ocr",
      status: "verified",
      verifiedAt: "2026-04-25T12:00:00Z",
    });
    await reconcileIdentityBundle(userId);
    await db
      .update(blockchainAttestations)
      .set({
        issuedCommitment: "old",
        issuedVerificationId: verificationId,
        chainAttestationId: "1",
        txHash,
      })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    await db
      .insert(blockchainAttestations)
      .values({
        userId,
        networkId: "confidential_sepolia",
        chainId: 11_155_111,
        registryAddress,
        walletAddress: newWallet,
        status: "confirmed",
        issuedCommitment: "new",
        issuedVerificationId: newVerificationId,
        chainAttestationId: "2",
        txHash: `0x${"c".repeat(64)}`,
      })
      .run();
    mockRegistryStatus.mockImplementation(async (address: string) => ({
      isAttested: true,
      attestationId: address === priorWallet ? 1n : 2n,
      proofSetHash: address === priorWallet ? "old" : "new",
      nonce: 1n,
      blockTimestamp: 100n,
    }));
    const result = await revokeIdentity(userId, "admin", "fraud", "admin");
    await expect(
      deliverPendingValidityDeliveries({
        eventId: result.eventId ?? "",
        targets: ["blockchain_attestation_revocation"],
      })
    ).resolves.toMatchObject({ delivered: 2 });
    expect(mockRevokeAttestation).toHaveBeenCalledTimes(2);
    expect(mockRevokeAttestation).toHaveBeenCalledWith(priorWallet, 1n);
    expect(mockRevokeAttestation).toHaveBeenCalledWith(newWallet, 2n);
  });

  it("revokes a late mine after a timed-out submission for a revoked identity", async () => {
    const { userId, verificationId, attestationId } =
      await seedConfirmedAttestation();
    const now = Math.floor(Date.now() / 1000);
    const issuance = await db
      .update(blockchainAttestations)
      .set({
        status: "failed",
        issuedCommitment: "old",
        issuedVerificationId: verificationId,
        permitNonce: "5",
        permitDeadline: now + 800,
      })
      .where(eq(blockchainAttestations.id, attestationId))
      .returning()
      .get();
    mockRegistryStatus.mockResolvedValue({
      isAttested: false,
      nonce: 5n,
      blockTimestamp: BigInt(now),
    });
    const result = await revokeIdentity(userId, "admin", "fraud", "admin");
    const scheduled = await deliverPendingValidityDeliveries({
      eventId: result.eventId ?? "",
      targets: ["blockchain_attestation_revocation"],
    });
    expect(scheduled).toMatchObject({ retrying: 1, deadLettered: 0 });
    expect(mockRevokeAttestation).not.toHaveBeenCalled();

    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      attestationId: 1n,
      proofSetHash: "old",
      nonce: 6n,
      blockTimestamp: BigInt(now + 100),
    });
    await expect(
      recordChainAttestationConfirmed({
        attestation: issuance,
        commitment: "old",
        chainAttestationId: "1",
        blockNumber: 190,
        txHash,
      })
    ).resolves.toEqual({ status: "revocation_pending", eventCreated: true });
    await vi.waitFor(() =>
      expect(mockRevokeAttestation).toHaveBeenCalledExactlyOnceWith(
        issuance.walletAddress,
        1n
      )
    );
    await vi.waitFor(async () => {
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, attestationId))
          .get()
      ).resolves.toMatchObject({ status: "revoked" });
    });
  });

  it.each([
    { issuance: "legacy", activeId: 7n },
    { issuance: "modern with a same-commitment replacement", activeId: 8n },
  ])(
    "pins a mined $issuance submission before refresh",
    async ({ issuance, activeId }) => {
      const { userId, attestationId, verificationId } =
        await seedConfirmedAttestation();
      const commitment = `0x${"c".repeat(64)}`;
      await db
        .update(blockchainAttestations)
        .set({
          status: "submitted",
          txHash,
          ...(issuance !== "legacy" && {
            issuedCommitment: commitment,
            issuedVerificationId: verificationId,
          }),
          submittedAt: "2020-01-01T00:00:00.000Z",
          updatedAt: "2020-01-01T00:00:00.000Z",
        })
        .where(eq(blockchainAttestations.id, attestationId))
        .run();
      const { eventId } = await revokeIdentity(
        userId,
        "admin",
        "fraud",
        "admin"
      );
      mockRegistryStatus.mockResolvedValue({
        isAttested: true,
        attestationId: activeId,
        proofSetHash: commitment,
      });
      mockCheckTransaction.mockResolvedValue({
        confirmed: true,
        attestationId: 7n,
        blockNumber: 54,
      });
      mockValidateAttestationTransaction.mockResolvedValue({
        verdict: "valid",
        commitment,
      });

      await expect(
        deliverPendingValidityDeliveries({
          eventId: eventId ?? "",
          targets: ["blockchain_attestation_revocation"],
        })
      ).resolves.toMatchObject({ delivered: 1 });
      expect(mockCheckTransaction).toHaveBeenCalledExactlyOnceWith(
        txHash,
        walletAddress
      );
      if (activeId === 7n) {
        expect(mockRevokeAttestation).toHaveBeenCalledExactlyOnceWith(
          walletAddress,
          7n
        );
        expect(mockConfirmRevocation).toHaveBeenCalledExactlyOnceWith(
          revocationTxHash
        );
      } else {
        expect(mockRevokeAttestation).not.toHaveBeenCalled();
        expect(mockConfirmRevocation).not.toHaveBeenCalled();
      }
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, attestationId))
          .get()
      ).resolves.toMatchObject({
        status: "revoked",
        issuedCommitment: commitment,
        chainAttestationId: "7",
      });
    }
  );

  it("preserves the new owner in the registry and mirror", async () => {
    const { userId, verificationId, attestationId } =
      await seedConfirmedAttestation();
    await db
      .update(blockchainAttestations)
      .set({
        issuedCommitment: "old",
        issuedVerificationId: verificationId,
        chainAttestationId: "1",
        permitNonce: "1",
        permitDeadline: 2000,
      })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const result = await revokeIdentity(userId, "admin", "fraud", "admin");
    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      attestationId: 2n,
      proofSetHash: "new",
      nonce: 4n,
      blockTimestamp: 1200n,
    });
    await expect(
      deliverPendingValidityDeliveries({
        eventId: result.eventId ?? "",
        targets: ["blockchain_attestation_revocation"],
      })
    ).resolves.toMatchObject({ delivered: 1 });
    expect(mockRevokeAttestation).not.toHaveBeenCalled();

    const replacement = await seedConfirmedAttestation();
    await db
      .update(blockchainAttestations)
      .set({
        issuedCommitment: "new",
        issuedVerificationId: replacement.verificationId,
        chainAttestationId: "2",
      })
      .where(eq(blockchainAttestations.id, replacement.attestationId))
      .run();
    await expect(
      deliverPendingValidityDeliveries({
        eventId: result.eventId ?? "",
        targets: ["mirror_revocation_write"],
      })
    ).resolves.toMatchObject({ delivered: 1 });
    expect(mockWriteMirrorRevocation).not.toHaveBeenCalled();
  });

  it.each([false, true])(
    "holds a legacy row that lacks transaction evidence for the registry entry (claimed: %s)",
    async (claimed) => {
      const { userId, attestationId } = await seedConfirmedAttestation();
      const walletAddress = "0x0000000000000000000000000000000000000003";
      const issuedAt = "2026-04-22T12:00:00Z";
      await db
        .update(blockchainAttestations)
        .set({
          createdAt: issuedAt,
          updatedAt: issuedAt,
          confirmedAt: issuedAt,
        })
        .where(eq(blockchainAttestations.id, attestationId))
        .run();
      if (claimed) {
        await db.insert(blockchainAttestations).values({
          userId: await createTestUser(),
          networkId: "confidential_sepolia",
          chainId: 11_155_111,
          registryAddress,
          walletAddress,
          issuedCommitment: "active",
        });
      }
      mockRegistryStatus.mockResolvedValue({
        isAttested: true,
        attestationId: 34n,
        proofSetHash: "active",
        nonce: 8n,
        blockTimestamp: BigInt(Math.floor(Date.now() / 1000)),
      });

      const result = await revokeIdentity(userId, "admin", "fraud", "admin");
      await expect(
        deliverPendingValidityDeliveries({
          eventId: result.eventId ?? "",
          targets: ["blockchain_attestation_revocation"],
        })
      ).resolves.toMatchObject({ delivered: 0, retrying: 1 });

      const legacy = await db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get();
      expect(legacy).toMatchObject({
        status: "revocation_pending",
        reconciliationReason: "legacy_unmatched",
        issuedCommitment: null,
        chainAttestationId: null,
      });
      expect(mockRevokeAttestation).not.toHaveBeenCalled();
    }
  );

  it("holds a confirmed issuance when its issuing registry is replaced", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await db
      .update(blockchainAttestations)
      .set({
        status: "confirmed",
        issuedCommitment: "original",
        chainAttestationId: "7",
      })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const { eventId } = await revokeIdentity(userId, "admin", "fraud", "admin");
    mockNetwork.contracts.identityRegistry =
      "0x0000000000000000000000000000000000000009";
    await expect(
      deliverPendingValidityDeliveries({
        eventId: eventId ?? "",
        targets: ["blockchain_attestation_revocation"],
      })
    ).resolves.toMatchObject({ retrying: 1, delivered: 0 });
    expect(mockRegistryStatus).not.toHaveBeenCalled();
    expect(mockRevokeAttestation).not.toHaveBeenCalled();
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      status: "revocation_pending",
      reconciliationReason: "registry_unavailable",
      registryAddress,
      revokedAt: null,
    });
  });

  it("leaves all ambiguous legacy rows on hold and defers the mirror write", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    const { attestationId: sibling } = await seedConfirmedAttestation();
    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      attestationId: 9n,
      proofSetHash: "existing",
    });
    const { eventId } = await revokeIdentity(userId, "admin", "fraud", "admin");
    await expect(
      deliverPendingValidityDeliveries({ eventId: eventId ?? "" })
    ).resolves.toMatchObject({ retrying: 2, delivered: 0 });
    expect(mockRevokeAttestation).not.toHaveBeenCalled();
    expect(mockWriteMirrorRevocation).not.toHaveBeenCalled();
    await expect(
      db.select().from(blockchainAttestations).all()
    ).resolves.toEqual(
      expect.arrayContaining(
        [attestationId, sibling].map((id) =>
          expect.objectContaining({
            id,
            reconciliationReason: "legacy_ambiguous",
            issuedCommitment: null,
          })
        )
      )
    );
  });

  it("persists fanout progress and schedules each issuance once across batches", async () => {
    const { userId } = await seedConfirmedAttestation();
    for (let i = 0; i < 2; i += 1) {
      await db
        .insert(blockchainAttestations)
        .values(
          Array.from({ length: 60 }, () => ({
            userId,
            networkId: "confidential_sepolia",
            chainId: 11_155_111,
            registryAddress,
            walletAddress: "0x0000000000000000000000000000000000000003",
            status: "confirmed" as const,
          }))
        )
        .run();
    }
    const { eventId } = await revokeIdentity(userId, "admin", "fraud", "admin");
    const countScheduled = async () =>
      (
        await db
          .select()
          .from(identityValidityDeliveries)
          .where(eq(identityValidityDeliveries.eventId, eventId ?? ""))
          .all()
      ).filter(({ target }) => target === "blockchain_attestation_revocation")
        .length;
    expect(await countScheduled()).toBe(50);
    const options = {
      eventId: eventId ?? "",
      targets: ["blockchain_attestation_revocation_fanout" as const],
    };
    await db.run(sql`CREATE TRIGGER stop_batch BEFORE UPDATE OF registry_revocation_cursor
      ON identity_validity_events BEGIN SELECT RAISE(ABORT, 'interrupted fanout'); END`);
    try {
      await expect(
        deliverPendingValidityDeliveries(options)
      ).resolves.toMatchObject({ retrying: 1 });
      expect(await countScheduled()).toBe(50);
    } finally {
      await db.run(sql`DROP TRIGGER stop_batch`);
    }
    await db
      .update(identityValidityDeliveries)
      .set({ availableAt: "2020-01-01T00:00:00.000Z" })
      .where(
        eq(
          identityValidityDeliveries.target,
          "blockchain_attestation_revocation_fanout"
        )
      )
      .run();

    await expect(
      deliverPendingValidityDeliveries(options)
    ).resolves.toMatchObject({ retrying: 1 });
    expect(await countScheduled()).toBe(100);
    await expect(
      deliverPendingValidityDeliveries(options)
    ).resolves.toMatchObject({ delivered: 1 });
    expect(await countScheduled()).toBe(121);
    await expect(
      deliverPendingValidityDeliveries(options)
    ).resolves.toMatchObject({ attempted: 0 });
  });

  it("holds an expired permit when the registry shows an issuance without a reported hash", async () => {
    const { userId, attestationId, verificationId } =
      await seedConfirmedAttestation();
    const now = Math.floor(Date.now() / 1000);
    const commitment = "mined-before-expiry";
    const permit = {
      userId,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      registryAddress,
      walletAddress: "0x0000000000000000000000000000000000000003",
      status: "failed" as const,
    };
    const [expired, live] = await db
      .insert(blockchainAttestations)
      .values([
        {
          ...permit,
          status: "pending",
          issuedVerificationId: verificationId,
          issuedCommitment: commitment,
          permitDeadline: now - 60,
        },
        { ...permit, permitDeadline: now + 60 },
      ])
      .returning();
    const { eventId } = await revokeIdentity(userId, "admin", "fraud", "admin");
    const deliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, eventId ?? ""))
      .all();
    const targets = deliveries
      .filter(
        (delivery) => delivery.target === "blockchain_attestation_revocation"
      )
      .map((delivery) => delivery.targetKey);
    expect(targets).toHaveLength(3);
    expect(targets).toEqual(
      expect.arrayContaining([attestationId, live?.id, expired?.id])
    );
    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      proofSetHash: commitment,
      attestationId: 7n,
      nonce: 8n,
      blockTimestamp: BigInt(now),
    });
    await deliverPendingValidityDeliveries({
      eventId: eventId ?? "",
      targets: ["blockchain_attestation_revocation"],
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, expired?.id ?? ""))
        .get()
    ).resolves.toMatchObject({
      status: "revocation_pending",
      reconciliationReason: "legacy_unmatched",
      chainAttestationId: null,
      txHash: null,
    });
    expect(mockRevokeAttestation).not.toHaveBeenCalled();
  });

  it.each([
    "unresolved",
    "same verification",
    "different verification",
  ] as const)(
    "reconciles an unbound legacy sibling with a matching registry entry (%s)",
    async (resolution) => {
      const { userId, verificationId, attestationId } =
        await seedConfirmedAttestation();
      const replacementId = crypto.randomUUID();
      await createVerification({
        id: replacementId,
        userId,
        method: "ocr",
        status: "verified",
        dedupKey: crypto.randomUUID(),
        verifiedAt: "2026-04-25T12:00:00Z",
      });
      await reconcileIdentityBundle(userId);
      await db
        .update(blockchainAttestations)
        .set({ issuedCommitment: "legacy", chainAttestationId: "8" })
        .where(eq(blockchainAttestations.id, attestationId))
        .run();
      mockRegistryStatus.mockResolvedValue({
        isAttested: true,
        attestationId: 8n,
        proofSetHash: "legacy",
      });
      const { event } = await db.transaction((tx) =>
        recordValidityTransition({
          executor: tx,
          userId,
          verificationId,
          eventKind: "revoked",
          source: "chain",
        })
      );

      await expect(
        deliverPendingValidityDeliveries({
          eventId: event.id,
          targets: ["blockchain_attestation_revocation"],
        })
      ).resolves.toMatchObject({ delivered: 0, retrying: 1 });
      expect(mockRevokeAttestation).not.toHaveBeenCalled();
      const getIssuance = () =>
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, attestationId))
          .get();
      await expect(getIssuance()).resolves.toMatchObject({
        status: "revocation_pending",
        reconciliationReason: "legacy_ambiguous",
      });
      if (resolution === "unresolved") {
        return;
      }
      const { adminRouter } = await import("@/lib/trpc/routers/admin");
      const operatorId = await createTestUser();
      const context = {
        req: new Request("http://localhost/api/trpc"),
        authenticatedWith: "session_cookie" as const,
        requestId: "operator-test",
        flowId: null,
        flowIdSource: "none" as const,
      };
      const operator = adminRouter.createCaller({
        ...context,
        session: {
          user: { id: operatorId, role: "admin" },
          session: { id: "operator-session" },
        } as unknown as Session,
      });
      const stillApplies = resolution === "same verification";
      const provenVerification = stillApplies ? verificationId : replacementId;
      const input = {
        kind: "verification_binding" as const,
        issuanceId: attestationId,
        verificationId: provenVerification,
        evidenceReference: "case-42",
        allowOperatorAssertion: true,
      };
      await expect(
        adminRouter
          .createCaller({
            ...context,
            session: {
              user: { id: userId },
              session: { id: "user-session" },
            } as unknown as Session,
          })
          .resolveAttestationReconciliation(input)
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      await expect(
        operator.resolveAttestationReconciliation({
          ...input,
          verificationId: "not-an-account-verification",
        })
      ).rejects.toMatchObject({ code: "BAD_REQUEST" });

      const scope = {
        walletAddress: "0x0000000000000000000000000000000000000003",
        networkId: "confidential_sepolia",
        chainId: 11_155_111,
        registryAddress,
      };
      await expect(hasPendingWalletRevocation(scope)).resolves.toBe(true);
      const resolved = {
        status: stillApplies ? "revocation_pending" : "confirmed",
        notApplicableDeliveries: stillApplies ? 0 : 2,
      };
      await expect(
        operator.resolveAttestationReconciliation(input)
      ).resolves.toEqual(resolved);
      await expect(
        operator.resolveAttestationReconciliation(input)
      ).resolves.toEqual(resolved);
      await expect(hasPendingWalletRevocation(scope)).resolves.toBe(
        stillApplies
      );

      const deliveries = await db
        .select()
        .from(identityValidityDeliveries)
        .where(eq(identityValidityDeliveries.eventId, event.id))
        .all();
      await expect(
        db
          .select()
          .from(attestationReconciliationResolutions)
          .where(
            eq(attestationReconciliationResolutions.issuanceId, attestationId)
          )
          .all()
      ).resolves.toEqual([
        expect.objectContaining({
          actorId: operatorId,
          verificationId: provenVerification,
          evidenceReference: "case-42",
          notApplicableDeliveryIds: stillApplies
            ? []
            : expect.arrayContaining(deliveries.map(({ id }) => id)),
        }),
      ]);
      if (!stillApplies) {
        expect(deliveries.map(({ status }) => status)).toEqual([
          "delivered",
          "delivered",
        ]);
      }
      await expect(
        deliverPendingValidityDeliveries({
          eventId: event.id,
          targets: ["blockchain_attestation_revocation"],
        })
      ).resolves.toMatchObject({
        delivered: stillApplies ? 1 : 0,
        retrying: 0,
      });
      if (stillApplies) {
        expect(mockRevokeAttestation).toHaveBeenCalledExactlyOnceWith(
          scope.walletAddress,
          8n
        );
      } else {
        expect(mockRevokeAttestation).not.toHaveBeenCalled();
        expect(mockWriteMirrorRevocation).not.toHaveBeenCalled();
      }
      await expect(getIssuance()).resolves.toMatchObject({
        issuedVerificationId: provenVerification,
        status: stillApplies ? "revoked" : "confirmed",
        reconciliationReason: null,
      });
      await expect(hasPendingWalletRevocation(scope)).resolves.toBe(false);
    }
  );

  it("schedules and delivers a Base mirror revocation write for identity revocation", async () => {
    const { attestationId, userId } = await seedConfirmedAttestation();

    await db
      .update(blockchainAttestations)
      .set({ txHash, issuedCommitment: "legacy", chainAttestationId: "1" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );

    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      attestationId: 1n,
      proofSetHash: "legacy",
    });
    mockWriteMirrorRevocation.mockResolvedValueOnce({ status: "deferred" });
    await expect(
      deliverPendingValidityDeliveries({
        eventId: result.eventId as string,
      })
    ).resolves.toMatchObject({ retrying: 1 });
    const [mirror] = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.target, "mirror_revocation_write"))
      .all();
    expect(mirror).toMatchObject({ status: "retrying", attemptCount: 0 });
    await db
      .update(identityValidityDeliveries)
      .set({ availableAt: "2020-01-01T00:00:00.000Z" })
      .where(eq(identityValidityDeliveries.target, "mirror_revocation_write"))
      .run();
    await expect(
      deliverPendingValidityDeliveries({
        eventId: result.eventId as string,
      })
    ).resolves.toMatchObject({ delivered: 1 });
    expect(mockWriteMirrorRevocation).toHaveBeenCalledWith(attestationId);
  });
});
