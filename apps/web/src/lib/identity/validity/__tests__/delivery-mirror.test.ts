import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import { eq, sql } from "drizzle-orm";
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
import { getCurrentMirrorComplianceLevel } from "@/lib/db/queries/attestation";
import {
  createVerification,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import { walletAddresses } from "@/lib/db/schema/auth";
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
        chainAttestationId: "1",
        txHash,
        issuedCommitment: commitment,
        issuedVerificationId: verificationId,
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

  it.each(["saved", "missing", "replacement"] as const)(
    "confirms a held receipt through the operator and schedules the mirror (saved hash: %s)",
    async (source) => {
      const savedHash = source !== "missing";
      const reservedHash = source === "replacement" ? revocationTxHash : txHash;
      const { userId, verificationId, attestationId } =
        await seedConfirmedAttestation();
      await db
        .insert(walletAddresses)
        .values({ userId, address: walletAddress, chainId: 11_155_111 })
        .run();
      await db
        .update(blockchainAttestations)
        .set({
          status: savedHash ? "submitted" : "pending",
          txHash: savedHash ? reservedHash : null,
          transactionSender: source === "replacement" ? walletAddress : null,
          transactionNonce: source === "replacement" ? 0 : null,
          chainAttestationId: null,
          reconciliationReason: "receipt_unmatched",
        })
        .where(eq(blockchainAttestations.id, attestationId))
        .run();
      mockCheckTransaction.mockResolvedValue({
        confirmed: true,
        failed: false,
        attestationId: 7n,
        blockNumber: 54,
      });
      mockValidateAttestationTransaction.mockResolvedValue({
        verdict: "valid",
        commitment,
        transaction: { from: walletAddress, nonce: 0 },
      });
      const { operator, operatorId } = await createOperator();
      const evidence = {
        kind: "receipt" as const,
        issuanceId: attestationId,
        verificationId,
        evidenceReference: "case-mirror",
        txHash,
        registryEntry: { commitment, chainAttestationId: "7" },
      };

      await expect(
        operator.resolveAttestationReconciliation({
          ...evidence,
          registryEntry: {
            ...evidence.registryEntry,
            chainAttestationId: "12",
          },
        })
      ).rejects.toMatchObject({ code: "CONFLICT" });
      await expect(loadResolutions(attestationId)).resolves.toEqual([]);
      await expect(
        operator.resolveAttestationReconciliation(evidence)
      ).resolves.toEqual({ status: "confirmed" });
      await expect(
        operator.resolveAttestationReconciliation(evidence)
      ).resolves.toEqual({ status: "confirmed" });
      await expect(loadResolutions(attestationId)).resolves.toEqual([
        expect.objectContaining({
          kind: "receipt",
          actorId: operatorId,
          txHash,
          chainAttestationId: "7",
        }),
        ...(source === "replacement"
          ? [
              expect.objectContaining({
                kind: "transaction_replacement",
                replacedTxHash: revocationTxHash,
                txHash,
              }),
            ]
          : []),
      ]);
      await expect(
        db.select().from(identityValidityDeliveries).all()
      ).resolves.toContainEqual(
        expect.objectContaining({
          target: "mirror_compliance_write",
          targetKey: attestationId,
        })
      );
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, attestationId))
          .get()
      ).resolves.toMatchObject({
        txHash,
        chainAttestationId: "7",
        status: "confirmed",
        reconciliationReason: null,
      });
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
        chainAttestationId: null,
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

  it.each([{ activeId: 7n }, { activeId: 8n }])(
    "pins a mined submission before refresh (active registry ID: $activeId)",
    async ({ activeId }) => {
      const { userId, attestationId, verificationId } =
        await seedConfirmedAttestation();
      const commitment = `0x${"c".repeat(64)}`;
      await db
        .update(blockchainAttestations)
        .set({
          status: "submitted",
          txHash,
          chainAttestationId: null,
          issuedCommitment: commitment,
          issuedVerificationId: verificationId,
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

  it("resumes the held revocation when its issuing registry is restored", async () => {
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
    mockNetwork.contracts.identityRegistry = registryAddress;
    mockRegistryStatus.mockResolvedValue({
      isAttested: true,
      attestationId: 7n,
      proofSetHash: "original",
    });
    await db
      .update(identityValidityDeliveries)
      .set({ availableAt: "2020-01-01T00:00:00.000Z" })
      .where(eq(identityValidityDeliveries.eventId, eventId ?? ""))
      .run();
    await expect(
      deliverPendingValidityDeliveries({
        eventId: eventId ?? "",
        targets: ["blockchain_attestation_revocation"],
      })
    ).resolves.toMatchObject({ delivered: 1 });
    expect(mockRevokeAttestation).toHaveBeenCalledExactlyOnceWith(
      walletAddress,
      7n
    );
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({ status: "revoked", reconciliationReason: null });
  });

  it("persists fanout progress and schedules each issuance once across batches", async () => {
    const { userId, verificationId } = await seedConfirmedAttestation();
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
            issuedVerificationId: verificationId,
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
      issuedVerificationId: verificationId,
      issuedCommitment: "live-permit",
      status: "pending" as const,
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
      reconciliationReason: "receipt_unmatched",
      chainAttestationId: null,
      txHash: null,
    });
    expect(mockRevokeAttestation).not.toHaveBeenCalled();
  });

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
