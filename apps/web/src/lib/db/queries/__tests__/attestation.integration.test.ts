import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it } from "vitest";

import { computeProofSetHash } from "@/lib/blockchain/attestation/proof-set-hash";
import { db } from "@/lib/db/connection";
import {
  deleteBlockchainAttestationsByUserId,
  getAttestationEvidenceByUserAndVerification,
  getBlockchainAttestationByUserAndNetwork,
  getCurrentBlockchainAttestations,
  getSubmittedBlockchainAttestation,
  hasConfirmedBlockchainAttestation,
  recordAttestationIssuance,
  updateBlockchainAttestationFailed,
  updateBlockchainAttestationSubmitted,
  upsertAttestationEvidence,
} from "@/lib/db/queries/attestation";
import {
  createVerification,
  reconcileIdentityBundle,
} from "@/lib/db/queries/identity";
import { walletAddresses } from "@/lib/db/schema/auth";
import { blockchainAttestations } from "@/lib/db/schema/identity";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

const ISO_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const BACKDATED = "2000-01-01T00:00:00.000Z";

function insertPendingPermit(userId: string, walletAddress: string) {
  return db
    .insert(blockchainAttestations)
    .values({
      userId,
      walletAddress,
      networkId: "sepolia",
      chainId: 11_155_111,
    })
    .returning()
    .get();
}

describe("attestation queries", () => {
  beforeEach(async () => {
    await resetDatabase();
  });

  it("creates and updates blockchain attestation lifecycle", async () => {
    const userId = await createTestUser();
    const attestation = await insertPendingPermit(userId, "0xabc");

    expect(attestation.status).toBe("pending");

    await updateBlockchainAttestationSubmitted(attestation.id, "0xtx");
    let row = await getBlockchainAttestationByUserAndNetwork(userId, "sepolia");
    expect(row?.status).toBe("submitted");
    expect(row?.txHash).toBe("0xtx");

    await updateBlockchainAttestationFailed(attestation.id, "0xtx", "boom");
    await updateBlockchainAttestationFailed(
      attestation.id,
      "0xtx",
      "duplicate refresh"
    );
    row = await getBlockchainAttestationByUserAndNetwork(userId, "sepolia");
    expect(row?.status).toBe("failed");
    expect(row?.errorMessage).toBe("boom");
    expect(row?.retryCount).toBe(1);

    const replacement = await insertPendingPermit(userId, "0xdef");
    await db
      .update(blockchainAttestations)
      .set({
        status: "confirmed",
        txHash: "0xtx2",
        chainAttestationId: "1",
        blockNumber: 123,
      })
      .where(eq(blockchainAttestations.id, replacement.id))
      .run();
    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({
      id: replacement.id,
      status: "confirmed",
      walletAddress: "0xdef",
      blockNumber: 123,
    });
    await expect(
      getCurrentBlockchainAttestations(userId)
    ).resolves.toMatchObject([{ id: replacement.id }]);

    await deleteBlockchainAttestationsByUserId(userId);
    await expect(
      getCurrentBlockchainAttestations(userId)
    ).resolves.toHaveLength(0);
  });

  it("preserves the reserved hash and records the sender and nonce on retry", async () => {
    const userId = await createTestUser();
    const issuance = await insertPendingPermit(userId, "0xabc");
    const firstHash = `0x${"a".repeat(64)}`;
    const secondHash = `0x${"b".repeat(64)}`;
    await expect(
      db
        .update(blockchainAttestations)
        .set({ txHash: firstHash })
        .where(eq(blockchainAttestations.id, issuance.id))
        .run()
    ).rejects.toThrow();
    await expect(
      updateBlockchainAttestationSubmitted(issuance.id, firstHash)
    ).resolves.toBe(true);

    await expect(
      updateBlockchainAttestationSubmitted(issuance.id, secondHash)
    ).resolves.toBe(false);
    await expect(
      updateBlockchainAttestationSubmitted(issuance.id, firstHash, db, {
        from: "0xABC",
        nonce: 0,
      })
    ).resolves.toBe(true);
    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({
      txHash: firstHash,
      status: "submitted",
      transactionSender: "0xabc",
      transactionNonce: 0,
      chainAttestationId: null,
    });
  });

  it("selects the confirmed issuance over newer permits for the same nonce", async () => {
    const userId = await createTestUser();
    const sepolia = {
      userId,
      walletAddress: "0xabc",
      networkId: "sepolia",
      chainId: 11_155_111,
      permitNonce: "3",
    };
    const [confirmed, submitted] = await db
      .insert(blockchainAttestations)
      .values([
        {
          ...sepolia,
          status: "confirmed",
          chainAttestationId: "19",
          txHash: "0xconfirmed",
        },
        { ...sepolia, status: "submitted", txHash: "0xtx" },
        { ...sepolia, status: "pending" },
        { ...sepolia, status: "failed" },
        { ...sepolia, networkId: "hardhat", chainId: 31_337 },
      ])
      .returning();

    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({ id: confirmed?.id });
    await expect(
      getSubmittedBlockchainAttestation(userId, "sepolia")
    ).resolves.toMatchObject({ id: submitted?.id });
    await expect(hasConfirmedBlockchainAttestation(userId)).resolves.toBe(true);
    const current = await getCurrentBlockchainAttestations(userId);
    expect(current).toHaveLength(2);
    expect(current).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ networkId: "sepolia", id: confirmed?.id }),
        expect.objectContaining({ networkId: "hardhat", status: "pending" }),
      ])
    );
  });

  it("preserves evidence on consent-only and partial policy updates", async () => {
    const userId = await createTestUser();
    const subject = { userId, verificationId: crypto.randomUUID() };
    await upsertAttestationEvidence({
      ...subject,
      policyVersion: "v1",
      policyHash: "hash-1",
      proofSetHash: "proof-1",
    });
    await upsertAttestationEvidence({
      ...subject,
      consentReceipt: "0xreceipt",
      consentScope: "0x0c",
    });
    await upsertAttestationEvidence({
      ...subject,
      policyVersion: "v2",
      policyHash: null,
      proofSetHash: null,
    });
    await expect(
      getAttestationEvidenceByUserAndVerification(
        userId,
        subject.verificationId
      )
    ).resolves.toMatchObject({
      policyVersion: "v1",
      policyHash: "hash-1",
      proofSetHash: "proof-1",
      consentReceipt: "0xreceipt",
      consentScope: "0x0c",
    });
  });

  it("replaces both policy fields when supplied together", async () => {
    const userId = await createTestUser();
    const subject = { userId, verificationId: crypto.randomUUID() };
    await upsertAttestationEvidence({
      ...subject,
      policyVersion: "v1",
      policyHash: "hash-1",
      proofSetHash: "proof-1",
    });
    await upsertAttestationEvidence({
      ...subject,
      policyVersion: "v2",
      policyHash: "hash-2",
      proofSetHash: "proof-2",
    });
    await expect(
      getAttestationEvidenceByUserAndVerification(
        userId,
        subject.verificationId
      )
    ).resolves.toMatchObject({
      policyVersion: "v2",
      policyHash: "hash-2",
      proofSetHash: "proof-2",
    });
  });

  it("binds an on-chain proof-set commitment to the account and verification", async () => {
    const userId = await createTestUser();
    const anotherUserId = await createTestUser();
    const verificationId = crypto.randomUUID();
    const commitment = await computeProofSetHash(userId, verificationId);
    await expect(computeProofSetHash(userId, verificationId)).resolves.toBe(
      commitment
    );
    await expect(
      computeProofSetHash(anotherUserId, verificationId)
    ).resolves.not.toBe(commitment);
    await expect(
      computeProofSetHash(userId, crypto.randomUUID())
    ).resolves.not.toBe(commitment);
  });

  it("keeps the issued commitment separate from later verification proofs", async () => {
    const userId = await createTestUser();
    const verificationId = crypto.randomUUID();
    const walletAddress = "0x0000000000000000000000000000000000000001";
    await createVerification({
      id: verificationId,
      userId,
      method: "ocr",
      status: "verified",
      verifiedAt: new Date().toISOString(),
      dedupKey: crypto.randomUUID(),
    });
    await reconcileIdentityBundle(userId);
    await db
      .insert(walletAddresses)
      .values({ userId, address: walletAddress, chainId: 11_155_111 })
      .run();
    expect(
      await recordAttestationIssuance({
        id: crypto.randomUUID(),
        userId,
        networkId: "sepolia",
        walletAddress,
        chainId: 11_155_111,
        verificationId,
        registryAddress: "0x0000000000000000000000000000000000000001",
        commitment: "issued",
        nonce: 0n,
        deadline: 1_800_000_000,
      })
    ).toBe(true);
    await upsertAttestationEvidence({
      userId,
      verificationId,
      proofSetHash: "new-proofs",
    });
    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({
      issuedCommitment: "issued",
      issuedVerificationId: verificationId,
    });
  });

  it("refreshes updatedAt on updates that do not set it", async () => {
    const userId = await createTestUser();
    const attestation = await insertPendingPermit(userId, "0xabc");
    await db
      .update(blockchainAttestations)
      .set({ updatedAt: BACKDATED })
      .where(eq(blockchainAttestations.id, attestation.id))
      .run();

    await updateBlockchainAttestationSubmitted(attestation.id, "0xtx");

    const row = await getBlockchainAttestationByUserAndNetwork(
      userId,
      "sepolia"
    );
    expect(row?.updatedAt).toMatch(ISO_TIMESTAMP);
    expect(row?.updatedAt).not.toBe(BACKDATED);
  });
});
