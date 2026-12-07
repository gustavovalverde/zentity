import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it } from "vitest";

import { computeProofSetHash } from "@/lib/blockchain/attestation/proof-set-hash";
import { db } from "@/lib/db/connection";
import {
  expireAttestationPermits,
  getAttestationEvidenceByUserAndVerification,
  getBlockchainAttestationByUserAndNetwork,
  getCurrentBlockchainAttestations,
  getOpenAttestationPermit,
  hasConfirmedBlockchainAttestation,
  recordAttestationIssuance,
  recordAttestationSubmissionHint,
  upsertAttestationEvidence,
} from "@/lib/db/queries/attestation";
import {
  createVerification,
  deleteIdentityData,
  reconcileIdentityBundle,
} from "@/lib/db/queries/identity";
import { users, walletAddresses } from "@/lib/db/schema/auth";
import { blockchainAttestations } from "@/lib/db/schema/identity";
import { usedIntentJtis } from "@/lib/db/schema/privacy";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

const ISO_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const REGISTRY = "0x0000000000000000000000000000000000000001";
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

  it("deletes used intent IDs with their account", async () => {
    const userId = await createTestUser();
    await db
      .insert(usedIntentJtis)
      .values({ jti: "deleted-user", userId, expiresAt: Date.now() + 1000 })
      .run();
    await db.delete(users).where(eq(users.id, userId)).run();
    await expect(
      db
        .select()
        .from(usedIntentJtis)
        .where(eq(usedIntentJtis.userId, userId))
        .get()
    ).resolves.toBeUndefined();
  });

  it("creates and updates blockchain attestation lifecycle", async () => {
    const userId = await createTestUser();
    const attestation = await insertPendingPermit(userId, "0xabc");

    expect(attestation.status).toBe("pending");

    await recordAttestationSubmissionHint(attestation.id, "0xtx");
    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({
      status: "pending",
      submissionHash: "0xtx",
      txHash: null,
    });

    const replacement = await insertPendingPermit(userId, "0xdef");
    await db
      .update(blockchainAttestations)
      .set({
        status: "confirmed",
        permitHash: "0xfingerprint",
        registryAddress: REGISTRY,
        issuedCommitment: "0xcommitment",
        issuedVerificationId: crypto.randomUUID(),
        permitDeadline: 1_800_000_000,
        confirmingBlockHash: "0xblock",
        consentReceipt: "0xconsent",
        consentScope: "0x0c",
        permitNonce: "0",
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

    await deleteIdentityData(userId);
    await expect(
      getCurrentBlockchainAttestations(userId)
    ).resolves.toHaveLength(0);
  });

  it("expires an issued permit only after the canonical timestamp crosses its deadline", async () => {
    const userId = await createTestUser();
    const issuance = await insertPendingPermit(userId, "0xabc");
    const scope = {
      chainId: 11_155_111,
      networkId: "sepolia",
      registryAddress: "0xregistry",
    };
    await db
      .update(blockchainAttestations)
      .set({ registryAddress: scope.registryAddress, permitDeadline: 12 })
      .where(eq(blockchainAttestations.id, issuance.id))
      .run();
    await expireAttestationPermits(scope, 12n, db);
    await expect(getOpenAttestationPermit(userId)).resolves.toMatchObject({
      status: "pending",
    });
    await expireAttestationPermits(scope, 13n, db);
    await expect(getOpenAttestationPermit(userId)).resolves.toBeNull();
    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({ status: "expired", txHash: null });
  });

  it("selects the confirmed issuance over a newer open permit", async () => {
    const userId = await createTestUser();
    const sepolia = {
      userId,
      walletAddress: "0xabc",
      networkId: "sepolia",
      chainId: 11_155_111,
      permitNonce: "3",
      registryAddress: REGISTRY,
      issuedCommitment: "0xcommitment",
      issuedVerificationId: crypto.randomUUID(),
      permitDeadline: 1_800_000_000,
    };
    const [confirmed, submitted] = await db
      .insert(blockchainAttestations)
      .values([
        {
          ...sepolia,
          status: "confirmed",
          permitHash: "0xfingerprint",
          blockNumber: 123,
          confirmingBlockHash: "0xblock",
          consentReceipt: "0xconsent",
          consentScope: "0x0c",
          chainAttestationId: "19",
          txHash: "0xconfirmed",
        },
        { ...sepolia, status: "pending", submissionHash: "0xtx" },
        { ...sepolia, status: "expired" },
        { ...sepolia, networkId: "hardhat", chainId: 31_337 },
      ])
      .returning();

    await expect(
      getBlockchainAttestationByUserAndNetwork(userId, "sepolia")
    ).resolves.toMatchObject({ id: confirmed?.id });
    await expect(
      getOpenAttestationPermit(userId, sepolia)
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
    const permit = {
      id: crypto.randomUUID(),
      userId,
      networkId: "sepolia",
      walletAddress,
      chainId: 11_155_111,
      verificationId,
      registryAddress: "0x0000000000000000000000000000000000000001",
      commitment: "issued",
      nonce: 0n,
      permitHash: "0xsignature",
      deadline: 1_800_000_000,
      consentReceipt: "0xconsent",
      consentScope: "0x0c",
    };
    await expect(recordAttestationIssuance(permit)).resolves.toBe(true);
    await expect(
      recordAttestationIssuance({ ...permit, id: crypto.randomUUID() })
    ).resolves.toBe(false);
    await expect(
      recordAttestationIssuance({
        ...permit,
        id: crypto.randomUUID(),
        registryAddress: "0x0000000000000000000000000000000000000002",
        permitHash: "0xother-permit",
      })
    ).resolves.toBe(true);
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

    await recordAttestationSubmissionHint(attestation.id, "0xtx");

    const row = await getBlockchainAttestationByUserAndNetwork(
      userId,
      "sepolia"
    );
    expect(row?.updatedAt).toMatch(ISO_TIMESTAMP);
    expect(row?.updatedAt).not.toBe(BACKDATED);
  });
});
