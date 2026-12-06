import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
} from "../schema/identity";

import { and, desc, eq, sql } from "drizzle-orm";

import { currentVerificationStatus } from "@/lib/identity/validity/freshness-deadline";
import {
  COMPLIANCE_ONCHAIN_TIERS,
  complianceOnchainTier,
  deriveComplianceFromChecks,
} from "@/lib/identity/verification/compliance";

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow } from "../schema/auth";
import {
  attestationEvidence,
  blockchainAttestations,
  identityBundles,
  identityVerifications,
} from "../schema/identity";
import { verificationChecks } from "../schema/privacy";

export async function upsertAttestationEvidence(
  args: {
    consentReceipt?: string | undefined;
    consentScope?: string | undefined;
    policyHash: string | null;
    policyVersion: string | null;
    proofSetHash: string | null | undefined;
    userId: string;
    verificationId: string;
  },
  executor: DbExecutor = db
): Promise<void> {
  const now = new Date().toISOString();
  const consentedAt = args.consentReceipt || args.consentScope ? now : null;

  await executor
    .insert(attestationEvidence)
    .values({
      id: args.verificationId,
      userId: args.userId,
      verificationId: args.verificationId,
      policyVersion: args.policyVersion,
      policyHash: args.policyHash,
      proofSetHash: args.proofSetHash ?? null,
      consentReceipt: args.consentReceipt ?? null,
      consentScope: args.consentScope ?? null,
      consentedAt,
    })
    .onConflictDoUpdate({
      target: [attestationEvidence.userId, attestationEvidence.verificationId],
      set: {
        policyVersion: args.policyVersion,
        policyHash: args.policyHash,
        proofSetHash: args.proofSetHash,
        ...(args.consentReceipt
          ? { consentReceipt: args.consentReceipt, consentedAt: now }
          : {}),
        ...(args.consentScope
          ? { consentScope: args.consentScope, consentedAt: now }
          : {}),
      },
    })
    .run();
}

export async function getAttestationEvidenceByUserAndVerification(
  userId: string,
  verificationId: string
): Promise<AttestationEvidenceRecord | null> {
  const row = await db
    .select()
    .from(attestationEvidence)
    .where(
      and(
        eq(attestationEvidence.userId, userId),
        eq(attestationEvidence.verificationId, verificationId)
      )
    )
    .limit(1)
    .get();

  return row ?? null;
}

export async function createBlockchainAttestation(data: {
  userId: string;
  walletAddress: string;
  networkId: string;
  chainId: number;
}): Promise<BlockchainAttestation> {
  const row = await db
    .insert(blockchainAttestations)
    .values({
      userId: data.userId,
      walletAddress: data.walletAddress,
      networkId: data.networkId,
      chainId: data.chainId,
      status: "pending",
    })
    .returning()
    .get();
  if (!row) {
    throw new Error("Failed to create blockchain attestation");
  }
  return row;
}

export async function getBlockchainAttestationById(
  id: string
): Promise<BlockchainAttestation | null> {
  const row = await db
    .select()
    .from(blockchainAttestations)
    .where(eq(blockchainAttestations.id, id))
    .limit(1)
    .get();

  return row ?? null;
}

export async function getCurrentMirrorComplianceLevel(
  userId: string
): Promise<number> {
  const rows = await db
    .select({
      method: identityVerifications.method,
      checkType: verificationChecks.checkType,
      passed: verificationChecks.passed,
      validityStatus: identityBundles.validityStatus,
      verificationExpiresAt: identityBundles.verificationExpiresAt,
      verifiedAt: identityVerifications.verifiedAt,
      lastVerifiedAt: identityBundles.lastVerifiedAt,
    })
    .from(identityBundles)
    .leftJoin(
      identityVerifications,
      eq(identityVerifications.id, identityBundles.effectiveVerificationId)
    )
    .leftJoin(
      verificationChecks,
      eq(
        verificationChecks.verificationId,
        identityBundles.effectiveVerificationId
      )
    )
    .where(eq(identityBundles.userId, userId))
    .all();

  const [snapshot] = rows;
  if (!snapshot?.method || currentVerificationStatus(snapshot) !== "verified") {
    return COMPLIANCE_ONCHAIN_TIERS.none;
  }
  const checks = rows.flatMap(({ checkType, passed }) =>
    checkType === null ? [] : [{ checkType, passed: Boolean(passed) }]
  );
  return complianceOnchainTier(
    deriveComplianceFromChecks(checks, snapshot.method, null, false)
  );
}

export async function getBlockchainAttestationByUserAndNetwork(
  userId: string,
  networkId: string
): Promise<BlockchainAttestation | null> {
  const row = await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, userId),
        eq(blockchainAttestations.networkId, networkId)
      )
    )
    .limit(1)
    .get();

  return row ?? null;
}

export async function getBlockchainAttestationsByUserId(
  userId: string
): Promise<BlockchainAttestation[]> {
  return await db
    .select()
    .from(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .orderBy(desc(blockchainAttestations.createdAt))
    .all();
}

export async function updateBlockchainAttestationSubmitted(
  id: string,
  txHash: string
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "submitted",
      txHash,
    })
    .where(eq(blockchainAttestations.id, id))
    .run();
}

export async function updateBlockchainAttestationConfirmed(
  id: string,
  blockNumber: number | null
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "confirmed",
      blockNumber,
      confirmedAt: isoTimestampNow,
    })
    .where(eq(blockchainAttestations.id, id))
    .run();
}

export async function updateBlockchainAttestationRevoked(
  id: string,
  revokedAt: string,
  blockNumber?: number | null
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "revoked",
      revokedAt,
      ...(blockNumber === undefined ? {} : { blockNumber }),
      updatedAt: revokedAt,
    })
    .where(eq(blockchainAttestations.id, id))
    .run();
}

export async function updateBlockchainAttestationFailed(
  id: string,
  errorMessage: string
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "failed",
      errorMessage,
      retryCount: sql`${blockchainAttestations.retryCount} + 1`,
    })
    .where(eq(blockchainAttestations.id, id))
    .run();
}

export async function resetBlockchainAttestation(id: string): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "pending",
      txHash: null,
      blockNumber: null,
      confirmedAt: null,
      revokedAt: null,
      errorMessage: null,
    })
    .where(eq(blockchainAttestations.id, id))
    .run();
}

export async function updateBlockchainAttestationWallet(
  id: string,
  walletAddress: string,
  chainId: number
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      walletAddress,
      chainId,
    })
    .where(eq(blockchainAttestations.id, id))
    .run();
}

export async function deleteBlockchainAttestationsByUserId(
  userId: string
): Promise<void> {
  await db
    .delete(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .run();
}
