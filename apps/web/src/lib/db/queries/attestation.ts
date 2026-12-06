import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
} from "../schema/identity";

import { and, desc, eq, exists, ne, sql } from "drizzle-orm";
import { getAddress } from "viem";

import {
  COMPLIANCE_ONCHAIN_TIERS,
  type ComplianceChecks,
  EMPTY_CHECKS,
} from "@/lib/identity/verification/compliance";

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow, walletAddresses } from "../schema/auth";
import {
  attestationEvidence,
  blockchainAttestations,
  identityBundles,
  identityVerifications,
} from "../schema/identity";
import { verificationChecks } from "../schema/privacy";

const CHECK_TYPE_TO_COMPLIANCE_KEY = {
  document: "documentVerified",
  age: "ageVerified",
  liveness: "livenessVerified",
  face_match: "faceMatchVerified",
  nationality: "nationalityVerified",
  identity_binding: "identityBound",
  sybil_resistant: "sybilResistant",
} as const;

export async function upsertAttestationEvidence(
  args: {
    consentReceipt?: string | undefined;
    consentScope?: string | undefined;
    policyHash?: string | null;
    policyVersion?: string | null;
    proofSetHash?: string | null | undefined;
    userId: string;
    verificationId: string;
  },
  executor: DbExecutor = db
): Promise<void> {
  const now = new Date().toISOString();
  const consentedAt = args.consentReceipt || args.consentScope ? now : null;
  const policy =
    typeof args.policyVersion === "string" &&
    typeof args.policyHash === "string"
      ? { policyVersion: args.policyVersion, policyHash: args.policyHash }
      : {};

  const target = [
    attestationEvidence.userId,
    attestationEvidence.verificationId,
  ];
  const insert = executor.insert(attestationEvidence).values({
    id: args.verificationId,
    userId: args.userId,
    verificationId: args.verificationId,
    ...policy,
    proofSetHash: args.proofSetHash ?? null,
    consentReceipt: args.consentReceipt ?? null,
    consentScope: args.consentScope ?? null,
    consentedAt,
  });
  const updates = {
    ...policy,
    ...(typeof args.proofSetHash === "string" && {
      proofSetHash: args.proofSetHash,
    }),
    ...(args.consentReceipt
      ? { consentReceipt: args.consentReceipt, consentedAt: now }
      : {}),
    ...(args.consentScope
      ? { consentScope: args.consentScope, consentedAt: now }
      : {}),
  };
  if (Object.keys(updates).length === 0) {
    await insert.onConflictDoNothing({ target }).run();
    return;
  }
  await insert.onConflictDoUpdate({ target, set: updates }).run();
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

  if (rows[0]?.validityStatus !== "verified") {
    return COMPLIANCE_ONCHAIN_TIERS.none;
  }

  const method = rows[0]?.method;
  if (!method) {
    return COMPLIANCE_ONCHAIN_TIERS.none;
  }

  const checks: ComplianceChecks = { ...EMPTY_CHECKS };
  for (const row of rows) {
    if (!row.checkType) {
      continue;
    }
    const key =
      CHECK_TYPE_TO_COMPLIANCE_KEY[
        row.checkType as keyof typeof CHECK_TYPE_TO_COMPLIANCE_KEY
      ];
    if (key) {
      checks[key] = Boolean(row.passed);
    }
  }

  if (method === "nfc_chip" && checks.documentVerified) {
    return COMPLIANCE_ONCHAIN_TIERS.cryptographic_chip;
  }
  if (method === "ocr") {
    const corePassed =
      checks.documentVerified &&
      checks.livenessVerified &&
      checks.faceMatchVerified &&
      checks.ageVerified;
    if (corePassed) {
      return COMPLIANCE_ONCHAIN_TIERS.documentary_full;
    }
    if (checks.documentVerified) {
      return COMPLIANCE_ONCHAIN_TIERS.documentary;
    }
  }
  return COMPLIANCE_ONCHAIN_TIERS.none;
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

export async function confirmIssuedAttestation(input: {
  attestation: Pick<BlockchainAttestation, "id" | "userId" | "walletAddress">;
  commitment: string | undefined;
  blockNumber: number | null;
  txHash?: string;
}): Promise<boolean> {
  if (!input.commitment) {
    return false;
  }
  const { attestation, txHash } = input;
  const linkedWallet = db
    .select({ id: walletAddresses.id })
    .from(walletAddresses)
    .where(
      and(
        eq(walletAddresses.userId, attestation.userId),
        eq(walletAddresses.address, getAddress(attestation.walletAddress))
      )
    );
  const confirmed = await db
    .update(blockchainAttestations)
    .set({
      status: "confirmed",
      blockNumber: input.blockNumber,
      confirmedAt: isoTimestampNow,
    })
    .where(
      and(
        eq(blockchainAttestations.id, attestation.id),
        eq(blockchainAttestations.userId, attestation.userId),
        eq(blockchainAttestations.walletAddress, attestation.walletAddress),
        eq(blockchainAttestations.issuedCommitment, input.commitment),
        txHash
          ? and(
              eq(blockchainAttestations.txHash, txHash),
              eq(blockchainAttestations.status, "submitted")
            )
          : undefined,
        exists(linkedWallet)
      )
    )
    .returning({ id: blockchainAttestations.id })
    .get();
  return Boolean(confirmed);
}

export async function recordAttestationIssuance(input: {
  id: string;
  walletAddress: string;
  chainId: number;
  verificationId: string;
  commitment: string;
}): Promise<boolean> {
  const row = await db
    .update(blockchainAttestations)
    .set({
      walletAddress: input.walletAddress,
      chainId: input.chainId,
      issuedCommitment: input.commitment,
      issuedVerificationId: input.verificationId,
      status: "pending",
      submittedAt: null,
      txHash: null,
      blockNumber: null,
      confirmedAt: null,
      revokedAt: null,
      errorMessage: null,
    })
    .where(
      and(
        eq(blockchainAttestations.id, input.id),
        ne(blockchainAttestations.status, "submitted")
      )
    )
    .returning({ id: blockchainAttestations.id })
    .get();
  return Boolean(row);
}

export async function updateBlockchainAttestationSubmitted(
  id: string,
  txHash: string
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "submitted",
      submittedAt: isoTimestampNow,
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
  txHash: string,
  errorMessage: string
): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "failed",
      errorMessage,
      retryCount: sql`${blockchainAttestations.retryCount} + 1`,
    })
    .where(
      and(
        eq(blockchainAttestations.id, id),
        eq(blockchainAttestations.status, "submitted"),
        eq(blockchainAttestations.txHash, txHash)
      )
    )
    .run();
}

export async function resetBlockchainAttestation(id: string): Promise<void> {
  await db
    .update(blockchainAttestations)
    .set({
      status: "pending",
      submittedAt: null,
      issuedCommitment: null,
      issuedVerificationId: null,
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
