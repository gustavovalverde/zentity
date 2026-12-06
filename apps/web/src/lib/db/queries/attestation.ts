import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
} from "../schema/identity";

import { and, desc, eq, exists, inArray, isNull, sql } from "drizzle-orm";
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

const attestationOrder = [
  sql`CASE ${blockchainAttestations.status}
    WHEN 'confirmed' THEN 0
    WHEN 'submitted' THEN 1
    ELSE 2 END`,
  sql`CASE WHEN ${blockchainAttestations.status} = 'confirmed'
    THEN length(${blockchainAttestations.chainAttestationId}) END DESC`,
  sql`CASE WHEN ${blockchainAttestations.status} = 'confirmed'
    THEN ${blockchainAttestations.chainAttestationId} END DESC`,
  desc(blockchainAttestations.createdAt),
  sql`${blockchainAttestations}.rowid DESC`,
];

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
    .orderBy(...attestationOrder)
    .limit(1)
    .get();

  return row ?? null;
}

export async function getCurrentBlockchainAttestations(
  userId: string
): Promise<BlockchainAttestation[]> {
  const candidates = db
    .select({
      id: blockchainAttestations.id,
      rank: sql`row_number() over (
        partition by ${blockchainAttestations.networkId}
        order by ${sql.join(attestationOrder, sql`, `)}
      )`.as("issuance_rank"),
    })
    .from(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .as("candidates");

  return await db
    .select()
    .from(blockchainAttestations)
    .where(
      inArray(
        blockchainAttestations.id,
        db
          .select({ id: candidates.id })
          .from(candidates)
          .where(eq(candidates.rank, 1))
      )
    )
    .orderBy(desc(blockchainAttestations.createdAt))
    .all();
}

export async function hasConfirmedBlockchainAttestation(
  userId: string
): Promise<boolean> {
  const confirmed = db
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, userId),
        eq(blockchainAttestations.status, "confirmed")
      )
    );
  const row = await db.get<{ found: number }>(
    sql`select ${exists(confirmed)} as found`
  );
  return row?.found === 1;
}

export async function getSubmittedBlockchainAttestation(
  userId: string,
  networkId: string,
  walletAddress?: string
): Promise<BlockchainAttestation | null> {
  const row = await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, userId),
        eq(blockchainAttestations.networkId, networkId),
        eq(blockchainAttestations.status, "submitted"),
        walletAddress
          ? sql`lower(${blockchainAttestations.walletAddress}) = ${walletAddress.toLowerCase()}`
          : undefined
      )
    )
    .orderBy(
      desc(blockchainAttestations.submittedAt),
      sql`${blockchainAttestations}.rowid DESC`
    )
    .limit(1)
    .get();
  return row ?? null;
}

export async function getRegistryIssuance(
  input: {
    networkId: string;
    walletAddress: string;
    commitment: string;
    chainAttestationId: string;
  },
  executor: DbExecutor = db
): Promise<BlockchainAttestation | null> {
  const row = await executor
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.networkId, input.networkId),
        sql`lower(${blockchainAttestations.walletAddress}) = ${input.walletAddress.toLowerCase()}`,
        eq(blockchainAttestations.issuedCommitment, input.commitment),
        sql`(${blockchainAttestations.chainAttestationId} IS NULL OR ${blockchainAttestations.chainAttestationId} = ${input.chainAttestationId})`
      )
    )
    .get();
  return row ?? null;
}

export function adoptLegacyRegistryIssuance(
  attestation: BlockchainAttestation,
  registry: { commitment: string; chainAttestationId: string }
): Promise<BlockchainAttestation | null> {
  return db.transaction(async (tx) => {
    const claimed = await getRegistryIssuance(
      {
        ...registry,
        networkId: attestation.networkId,
        walletAddress: attestation.walletAddress,
      },
      tx
    );
    if (claimed) {
      return claimed.id === attestation.id ? claimed : null;
    }

    const adopted = await tx
      .update(blockchainAttestations)
      .set({
        issuedCommitment: registry.commitment,
        chainAttestationId: registry.chainAttestationId,
      })
      .where(
        and(
          eq(blockchainAttestations.id, attestation.id),
          eq(blockchainAttestations.status, "revocation_pending"),
          isNull(blockchainAttestations.issuedCommitment)
        )
      )
      .returning()
      .get();
    return adopted ?? null;
  });
}

export async function hasPendingWalletRevocation(
  networkId: string,
  address: string,
  executor: DbExecutor = db
): Promise<boolean> {
  const row = await executor
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.networkId, networkId),
        sql`lower(${blockchainAttestations.walletAddress}) = ${address.toLowerCase()}`,
        eq(blockchainAttestations.status, "revocation_pending")
      )
    )
    .get();
  return Boolean(row);
}

export function recordAttestationIssuance(input: {
  id: string;
  userId: string;
  networkId: string;
  walletAddress: string;
  chainId: number;
  verificationId: string;
  commitment: string;
  nonce: bigint;
  deadline: number;
}): Promise<boolean> {
  const wallet = getAddress(input.walletAddress);
  return db.transaction(async (tx) => {
    const valid = await tx
      .select({ userId: identityBundles.userId })
      .from(identityBundles)
      .innerJoin(
        walletAddresses,
        and(
          eq(walletAddresses.userId, identityBundles.userId),
          eq(walletAddresses.address, wallet)
        )
      )
      .where(
        and(
          eq(identityBundles.userId, input.userId),
          eq(identityBundles.effectiveVerificationId, input.verificationId),
          eq(identityBundles.validityStatus, "verified")
        )
      )
      .get();
    if (
      !valid ||
      (await hasPendingWalletRevocation(input.networkId, wallet, tx))
    ) {
      return false;
    }
    await tx
      .insert(blockchainAttestations)
      .values({
        id: input.id,
        userId: input.userId,
        networkId: input.networkId,
        walletAddress: wallet,
        chainId: input.chainId,
        issuedVerificationId: input.verificationId,
        issuedCommitment: input.commitment,
        permitNonce: input.nonce.toString(),
        permitDeadline: input.deadline,
      })
      .run();
    return true;
  });
}

export async function updateBlockchainAttestationSubmitted(
  id: string,
  txHash: string,
  executor: DbExecutor = db
): Promise<boolean> {
  const row = await executor
    .update(blockchainAttestations)
    .set({
      status: "submitted",
      submittedAt: isoTimestampNow,
      txHash,
    })
    .where(
      and(
        eq(blockchainAttestations.id, id),
        eq(blockchainAttestations.status, "pending")
      )
    )
    .returning({ id: blockchainAttestations.id })
    .get();
  return Boolean(row);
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

export async function deleteBlockchainAttestationsByUserId(
  userId: string
): Promise<void> {
  await db
    .delete(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .run();
}
