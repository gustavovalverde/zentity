import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
} from "../schema/identity";

import {
  and,
  asc,
  desc,
  eq,
  exists,
  gt,
  inArray,
  isNotNull,
  isNull,
  or,
  sql,
} from "drizzle-orm";
import { getAddress } from "viem";

import {
  COMPLIANCE_ONCHAIN_TIERS,
  type ComplianceChecks,
  EMPTY_CHECKS,
} from "@/lib/identity/verification/compliance";
import { logger } from "@/lib/logging/logger";

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow, walletAddresses } from "../schema/auth";
import {
  attestationDisplayOrder,
  attestationEvidence,
  blockchainAttestations,
  identityBundles,
  identityValidityDeliveries,
  identityValidityEvents,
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
  ...attestationDisplayOrder(
    blockchainAttestations.status,
    blockchainAttestations.chainAttestationId
  ),
  desc(blockchainAttestations.createdAt),
  desc(blockchainAttestations.id),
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
  userId: string,
  networkIds?: string[]
): Promise<BlockchainAttestation[]> {
  const ids =
    networkIds ??
    (
      await db
        .selectDistinct({ id: blockchainAttestations.networkId })
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.userId, userId))
        .all()
    ).map(({ id }) => id);

  const rows = await Promise.all(
    ids.map((networkId) =>
      getBlockchainAttestationByUserAndNetwork(userId, networkId)
    )
  );
  return rows
    .filter((row) => row !== null)
    .sort((left, right) => right.createdAt.localeCompare(left.createdAt));
}

export async function listSubmittedBlockchainAttestations(
  userId: string,
  networkId: string,
  afterId?: string
): Promise<BlockchainAttestation[]> {
  return await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, userId),
        eq(blockchainAttestations.networkId, networkId),
        eq(blockchainAttestations.status, "submitted"),
        afterId ? gt(blockchainAttestations.id, afterId) : undefined
      )
    )
    .orderBy(asc(blockchainAttestations.id))
    .limit(25)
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
        eq(blockchainAttestations.status, "confirmed"),
        isNull(blockchainAttestations.reconciliationReason)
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
  walletAddress?: string,
  registryAddress?: string
): Promise<BlockchainAttestation | null> {
  const row = await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, userId),
        eq(blockchainAttestations.networkId, networkId),
        eq(blockchainAttestations.status, "submitted"),
        registryAddress
          ? eq(
              blockchainAttestations.registryAddress,
              registryAddress.toLowerCase()
            )
          : undefined,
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

interface RegistryWallet {
  chainId: number;
  networkId: string;
  registryAddress: string;
  walletAddress: string;
}

interface RegistryIssuance extends RegistryWallet {
  chainAttestationId: string;
  commitment: string;
}

function registryWalletFilter(input: RegistryWallet, includeUnpinned = false) {
  const registry = eq(
    blockchainAttestations.registryAddress,
    input.registryAddress.toLowerCase()
  );
  return and(
    eq(blockchainAttestations.networkId, input.networkId),
    eq(blockchainAttestations.chainId, input.chainId),
    includeUnpinned
      ? or(registry, isNull(blockchainAttestations.registryAddress))
      : registry,
    sql`lower(${blockchainAttestations.walletAddress}) = ${input.walletAddress.toLowerCase()}`
  );
}

export async function getRegistryIssuance(
  input: RegistryIssuance,
  executor: DbExecutor = db
): Promise<BlockchainAttestation | null> {
  const row = await executor
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        registryWalletFilter(input),
        eq(blockchainAttestations.issuedCommitment, input.commitment),
        or(
          isNull(blockchainAttestations.chainAttestationId),
          eq(
            blockchainAttestations.chainAttestationId,
            input.chainAttestationId
          )
        )
      )
    )
    .get();
  return row ?? null;
}

type ReconciliationReason = NonNullable<
  BlockchainAttestation["reconciliationReason"]
>;

export async function holdRegistryIssuance(
  id: string,
  reason: ReconciliationReason,
  executor: DbExecutor = db
): Promise<void> {
  const changed = await executor
    .update(blockchainAttestations)
    .set({
      reconciliationReason: reason,
      updatedAt: blockchainAttestations.updatedAt,
    })
    .where(
      and(
        eq(blockchainAttestations.id, id),
        or(
          isNull(blockchainAttestations.reconciliationReason),
          // Ambiguity stays on hold until an operator verifies the issuance.
          and(
            eq(
              blockchainAttestations.reconciliationReason,
              "registry_unavailable"
            ),
            sql`${reason} != 'registry_unavailable'`
          )
        ),
        sql`${blockchainAttestations.status} is not 'revoked'`
      )
    )
    .run();
  if (changed.rowsAffected) {
    logger.warn(
      { issuanceId: id, reason },
      "Attestation reconciliation required"
    );
  }
}

export function reconcileRegistryIssuance(
  input: RegistryWallet,
  observation: Pick<
    RegistryIssuance,
    "chainAttestationId" | "commitment"
  > | null,
  expectedId?: string
): Promise<
  | { status: "matched"; attestation: BlockchainAttestation }
  | { status: "held" | "unknown" }
> {
  return db.transaction(async (tx) => {
    const claimed = observation
      ? await getRegistryIssuance({ ...input, ...observation }, tx)
      : null;
    if (claimed && (!expectedId || claimed.id === expectedId)) {
      return { status: "matched", attestation: claimed };
    }

    const legacy = await tx
      .select()
      .from(blockchainAttestations)
      .where(
        and(
          registryWalletFilter(input, true),
          isNull(blockchainAttestations.issuedCommitment)
        )
      )
      .limit(2)
      .all();
    const [candidate] = legacy;

    if (!candidate) {
      return { status: "unknown" };
    }
    if (
      legacy.length > 1 ||
      candidate.reconciliationReason === "legacy_ambiguous"
    ) {
      // Mark every candidate in one write so a later account deletion cannot
      // turn an ambiguous issuance into an apparently unique one.
      const changed = await tx
        .update(blockchainAttestations)
        .set({
          reconciliationReason: "legacy_ambiguous",
          updatedAt: blockchainAttestations.updatedAt,
        })
        .where(
          and(
            registryWalletFilter(input, true),
            isNull(blockchainAttestations.issuedCommitment),
            sql`${blockchainAttestations.reconciliationReason} is not 'legacy_ambiguous'`
          )
        )
        .run();
      if (changed.rowsAffected) {
        logger.warn(
          { networkId: input.networkId, count: changed.rowsAffected },
          "Ambiguous legacy attestation"
        );
      }
      return { status: "held" };
    }
    if (expectedId && candidate.id !== expectedId) {
      return { status: "unknown" };
    }
    if (!candidate.registryAddress) {
      await holdRegistryIssuance(candidate.id, "registry_unavailable", tx);
      return { status: "held" };
    }
    if (
      !observation ||
      claimed ||
      (candidate.chainAttestationId &&
        candidate.chainAttestationId !== observation.chainAttestationId) ||
      candidate.status === "revoked" ||
      !(candidate.status === "confirmed" || candidate.confirmedAt)
    ) {
      await holdRegistryIssuance(candidate.id, "legacy_unmatched", tx);
      return { status: "held" };
    }

    const adopted = await tx
      .update(blockchainAttestations)
      .set({
        issuedCommitment: observation.commitment,
        chainAttestationId: observation.chainAttestationId,
        reconciliationReason: null,
        updatedAt: blockchainAttestations.updatedAt,
      })
      .where(eq(blockchainAttestations.id, candidate.id))
      .returning()
      .get();
    return { status: "matched", attestation: adopted };
  });
}

export async function listRegistryReconciliationHolds(afterId?: string) {
  return await db
    .select({
      id: blockchainAttestations.id,
      networkId: blockchainAttestations.networkId,
      chainId: blockchainAttestations.chainId,
      registryAddress: blockchainAttestations.registryAddress,
      walletAddress: blockchainAttestations.walletAddress,
      reason: blockchainAttestations.reconciliationReason,
    })
    .from(blockchainAttestations)
    .where(
      and(
        isNotNull(blockchainAttestations.reconciliationReason),
        afterId ? gt(blockchainAttestations.id, afterId) : undefined
      )
    )
    .orderBy(asc(blockchainAttestations.id))
    .limit(100)
    .all();
}

export async function hasPendingWalletRevocation(
  input: RegistryWallet,
  executor: DbExecutor = db
): Promise<boolean> {
  const fanout = executor
    .select({ id: identityValidityDeliveries.id })
    .from(identityValidityDeliveries)
    .innerJoin(
      identityValidityEvents,
      eq(identityValidityEvents.id, identityValidityDeliveries.eventId)
    )
    .where(
      and(
        eq(identityValidityDeliveries.userId, blockchainAttestations.userId),
        eq(
          identityValidityDeliveries.target,
          "blockchain_attestation_revocation_fanout"
        ),
        inArray(identityValidityDeliveries.status, ["pending", "retrying"]),
        sql`${blockchainAttestations.createdAt} <= ${identityValidityEvents.createdAt}`,
        or(
          eq(blockchainAttestations.status, "confirmed"),
          sql`coalesce(${blockchainAttestations.permitDeadline}, unixepoch(${blockchainAttestations.updatedAt}) + 3600) >= unixepoch(${identityValidityEvents.createdAt})`
        )
      )
    );

  const row = await executor
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.networkId, input.networkId),
        eq(blockchainAttestations.chainId, input.chainId),
        or(
          eq(
            blockchainAttestations.registryAddress,
            input.registryAddress.toLowerCase()
          ),
          isNull(blockchainAttestations.registryAddress)
        ),
        sql`lower(${blockchainAttestations.walletAddress}) = ${input.walletAddress.toLowerCase()}`,
        or(
          eq(blockchainAttestations.status, "revocation_pending"),
          and(
            sql`${blockchainAttestations.status} is not 'revoked'`,
            exists(fanout)
          )
        )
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
  registryAddress: string;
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
    if (!valid || (await hasPendingWalletRevocation(input, tx))) {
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
        registryAddress: input.registryAddress.toLowerCase(),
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
