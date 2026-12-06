import type { SQLiteUpdateSetSource } from "drizzle-orm/sqlite-core";
import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
  IdentityValidityEvent,
  IdentityVerification,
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
  ne,
  notExists,
  or,
  sql,
} from "drizzle-orm";
import { getAddress } from "viem";

import {
  canCreateProvider,
  createProvider,
} from "@/lib/blockchain/attestation/providers";
import { getNetworkById } from "@/lib/blockchain/networks";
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
  attestationReconciliationResolutions,
  blockchainAttestations,
  heldChainRevocations,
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
  id: string,
  executor: DbExecutor = db
): Promise<BlockchainAttestation | null> {
  const row = await executor
    .select()
    .from(blockchainAttestations)
    .where(eq(blockchainAttestations.id, id))
    .limit(1)
    .get();

  return row ?? null;
}

export async function getRevokedMirrorSource(
  issuanceId: string
): Promise<BlockchainAttestation | null> {
  const issuance = await getBlockchainAttestationById(issuanceId);
  if (
    !(
      issuance?.status === "revoked" &&
      issuance.registryAddress &&
      issuance.issuedCommitment &&
      issuance.chainAttestationId
    )
  ) {
    return null;
  }

  // The mirror holds one entry per wallet across all issuing registries.
  const otherSource = await db
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        ne(blockchainAttestations.id, issuance.id),
        sql`lower(${blockchainAttestations.walletAddress}) = ${issuance.walletAddress.toLowerCase()}`,
        or(
          sql`${blockchainAttestations.registryAddress} is not ${issuance.registryAddress}`,
          ne(blockchainAttestations.chainId, issuance.chainId),
          isNull(blockchainAttestations.chainAttestationId),
          sql`(length(${blockchainAttestations.chainAttestationId}), ${blockchainAttestations.chainAttestationId})
            >= (${issuance.chainAttestationId.length}, ${issuance.chainAttestationId})`
        ),
        or(
          eq(blockchainAttestations.status, "confirmed"),
          and(
            eq(blockchainAttestations.status, "revocation_pending"),
            isNotNull(blockchainAttestations.confirmedAt)
          )
        )
      )
    )
    .get();
  return otherSource ? null : issuance;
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
  const network = getNetworkById(networkId);
  const registry = network?.contracts.identityRegistry.toLowerCase();
  const row = await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, userId),
        eq(blockchainAttestations.networkId, networkId),
        network
          ? eq(blockchainAttestations.chainId, network.chainId)
          : undefined,
        registry
          ? eq(blockchainAttestations.registryAddress, registry)
          : undefined
      )
    )
    .orderBy(
      ...attestationDisplayOrder(
        blockchainAttestations.status,
        registry ? blockchainAttestations.chainAttestationId : sql`null`
      ),
      ...(registry ? [] : [desc(blockchainAttestations.confirmedAt)]),
      desc(blockchainAttestations.createdAt),
      desc(blockchainAttestations.id)
    )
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
        or(
          eq(blockchainAttestations.status, "submitted"),
          and(
            eq(blockchainAttestations.status, "pending"),
            isNotNull(blockchainAttestations.txHash)
          )
        ),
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
        or(
          eq(blockchainAttestations.status, "submitted"),
          and(
            eq(blockchainAttestations.status, "pending"),
            isNotNull(blockchainAttestations.txHash)
          )
        ),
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

interface RegistryEntry {
  chainAttestationId: string;
  commitment: string;
}

interface RegistryIssuance extends RegistryWallet, RegistryEntry {}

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
  const [first, second] = await executor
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
    .orderBy(
      desc(sql`${blockchainAttestations.chainAttestationId} is not null`)
    )
    .limit(2)
    .all();
  return first &&
    (!second || (first.chainAttestationId && !second.chainAttestationId))
    ? first
    : null;
}

export async function getRegistryIssuanceByTransaction(
  scope: RegistryWallet,
  txHash: string
): Promise<BlockchainAttestation | null> {
  const [first, second] = await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        registryWalletFilter(scope),
        eq(blockchainAttestations.txHash, txHash)
      )
    )
    .limit(2)
    .all();
  return first && !second ? first : null;
}

async function hasConflictingRegistryIssuance(
  issuance: RegistryWallet & { id: string },
  entry: RegistryEntry & { txHash?: string | null },
  executor: DbExecutor
): Promise<boolean> {
  const conflict = await executor
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.chainId, issuance.chainId),
        eq(
          blockchainAttestations.registryAddress,
          issuance.registryAddress.toLowerCase()
        ),
        ne(blockchainAttestations.id, issuance.id),
        or(
          entry.txHash
            ? eq(blockchainAttestations.txHash, entry.txHash)
            : undefined,
          eq(
            blockchainAttestations.chainAttestationId,
            entry.chainAttestationId
          ),
          and(
            sql`lower(${blockchainAttestations.walletAddress}) = ${issuance.walletAddress.toLowerCase()}`,
            eq(blockchainAttestations.issuedCommitment, entry.commitment),
            isNull(blockchainAttestations.chainAttestationId)
          )
        )
      )
    )
    .get();
  return Boolean(conflict);
}

async function getAttestationResolution(
  issuanceId: string,
  kind: typeof attestationReconciliationResolutions.$inferSelect.kind,
  executor: DbExecutor
) {
  return await executor
    .select()
    .from(attestationReconciliationResolutions)
    .where(
      and(
        eq(attestationReconciliationResolutions.issuanceId, issuanceId),
        eq(attestationReconciliationResolutions.kind, kind)
      )
    )
    .get();
}

type IssuanceReceipt = RegistryEntry & {
  txHash: string;
  blockNumber: number | null;
};

interface OperatorAssertion extends RegistryEntry {
  verificationId: string;
}

function operatorAssertionQuery(
  issuanceId: string,
  assertion: OperatorAssertion,
  executor: DbExecutor
) {
  return executor
    .select({ issuanceId: attestationReconciliationResolutions.issuanceId })
    .from(attestationReconciliationResolutions)
    .where(
      and(
        eq(attestationReconciliationResolutions.issuanceId, issuanceId),
        eq(
          attestationReconciliationResolutions.evidenceSource,
          "operator_assertion"
        ),
        isNotNull(attestationReconciliationResolutions.actorId),
        isNull(attestationReconciliationResolutions.txHash),
        eq(
          attestationReconciliationResolutions.verificationId,
          assertion.verificationId
        ),
        eq(
          attestationReconciliationResolutions.commitment,
          assertion.commitment
        ),
        eq(
          attestationReconciliationResolutions.chainAttestationId,
          assertion.chainAttestationId
        )
      )
    );
}

type IssuanceBinding =
  | { kind: "submission"; txHash: string }
  | ({ kind: "receipt" } & IssuanceReceipt)
  | ({ kind: "operator_assertion" } & OperatorAssertion);

type IssuanceUpdate = Omit<
  SQLiteUpdateSetSource<typeof blockchainAttestations>,
  "chainAttestationId" | "txHash"
>;

// A submission can reserve the hash before mining. An issuance ID can only
// accompany its receipt or an operator assertion audited in the same transaction.
async function updateIssuanceBinding(
  id: string,
  binding: IssuanceBinding | null,
  update: IssuanceUpdate,
  executor: DbExecutor
): Promise<BlockchainAttestation | null> {
  const txHash =
    binding?.kind === "submission" || binding?.kind === "receipt"
      ? binding.txHash
      : undefined;
  const chainAttestationId =
    binding?.kind === "receipt" || binding?.kind === "operator_assertion"
      ? binding.chainAttestationId
      : undefined;
  return (
    (await executor
      .update(blockchainAttestations)
      .set({ ...update, txHash, chainAttestationId })
      .where(
        and(
          eq(blockchainAttestations.id, id),
          txHash
            ? or(
                isNull(blockchainAttestations.txHash),
                eq(blockchainAttestations.txHash, txHash)
              )
            : undefined,
          chainAttestationId
            ? or(
                isNull(blockchainAttestations.chainAttestationId),
                eq(
                  blockchainAttestations.chainAttestationId,
                  chainAttestationId
                )
              )
            : undefined,
          binding?.kind === "operator_assertion"
            ? and(
                isNull(blockchainAttestations.txHash),
                exists(operatorAssertionQuery(id, binding, executor))
              )
            : undefined,
          binding?.kind === "submission"
            ? eq(blockchainAttestations.status, "pending")
            : undefined
        )
      )
      .returning()
      .get()) ?? null
  );
}

export async function bindAttestationReceipt(
  issuance: BlockchainAttestation,
  receipt: IssuanceReceipt,
  update: IssuanceUpdate,
  tx: DbExecutor
): Promise<BlockchainAttestation | null> {
  if (
    !issuance.registryAddress ||
    (issuance.issuedCommitment &&
      issuance.issuedCommitment !== receipt.commitment) ||
    (await hasConflictingRegistryIssuance(
      { ...issuance, registryAddress: issuance.registryAddress },
      receipt,
      tx
    ))
  ) {
    return null;
  }
  const row = await updateIssuanceBinding(
    issuance.id,
    { kind: "receipt", ...receipt },
    {
      ...update,
      issuedCommitment: receipt.commitment,
      blockNumber: receipt.blockNumber,
    },
    tx
  );
  if (row?.issuedVerificationId) {
    await recordReceiptRegistryEvidence(row, receipt, tx);
  }
  return row;
}

async function recordReceiptRegistryEvidence(
  issuance: BlockchainAttestation,
  receipt: IssuanceReceipt,
  executor: DbExecutor
): Promise<void> {
  const binding = await getAttestationResolution(
    issuance.id,
    "verification_binding",
    executor
  );
  if (
    !binding ||
    binding.verificationId !== issuance.issuedVerificationId ||
    (binding.commitment && binding.chainAttestationId)
  ) {
    return;
  }
  await executor
    .insert(attestationReconciliationResolutions)
    .values({
      issuanceId: issuance.id,
      kind: "registry_evidence",
      evidenceSource: "transaction_receipt",
      evidenceReference: receipt.txHash,
      verificationId: binding.verificationId,
      txHash: receipt.txHash,
      commitment: receipt.commitment,
      chainAttestationId: receipt.chainAttestationId,
      notApplicableDeliveryIds: [],
    })
    .onConflictDoNothing()
    .run();
}

export async function confirmLegacyAttestationFromReceipt(
  attestation: BlockchainAttestation,
  receipt: IssuanceReceipt,
  tx: DbExecutor
): Promise<BlockchainAttestation | null> {
  if (
    attestation.txHash !== receipt.txHash ||
    attestation.status === "revoked"
  ) {
    return null;
  }
  const legacyHold =
    attestation.reconciliationReason === "legacy_ambiguous"
      ? "legacy_ambiguous"
      : "legacy_unmatched";
  return await bindAttestationReceipt(
    attestation,
    receipt,
    {
      status:
        attestation.status === "revocation_pending"
          ? "revocation_pending"
          : "confirmed",
      confirmedAt: attestation.confirmedAt ?? isoTimestampNow,
      reconciliationReason:
        attestation.issuedVerificationId && legacyHold !== "legacy_ambiguous"
          ? null
          : legacyHold,
      errorMessage: null,
    },
    tx
  );
}

type ReconciliationReason = NonNullable<
  BlockchainAttestation["reconciliationReason"]
>;

export async function holdRegistryIssuance(
  id: string,
  reason: ReconciliationReason,
  executor: DbExecutor = db,
  expectedStatus?: NonNullable<BlockchainAttestation["status"]>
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
        expectedStatus
          ? eq(blockchainAttestations.status, expectedStatus)
          : undefined,
        reason === "legacy_ambiguous"
          ? notExists(
              executor
                .select({
                  issuanceId: attestationReconciliationResolutions.issuanceId,
                })
                .from(attestationReconciliationResolutions)
                .where(eq(attestationReconciliationResolutions.issuanceId, id))
            )
          : undefined,
        or(
          isNull(blockchainAttestations.reconciliationReason),
          reason === "legacy_ambiguous"
            ? sql`${blockchainAttestations.reconciliationReason} is not 'legacy_ambiguous'`
            : undefined,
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

export async function resolveIssuanceVerificationId(
  issuance: BlockchainAttestation,
  executor: DbExecutor = db
): Promise<string | null> {
  if (issuance.issuedVerificationId) {
    return issuance.issuedVerificationId;
  }
  if (issuance.reconciliationReason === "legacy_ambiguous") {
    return null;
  }
  const [verification, other] = await executor
    .select({ id: identityVerifications.id })
    .from(identityVerifications)
    .where(eq(identityVerifications.userId, issuance.userId))
    .limit(2)
    .all();
  return verification && !other ? verification.id : null;
}

function receiptResolutionFilter(issuanceId: string, txHash: string) {
  return and(
    eq(attestationReconciliationResolutions.issuanceId, issuanceId),
    eq(attestationReconciliationResolutions.kind, "receipt"),
    eq(attestationReconciliationResolutions.txHash, txHash)
  );
}

export async function getOperatorConfirmedReceipt(
  issuanceId: string,
  txHash: string
) {
  return await db
    .select({
      commitment: attestationReconciliationResolutions.commitment,
      chainAttestationId:
        attestationReconciliationResolutions.chainAttestationId,
    })
    .from(attestationReconciliationResolutions)
    .where(receiptResolutionFilter(issuanceId, txHash))
    .get();
}

export async function hasAuditedOperatorAssertion(
  issuance: BlockchainAttestation,
  executor: DbExecutor = db
): Promise<boolean> {
  const {
    id,
    txHash,
    issuedCommitment: commitment,
    issuedVerificationId: verificationId,
    chainAttestationId,
  } = issuance;
  if (txHash || !(verificationId && commitment && chainAttestationId)) {
    return false;
  }
  return Boolean(
    await operatorAssertionQuery(
      id,
      { commitment, verificationId, chainAttestationId },
      executor
    ).get()
  );
}

export async function holdUnmatchedAttestationReceipt(
  id: string,
  txHash: string,
  executor: DbExecutor = db
): Promise<void> {
  const changed = await executor
    .update(blockchainAttestations)
    .set({
      reconciliationReason: "receipt_unmatched",
      updatedAt: blockchainAttestations.updatedAt,
    })
    .where(
      and(
        eq(blockchainAttestations.id, id),
        inArray(blockchainAttestations.status, ["submitted", "pending"]),
        eq(blockchainAttestations.txHash, txHash),
        isNull(blockchainAttestations.reconciliationReason),
        notExists(
          executor
            .select({
              issuanceId: attestationReconciliationResolutions.issuanceId,
            })
            .from(attestationReconciliationResolutions)
            .where(receiptResolutionFilter(id, txHash))
        )
      )
    )
    .run();
  if (changed.rowsAffected) {
    logger.warn(
      { issuanceId: id, txHash },
      "Attestation transaction requires reconciliation"
    );
  }
}

type RegistryReconciliation =
  | { status: "matched"; attestation: BlockchainAttestation }
  | { status: "held" | "unknown" };

export function reconcileRegistryIssuance(
  input: RegistryWallet,
  observation: Pick<
    RegistryIssuance,
    "chainAttestationId" | "commitment"
  > | null,
  expectedId?: string,
  executor?: DbExecutor
): Promise<RegistryReconciliation> {
  const reconcile = async (tx: DbExecutor): Promise<RegistryReconciliation> => {
    if (
      expectedId &&
      (await getBlockchainAttestationById(expectedId, tx))?.status !==
        "revocation_pending"
    ) {
      return { status: "unknown" };
    }
    const claimed = observation
      ? await getRegistryIssuance({ ...input, ...observation }, tx)
      : null;
    if (claimed && (!expectedId || claimed.id === expectedId)) {
      if (!claimed.chainAttestationId) {
        await holdRegistryIssuance(claimed.id, "legacy_unmatched", tx);
        return { status: "held" };
      }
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
      if (expectedId) {
        return { status: "unknown" };
      }
      const [knownIssuance, linkedWallet] = await Promise.all([
        tx
          .select({ id: blockchainAttestations.id })
          .from(blockchainAttestations)
          .where(registryWalletFilter(input))
          .get(),
        tx
          .select({ id: walletAddresses.id })
          .from(walletAddresses)
          .where(
            sql`lower(${walletAddresses.address}) = ${input.walletAddress.toLowerCase()}`
          )
          .get(),
      ]);
      return { status: knownIssuance || linkedWallet ? "held" : "unknown" };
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
    await holdRegistryIssuance(candidate.id, "legacy_unmatched", tx);
    return { status: "held" };
  };
  return executor ? reconcile(executor) : db.transaction(reconcile);
}

type AttestationResolution = {
  issuanceId: string;
  actorId: string;
  evidenceReference: string;
  verificationId: string;
  allowOperatorAssertion?: boolean | undefined;
} & (
  | { kind: "verification_binding"; registryEntry?: RegistryEntry | undefined }
  | { kind: "receipt"; registryEntry: RegistryEntry; txHash: string }
);

function unqueuedIssuanceStatus(issuance: BlockchainAttestation) {
  if (issuance.status !== "revocation_pending") {
    return issuance.status;
  }
  if (issuance.confirmedAt) {
    return "confirmed";
  }
  if (issuance.errorMessage) {
    return "failed";
  }
  return issuance.txHash ? "submitted" : "pending";
}

export function verificationMatchesRevocation(
  event: Pick<
    IdentityValidityEvent,
    "verificationId" | "source" | "createdAt" | "validityStatus"
  >,
  verificationId: string,
  verification?: Pick<IdentityVerification, "status" | "revokedAt">
): boolean {
  return (
    event.verificationId === verificationId ||
    // An account-wide revocation can cover multiple verifications.
    (event.source !== "chain" &&
      event.validityStatus === "revoked" &&
      verification?.status === "revoked" &&
      verification.revokedAt !== null &&
      verification.revokedAt <= event.createdAt)
  );
}

async function reconcileRevocationDeliveries(
  executor: DbExecutor,
  issuance: BlockchainAttestation,
  verification: Pick<
    typeof identityVerifications.$inferSelect,
    "id" | "status" | "revokedAt"
  >,
  resolvedAt: string
) {
  const revocations = await executor
    .select({
      eventId: identityValidityEvents.id,
      verificationId: identityValidityEvents.verificationId,
      source: identityValidityEvents.source,
      createdAt: identityValidityEvents.createdAt,
      validityStatus: identityValidityEvents.validityStatus,
    })
    .from(identityValidityDeliveries)
    .innerJoin(
      identityValidityEvents,
      eq(identityValidityDeliveries.eventId, identityValidityEvents.id)
    )
    .where(
      and(
        eq(identityValidityDeliveries.targetKey, issuance.id),
        eq(
          identityValidityDeliveries.target,
          "blockchain_attestation_revocation"
        ),
        ne(identityValidityDeliveries.status, "delivered"),
        eq(identityValidityEvents.userId, issuance.userId)
      )
    )
    .all();
  const obsoleteEventIds = revocations
    .filter(
      (event) =>
        !verificationMatchesRevocation(event, verification.id, verification)
    )
    .map(({ eventId }) => eventId);
  const relatedDelivery = and(
    eq(identityValidityDeliveries.targetKey, issuance.id),
    inArray(identityValidityDeliveries.target, [
      "blockchain_attestation_revocation",
      "mirror_revocation_write",
    ]),
    ne(identityValidityDeliveries.status, "delivered")
  );
  const notApplicable = obsoleteEventIds.length
    ? await executor
        .update(identityValidityDeliveries)
        .set({ status: "delivered", deliveredAt: resolvedAt, lastError: null })
        .where(
          and(
            relatedDelivery,
            inArray(identityValidityDeliveries.eventId, obsoleteEventIds)
          )
        )
        .returning({ id: identityValidityDeliveries.id })
        .all()
    : [];
  const applicableEventIds = revocations
    .map(({ eventId }) => eventId)
    .filter((id) => !obsoleteEventIds.includes(id));
  if (applicableEventIds.length) {
    await executor
      .update(identityValidityDeliveries)
      .set({ status: "retrying", availableAt: resolvedAt })
      .where(
        and(
          relatedDelivery,
          inArray(identityValidityDeliveries.eventId, applicableEventIds)
        )
      )
      .run();
  }
  return {
    notApplicableDeliveryIds: notApplicable.map(({ id }) => id),
    hasApplicableDelivery: applicableEventIds.length > 0,
  };
}

function canReadIssuingRegistry(issuance: BlockchainAttestation): boolean {
  const network = getNetworkById(issuance.networkId);
  return (
    network?.chainId === issuance.chainId &&
    network.contracts.identityRegistry.toLowerCase() ===
      issuance.registryAddress &&
    canCreateProvider(issuance.networkId)
  );
}

async function checkResolutionRegistry(
  issuance: BlockchainAttestation,
  commitment: string | null,
  chainAttestationId: string | null,
  atBlock: bigint | `0x${string}` | undefined = issuance.blockNumber === null
    ? undefined
    : BigInt(issuance.blockNumber)
) {
  try {
    const active = await createProvider(
      issuance.networkId
    ).getAttestationStatus(issuance.walletAddress, atBlock);
    if (active.isAttested) {
      if (
        (commitment && active.proofSetHash.toLowerCase() !== commitment) ||
        (chainAttestationId &&
          String(active.attestationId) !== chainAttestationId)
      ) {
        return "conflict";
      }
      if (commitment && chainAttestationId) {
        return "registry";
      }
    } else if (
      chainAttestationId &&
      BigInt(chainAttestationId) > active.latestAttestationId
    ) {
      return "conflict";
    }
  } catch (error) {
    logger.warn(
      { issuanceId: issuance.id, error },
      "Could not read the issuing registry for reconciliation"
    );
    return "registry_unavailable";
  }
  return "registry_evidence_required";
}

async function readResolutionEvidence(
  issuance: BlockchainAttestation,
  commitment: string | null,
  chainAttestationId: string | null,
  allowOperatorAssertion?: boolean
): Promise<
  | { source: "transaction_receipt"; receipt: IssuanceReceipt }
  | { source: "operator_assertion" }
  | { result: "conflict" }
  | { result: "registry_unavailable" }
  | { result: "registry_evidence_required" }
> {
  if (!canReadIssuingRegistry(issuance)) {
    return { result: "registry_unavailable" };
  }
  if (issuance.txHash && commitment && chainAttestationId) {
    try {
      const provider = createProvider(issuance.networkId);
      const status = await provider.checkTransaction(
        issuance.txHash,
        issuance.walletAddress
      );
      if (
        status.failed ||
        (status.attestationId !== undefined &&
          String(status.attestationId) !== chainAttestationId)
      ) {
        return { result: "conflict" };
      }
      if (!status.confirmed || status.attestationId === undefined) {
        return { result: "registry_evidence_required" };
      }
      const call = await provider.validateAttestationTransaction({
        txHash: issuance.txHash,
        userAddress: issuance.walletAddress,
      });
      if (call.verdict === "valid") {
        if (
          call.commitment !== commitment ||
          (issuance.permitDeadline !== null &&
            call.deadline !== issuance.permitDeadline)
        ) {
          return { result: "conflict" };
        }
      } else {
        // Old calldata may be undecodable. The issuing block can corroborate
        // the commitment, while the ID still comes from the receipt log.
        if (!status.blockHash) {
          return { result: "registry_evidence_required" };
        }
        const registry = await checkResolutionRegistry(
          issuance,
          commitment,
          chainAttestationId,
          status.blockHash
        );
        if (registry !== "registry") {
          if (registry === "conflict") {
            return { result: "conflict" };
          }
          if (registry === "registry_unavailable") {
            return { result: "registry_unavailable" };
          }
          return { result: "registry_evidence_required" };
        }
      }
      return {
        source: "transaction_receipt",
        receipt: {
          txHash: issuance.txHash,
          commitment,
          chainAttestationId: String(status.attestationId),
          blockNumber: status.blockNumber ?? null,
        },
      };
    } catch (error) {
      logger.warn(
        { issuanceId: issuance.id, error },
        "Could not read the issuing transaction for reconciliation"
      );
      return { result: "registry_unavailable" };
    }
  }

  const registry = await checkResolutionRegistry(
    issuance,
    commitment,
    chainAttestationId
  );
  if (registry === "conflict") {
    return { result: "conflict" };
  }
  if (registry === "registry_unavailable") {
    return { result: "registry_unavailable" };
  }
  if (allowOperatorAssertion) {
    return { source: "operator_assertion" };
  }
  return { result: "registry_evidence_required" };
}

export function resolveAttestationReconciliation(input: AttestationResolution) {
  return db.transaction(async (tx) => {
    const issuance = await getBlockchainAttestationById(input.issuanceId, tx);
    if (!issuance) {
      return { result: "not_found" } as const;
    }
    const previous = await getAttestationResolution(
      issuance.id,
      input.kind,
      tx
    );
    const txHash = input.kind === "receipt" ? input.txHash : issuance.txHash;
    const { registryEntry } = input;
    if (
      (previous && previous.verificationId !== input.verificationId) ||
      (input.kind === "receipt" && issuance.txHash !== input.txHash) ||
      (registryEntry &&
        ((issuance.issuedCommitment &&
          issuance.issuedCommitment !== registryEntry.commitment) ||
          (issuance.chainAttestationId &&
            issuance.chainAttestationId !== registryEntry.chainAttestationId)))
    ) {
      return { result: "conflict" } as const;
    }

    const addsRegistryEvidence =
      previous?.kind === "verification_binding" &&
      registryEntry &&
      !(issuance.issuedCommitment && issuance.chainAttestationId);

    const reason = issuance.reconciliationReason;
    const commitment = registryEntry?.commitment ?? issuance.issuedCommitment;
    const chainAttestationId =
      registryEntry?.chainAttestationId ?? issuance.chainAttestationId;
    if (
      !issuance.registryAddress ||
      issuance.status === "revoked" ||
      ((issuance.confirmedAt || issuance.status === "confirmed") &&
        !(commitment && chainAttestationId)) ||
      (!previous &&
        (input.kind === "receipt"
          ? reason !== "receipt_unmatched"
          : reason !== "legacy_ambiguous" && reason !== "legacy_unmatched")) ||
      (issuance.issuedVerificationId &&
        issuance.issuedVerificationId !== input.verificationId) ||
      (commitment &&
        chainAttestationId &&
        (await hasConflictingRegistryIssuance(
          { ...issuance, registryAddress: issuance.registryAddress },
          { commitment, chainAttestationId, txHash },
          tx
        )))
    ) {
      return { result: "conflict" } as const;
    }
    const verification = await tx
      .select({
        id: identityVerifications.id,
        status: identityVerifications.status,
        revokedAt: identityVerifications.revokedAt,
      })
      .from(identityVerifications)
      .where(
        and(
          eq(identityVerifications.id, input.verificationId),
          eq(identityVerifications.userId, issuance.userId),
          inArray(identityVerifications.status, ["verified", "revoked"])
        )
      )
      .get();
    if (!verification) {
      return { result: "verification_not_found" } as const;
    }

    if (
      previous &&
      !addsRegistryEvidence &&
      (!(txHash && chainAttestationId) ||
        previous.evidenceSource === "transaction_receipt")
    ) {
      return {
        result: "resolved",
        status: issuance.status,
        notApplicableDeliveries: previous.notApplicableDeliveryIds.length,
      } as const;
    }

    const evidence = await readResolutionEvidence(
      issuance,
      commitment,
      chainAttestationId,
      input.allowOperatorAssertion
    );
    if ("result" in evidence) {
      return evidence;
    }
    if (previous && !addsRegistryEvidence) {
      return {
        result: "resolved",
        status: issuance.status,
        notApplicableDeliveries: previous.notApplicableDeliveryIds.length,
      } as const;
    }

    const heldRevocation =
      commitment &&
      chainAttestationId &&
      (await tx
        .select({ id: heldChainRevocations.id })
        .from(heldChainRevocations)
        .where(
          and(
            eq(heldChainRevocations.networkId, issuance.networkId),
            eq(heldChainRevocations.chainId, issuance.chainId),
            eq(heldChainRevocations.registryAddress, issuance.registryAddress),
            eq(
              heldChainRevocations.walletAddress,
              issuance.walletAddress.toLowerCase()
            ),
            eq(heldChainRevocations.commitment, commitment),
            eq(heldChainRevocations.chainAttestationId, chainAttestationId)
          )
        )
        .get());
    const resolvedAt = new Date().toISOString();
    const { notApplicableDeliveryIds, hasApplicableDelivery } =
      await reconcileRevocationDeliveries(
        tx,
        issuance,
        verification,
        resolvedAt
      );
    const status =
      heldRevocation || hasApplicableDelivery
        ? "revocation_pending"
        : unqueuedIssuanceStatus(issuance);
    await tx
      .insert(attestationReconciliationResolutions)
      .values({
        issuanceId: issuance.id,
        kind: addsRegistryEvidence ? "registry_evidence" : input.kind,
        evidenceSource: evidence.source,
        actorId: input.actorId,
        evidenceReference: input.evidenceReference,
        verificationId: verification.id,
        txHash,
        commitment,
        chainAttestationId,
        notApplicableDeliveryIds,
        resolvedAt,
      })
      .run();
    let binding: IssuanceBinding | null = null;
    if ("receipt" in evidence) {
      binding = { kind: "receipt", ...evidence.receipt };
    } else if (!txHash && commitment && chainAttestationId) {
      binding = {
        kind: "operator_assertion",
        commitment,
        chainAttestationId,
        verificationId: verification.id,
      };
    }
    const updated = await updateIssuanceBinding(
      issuance.id,
      binding,
      {
        issuedVerificationId: verification.id,
        issuedCommitment: commitment,
        reconciliationReason: null,
        status,
        updatedAt: blockchainAttestations.updatedAt,
        ...("receipt" in evidence && {
          blockNumber: evidence.receipt.blockNumber,
        }),
        ...(!txHash &&
          chainAttestationId &&
          commitment && {
            status: status === "revocation_pending" ? status : "confirmed",
            confirmedAt: issuance.confirmedAt ?? new Date().toISOString(),
          }),
      },
      tx
    );
    if (!updated) {
      throw new Error("Issuance binding changed during reconciliation");
    }
    return {
      result: "resolved",
      status: updated.status,
      notApplicableDeliveries: notApplicableDeliveryIds.length,
    } as const;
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
      txHash: blockchainAttestations.txHash,
      issuedVerificationId: blockchainAttestations.issuedVerificationId,
      issuedCommitment: blockchainAttestations.issuedCommitment,
      chainAttestationId: blockchainAttestations.chainAttestationId,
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
    .where(
      and(
        eq(identityValidityDeliveries.userId, blockchainAttestations.userId),
        eq(
          identityValidityDeliveries.target,
          "blockchain_attestation_revocation_fanout"
        ),
        inArray(identityValidityDeliveries.status, ["pending", "retrying"])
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
  // Resolve the original transaction before retrying with a new permit. A retry
  // with the same hash can resume this row, but a different hash needs its own row.
  return Boolean(
    await updateIssuanceBinding(
      id,
      { kind: "submission", txHash },
      { status: "submitted", submittedAt: isoTimestampNow },
      executor
    )
  );
}

export async function updateBlockchainAttestationFailed(
  id: string,
  txHash: string,
  errorMessage: string
): Promise<BlockchainAttestation | null> {
  const row = await db
    .update(blockchainAttestations)
    .set({
      status: "failed",
      errorMessage,
      retryCount: sql`${blockchainAttestations.retryCount} + 1`,
    })
    .where(
      and(
        eq(blockchainAttestations.id, id),
        inArray(blockchainAttestations.status, ["submitted", "pending"]),
        eq(blockchainAttestations.txHash, txHash),
        isNull(blockchainAttestations.reconciliationReason)
      )
    )
    .returning()
    .get();
  return row ?? null;
}

export async function deleteBlockchainAttestationsByUserId(
  userId: string
): Promise<void> {
  await db
    .delete(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .run();
}
