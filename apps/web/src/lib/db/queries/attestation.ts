import type { SQLiteUpdateSetSource } from "drizzle-orm/sqlite-core";
import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
  IdentityValidityEvent,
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
  identityBundles,
  identityValidityDeliveries,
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

interface RegistryEntry {
  chainAttestationId: string;
  commitment: string;
}

interface RegistryIssuance extends RegistryWallet, RegistryEntry {}

function registryWalletFilter(input: RegistryWallet) {
  return and(
    eq(blockchainAttestations.networkId, input.networkId),
    eq(blockchainAttestations.chainId, input.chainId),
    eq(
      blockchainAttestations.registryAddress,
      input.registryAddress.toLowerCase()
    ),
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

export async function getRegistryIssuanceBySubmission(
  scope: RegistryWallet,
  transaction: NonNullable<IssuanceReceipt["transaction"]>
): Promise<BlockchainAttestation | null> {
  const [first, second] = await db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        registryWalletFilter(scope),
        eq(
          blockchainAttestations.transactionSender,
          transaction.from.toLowerCase()
        ),
        eq(blockchainAttestations.transactionNonce, transaction.nonce),
        isNull(blockchainAttestations.chainAttestationId)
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

type IssuanceReceipt = RegistryEntry & {
  txHash: string;
  blockNumber: number | null;
  transaction?: { from: string; nonce: number } | undefined;
};

type IssuanceBinding =
  | {
      kind: "submission";
      txHash: string;
      transaction?: IssuanceReceipt["transaction"];
    }
  | ({ kind: "receipt"; replaces?: string } & IssuanceReceipt);

type IssuanceUpdate = Omit<
  SQLiteUpdateSetSource<typeof blockchainAttestations>,
  "chainAttestationId" | "txHash" | "transactionSender" | "transactionNonce"
>;

// A submission reserves the hash. Only a canonical receipt binds the issuance ID.
async function updateIssuanceBinding(
  id: string,
  binding: IssuanceBinding,
  update: IssuanceUpdate,
  executor: DbExecutor
): Promise<BlockchainAttestation | null> {
  const { txHash, transaction } = binding;
  const receipt = binding.kind === "receipt" ? binding : null;
  const replaces = receipt?.replaces;
  return (
    (await executor
      .update(blockchainAttestations)
      .set({
        ...update,
        txHash,
        chainAttestationId: receipt?.chainAttestationId,
        transactionSender: transaction?.from.toLowerCase(),
        transactionNonce: transaction?.nonce,
      })
      .where(
        and(
          eq(blockchainAttestations.id, id),
          replaces
            ? and(
                eq(blockchainAttestations.txHash, replaces),
                isNull(blockchainAttestations.chainAttestationId),
                eq(
                  blockchainAttestations.transactionSender,
                  transaction?.from.toLowerCase() ?? ""
                ),
                eq(
                  blockchainAttestations.transactionNonce,
                  transaction?.nonce ?? -1
                )
              )
            : or(
                isNull(blockchainAttestations.txHash),
                eq(blockchainAttestations.txHash, txHash)
              ),
          receipt
            ? or(
                isNull(blockchainAttestations.chainAttestationId),
                eq(
                  blockchainAttestations.chainAttestationId,
                  receipt.chainAttestationId
                )
              )
            : or(
                eq(blockchainAttestations.status, "pending"),
                and(
                  eq(blockchainAttestations.status, "submitted"),
                  eq(blockchainAttestations.txHash, txHash),
                  isNull(blockchainAttestations.transactionNonce)
                )
              )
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
  const replaces =
    issuance.txHash && issuance.txHash !== receipt.txHash
      ? issuance.txHash
      : undefined;
  if (
    !issuance.registryAddress ||
    (replaces &&
      !(
        issuance.issuedVerificationId &&
        issuance.issuedCommitment === receipt.commitment &&
        !issuance.chainAttestationId &&
        receipt.transaction &&
        issuance.transactionSender === receipt.transaction.from.toLowerCase() &&
        issuance.transactionNonce === receipt.transaction.nonce
      )) ||
    !issuance.issuedVerificationId ||
    issuance.issuedCommitment !== receipt.commitment ||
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
    { kind: "receipt", ...receipt, ...(replaces && { replaces }) },
    {
      status: issuance.status === "pending" ? "submitted" : issuance.status,
      ...update,
      blockNumber: receipt.blockNumber,
    },
    tx
  );
  if (row?.issuedVerificationId && replaces) {
    await tx
      .insert(attestationReconciliationResolutions)
      .values({
        issuanceId: row.id,
        kind: "transaction_replacement",
        evidenceReference: receipt.txHash,
        verificationId: row.issuedVerificationId,
        txHash: receipt.txHash,
        replacedTxHash: replaces,
        commitment: receipt.commitment,
        chainAttestationId: receipt.chainAttestationId,
      })
      .run();
  }
  return row;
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
        ne(blockchainAttestations.status, "revoked"),
        reason === "receipt_unmatched"
          ? isNull(blockchainAttestations.chainAttestationId)
          : undefined,
        or(
          isNull(blockchainAttestations.reconciliationReason),
          reason === "receipt_unmatched"
            ? eq(
                blockchainAttestations.reconciliationReason,
                "registry_unavailable"
              )
            : undefined
        )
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

export function verificationMatchesRevocation(
  event: Pick<
    IdentityValidityEvent,
    "verificationId" | "source" | "createdAt" | "validityStatus"
  >,
  verificationId: string,
  verification?: { status: string; revokedAt: string | null }
): boolean {
  return (
    event.verificationId === verificationId ||
    (event.source !== "chain" &&
      event.validityStatus === "revoked" &&
      verification?.status === "revoked" &&
      verification.revokedAt !== null &&
      verification.revokedAt <= event.createdAt)
  );
}

interface AttestationResolution {
  actorId: string;
  evidenceReference: string;
  issuanceId: string;
  registryEntry: RegistryEntry;
  txHash: string;
  verificationId: string;
}

export async function resolveAttestationReconciliation(
  input: AttestationResolution,
  tx: DbExecutor
) {
  const issuance = await getBlockchainAttestationById(input.issuanceId, tx);
  if (!issuance) {
    return { result: "not_found" } as const;
  }
  const { chainAttestationId, commitment } = input.registryEntry;
  if (issuance.issuedVerificationId !== input.verificationId) {
    return { result: "verification_not_found" } as const;
  }
  if (
    (issuance.txHash &&
      issuance.txHash !== input.txHash &&
      (issuance.chainAttestationId || issuance.transactionNonce === null)) ||
    issuance.issuedCommitment !== commitment ||
    (issuance.chainAttestationId &&
      issuance.chainAttestationId !== chainAttestationId)
  ) {
    return { result: "conflict" } as const;
  }

  if (
    !issuance.reconciliationReason &&
    issuance.txHash === input.txHash &&
    issuance.chainAttestationId === chainAttestationId
  ) {
    const resolution = await tx
      .select({ issuanceId: attestationReconciliationResolutions.issuanceId })
      .from(attestationReconciliationResolutions)
      .where(
        and(
          eq(attestationReconciliationResolutions.issuanceId, issuance.id),
          eq(attestationReconciliationResolutions.kind, "receipt")
        )
      )
      .get();
    if (resolution) {
      return {
        result: "resolved",
        attestation: issuance,
        alreadyResolved: true,
      } as const;
    }
  }
  if (issuance.reconciliationReason !== "receipt_unmatched") {
    return { result: "conflict" } as const;
  }
  const network = getNetworkById(issuance.networkId);
  if (
    !issuance.registryAddress ||
    network?.chainId !== issuance.chainId ||
    network.contracts.identityRegistry.toLowerCase() !==
      issuance.registryAddress ||
    !canCreateProvider(issuance.networkId)
  ) {
    return { result: "registry_unavailable" } as const;
  }

  const provider = createProvider(issuance.networkId);
  const proof = await readOperatorReceipt(issuance, provider, input);
  if (proof.result) {
    return proof;
  }
  const bound = await bindAttestationReceipt(issuance, proof, {}, tx);
  if (!bound) {
    return { result: "conflict" } as const;
  }
  await tx
    .insert(attestationReconciliationResolutions)
    .values({
      issuanceId: issuance.id,
      kind: "receipt",
      actorId: input.actorId,
      evidenceReference: input.evidenceReference,
      verificationId: input.verificationId,
      txHash: proof.txHash,
      commitment,
      chainAttestationId,
    })
    .run();
  return {
    result: "resolved",
    attestation: bound,
    alreadyResolved: false,
  } as const;
}

async function readOperatorReceipt(
  issuance: BlockchainAttestation,
  provider: ReturnType<typeof createProvider>,
  input: AttestationResolution
) {
  const { txHash, registryEntry } = input;
  try {
    const status = await provider.checkTransaction(
      txHash,
      issuance.walletAddress
    );
    if (
      status.failed ||
      (status.attestationId !== undefined &&
        String(status.attestationId) !== registryEntry.chainAttestationId)
    ) {
      return { result: "conflict" } as const;
    }
    if (!status.confirmed || status.attestationId === undefined) {
      return { result: "registry_evidence_required" } as const;
    }
    const call = await provider.validateAttestationTransaction({
      txHash,
      userAddress: issuance.walletAddress,
    });
    if (call.verdict === "valid") {
      if (
        call.commitment !== registryEntry.commitment ||
        (issuance.permitDeadline !== null &&
          call.deadline !== issuance.permitDeadline)
      ) {
        return { result: "conflict" } as const;
      }
    } else {
      if (!status.blockHash) {
        return { result: "registry_evidence_required" } as const;
      }
      const active = await provider.getAttestationStatus(
        issuance.walletAddress,
        status.blockHash
      );
      if (
        !active.isAttested ||
        active.proofSetHash.toLowerCase() !== registryEntry.commitment ||
        active.attestationId !== status.attestationId
      ) {
        return { result: "conflict" } as const;
      }
    }
    return {
      txHash,
      ...registryEntry,
      blockNumber: status.blockNumber ?? null,
      transaction: call.verdict === "valid" ? call.transaction : undefined,
    } satisfies IssuanceReceipt;
  } catch (error) {
    logger.warn(
      { issuanceId: issuance.id, error },
      "Could not read the issuing transaction for reconciliation"
    );
    return { result: "registry_unavailable" } as const;
  }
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
        eq(
          blockchainAttestations.registryAddress,
          input.registryAddress.toLowerCase()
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
  executor: DbExecutor = db,
  transaction?: IssuanceReceipt["transaction"]
): Promise<boolean> {
  return Boolean(
    await updateIssuanceBinding(
      id,
      { kind: "submission", txHash, transaction },
      {
        status: "submitted",
        submittedAt: sql`coalesce(${blockchainAttestations.submittedAt}, ${isoTimestampNow})`,
      },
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
        eq(blockchainAttestations.status, "submitted"),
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
