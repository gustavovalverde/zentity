import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
  IdentityValidityEvent,
} from "../schema/identity";

import {
  and,
  desc,
  eq,
  exists,
  inArray,
  isNotNull,
  isNull,
  ne,
  or,
  sql,
} from "drizzle-orm";
import { getAddress } from "viem";

import { getNetworkById } from "@/lib/blockchain/networks";
import {
  COMPLIANCE_ONCHAIN_TIERS,
  type ComplianceChecks,
  EMPTY_CHECKS,
} from "@/lib/identity/verification/compliance";
import { logger } from "@/lib/logging/logger";

import { type DbExecutor, db } from "../connection";
import { walletAddresses } from "../schema/auth";
import {
  attestationDisplayOrder,
  attestationEvidence,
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
    consentIssuanceId?: string | undefined;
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
    consentIssuanceId: args.consentIssuanceId ?? null,
    consentScope: args.consentScope ?? null,
    consentedAt,
  });
  const updates = {
    ...policy,
    ...(typeof args.proofSetHash === "string" && {
      proofSetHash: args.proofSetHash,
    }),
    ...(args.consentReceipt
      ? {
          consentReceipt: args.consentReceipt,
          consentIssuanceId: args.consentIssuanceId ?? null,
          consentedAt: now,
        }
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
  issuanceId: string,
  orphaned = false
): Promise<BlockchainAttestation | null> {
  const issuance = await getBlockchainAttestationById(issuanceId);
  if (!(issuance?.registryAddress && issuance.issuedCommitment)) {
    return null;
  }
  if (
    orphaned
      ? issuance.chainAttestationId !== null
      : issuance.status !== "revoked" || !issuance.chainAttestationId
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
          orphaned
            ? sql`true`
            : sql`(length(${blockchainAttestations.chainAttestationId}), ${blockchainAttestations.chainAttestationId})
              >= (${issuance.chainAttestationId?.length}, ${issuance.chainAttestationId})`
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

function openPermit() {
  return and(
    isNull(blockchainAttestations.chainAttestationId),
    inArray(blockchainAttestations.status, [
      "pending",
      "submitted",
      "revocation_pending",
    ])
  );
}

export async function getOpenAttestationPermit(
  userId: string,
  networkId?: string,
  executor: DbExecutor = db
): Promise<BlockchainAttestation | null> {
  return (
    (await executor
      .select()
      .from(blockchainAttestations)
      .where(
        and(
          eq(blockchainAttestations.userId, userId),
          openPermit(),
          networkId
            ? eq(blockchainAttestations.networkId, networkId)
            : undefined
        )
      )
      .get()) ?? null
  );
}

export interface RegistryWallet {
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
  return (
    (await executor
      .select()
      .from(blockchainAttestations)
      .where(
        and(
          registryWalletFilter(input),
          eq(blockchainAttestations.issuedCommitment, input.commitment),
          eq(
            blockchainAttestations.chainAttestationId,
            input.chainAttestationId
          )
        )
      )
      .get()) ?? null
  );
}

export function findExpiredAttestationPermit(
  scope: RegistryWallet & { commitment: string }
) {
  return db
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        registryWalletFilter(scope),
        eq(blockchainAttestations.issuedCommitment, scope.commitment),
        eq(blockchainAttestations.status, "expired")
      )
    )
    .get();
}

export interface AttestationReceipt {
  blockHash: string;
  blockNumber: number;
  calldataDigest: string;
  chainAttestationId: string;
  commitment: string;
  deadline: number;
  txHash: string;
}

export async function updateIssuanceBinding(
  issuance: BlockchainAttestation,
  receipt: AttestationReceipt | null,
  executor: DbExecutor
): Promise<BlockchainAttestation | null> {
  return (
    (await executor
      .update(blockchainAttestations)
      .set({
        chainAttestationId: receipt?.chainAttestationId ?? null,
        txHash: receipt?.txHash ?? null,
        blockNumber: receipt?.blockNumber ?? null,
        confirmingBlockHash: receipt?.blockHash ?? null,
        ...(receipt
          ? {}
          : {
              status: issuance.submissionHash ? "submitted" : "pending",
              confirmedAt: null,
              revokedAt: null,
            }),
      })
      .where(
        and(
          eq(blockchainAttestations.id, issuance.id),
          receipt
            ? and(
                isNull(blockchainAttestations.chainAttestationId),
                eq(blockchainAttestations.issuedCommitment, receipt.commitment),
                eq(
                  blockchainAttestations.calldataDigest,
                  receipt.calldataDigest
                ),
                eq(blockchainAttestations.permitDeadline, receipt.deadline)
              )
            : eq(
                blockchainAttestations.confirmingBlockHash,
                issuance.confirmingBlockHash ?? ""
              )
        )
      )
      .returning()
      .get()) ?? null
  );
}

export function findAttestationPermit(
  scope: RegistryWallet,
  receipt: AttestationReceipt,
  executor: DbExecutor
) {
  return executor
    .select()
    .from(blockchainAttestations)
    .where(
      and(
        registryWalletFilter(scope),
        eq(blockchainAttestations.issuedCommitment, receipt.commitment),
        eq(blockchainAttestations.calldataDigest, receipt.calldataDigest),
        eq(blockchainAttestations.permitDeadline, receipt.deadline)
      )
    )
    .get();
}

function issuingRegistry(scope: Omit<RegistryWallet, "walletAddress">) {
  return and(
    eq(blockchainAttestations.networkId, scope.networkId),
    eq(blockchainAttestations.chainId, scope.chainId),
    eq(blockchainAttestations.registryAddress, scope.registryAddress)
  );
}

export async function reopenOrphanedPermitExpirations(
  scope: Omit<RegistryWallet, "walletAddress">,
  blockTimestamp: bigint,
  executor: DbExecutor
) {
  await executor
    .update(blockchainAttestations)
    .set({
      status: sql`case when ${blockchainAttestations.submissionHash} is null then 'pending' else 'submitted' end`,
    })
    .where(
      and(
        issuingRegistry(scope),
        eq(blockchainAttestations.status, "expired"),
        sql`${blockchainAttestations.permitDeadline} >= ${Number(blockTimestamp)}`
      )
    )
    .run();
}

export async function expireAttestationPermits(
  scope: Omit<RegistryWallet, "walletAddress">,
  blockTimestamp: bigint,
  executor: DbExecutor
) {
  await executor
    .update(blockchainAttestations)
    .set({ status: "expired" })
    .where(
      and(
        issuingRegistry(scope),
        sql`${blockchainAttestations.permitDeadline} < ${Number(blockTimestamp)}`,
        openPermit()
      )
    )
    .run();
}

export async function clearOrphanedAttestationConsent(
  issuanceId: string,
  executor: DbExecutor
) {
  await executor
    .update(attestationEvidence)
    .set({
      consentReceipt: null,
      consentIssuanceId: null,
      consentScope: null,
      consentedAt: null,
    })
    .where(eq(attestationEvidence.consentIssuanceId, issuanceId))
    .run();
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
        isNull(blockchainAttestations.reconciliationReason)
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
  calldataDigest: string;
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
      (await getOpenAttestationPermit(input.userId, undefined, tx)) ||
      (await hasPendingWalletRevocation(input, tx))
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
        registryAddress: input.registryAddress.toLowerCase(),
        issuedVerificationId: input.verificationId,
        issuedCommitment: input.commitment,
        permitNonce: input.nonce.toString(),
        permitDeadline: input.deadline,
        calldataDigest: input.calldataDigest,
      })
      .run();
    return true;
  });
}

export async function recordAttestationSubmissionHint(
  id: string,
  txHash: string
) {
  await db
    .update(blockchainAttestations)
    .set({ submissionHash: txHash, status: "submitted" })
    .where(
      and(
        eq(blockchainAttestations.id, id),
        inArray(blockchainAttestations.status, ["pending", "submitted"])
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
