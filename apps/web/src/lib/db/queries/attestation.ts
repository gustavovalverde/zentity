import type {
  AttestationEvidenceRecord,
  BlockchainAttestation,
} from "../schema/identity";

import {
  and,
  count,
  desc,
  eq,
  exists,
  gte,
  inArray,
  isNotNull,
  isNull,
  lte,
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

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow, walletAddresses } from "../schema/auth";
import {
  attestationDisplayOrder,
  attestationEvidence,
  blockchainAttestations,
  identityBundles,
  identityVerifications,
  liveIssuanceStatuses,
  registrarMintReservations,
  registrarTransactions,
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
    policyHash?: string | null;
    policyVersion?: string | null;
    proofSetHash?: string | null | undefined;
    userId: string;
    verificationId: string;
  },
  executor: DbExecutor = db
): Promise<void> {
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
  });
  const updates = {
    ...policy,
    ...(typeof args.proofSetHash === "string" && {
      proofSetHash: args.proofSetHash,
    }),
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

export async function getCurrentMirrorComplianceLevel(
  userId: string,
  executor: DbExecutor = db
): Promise<number | null> {
  const rows = await executor
    .select({
      method: identityVerifications.method,
      checkType: verificationChecks.checkType,
      passed: verificationChecks.passed,
    })
    .from(identityBundles)
    .innerJoin(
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
    .where(
      and(
        eq(identityBundles.userId, userId),
        eq(identityBundles.validityStatus, "verified"),
        eq(identityVerifications.status, "verified"),
        sql`(${identityBundles.verificationExpiresAt} is null or julianday(${identityBundles.verificationExpiresAt}) > julianday('now'))`
      )
    )
    .all();

  const method = rows[0]?.method;
  if (!method) {
    return null;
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
  return null;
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
        isNull(blockchainAttestations.revocationRequestedAt)
      )
    );
  const row = await db.get<{ found: number }>(
    sql`select ${exists(confirmed)} as found`
  );
  return row?.found === 1;
}

function openPermit() {
  return eq(blockchainAttestations.status, "pending");
}

export function attestationDisplayStatus(attestation: BlockchainAttestation) {
  if (
    attestation.revocationRequestedAt &&
    (attestation.status === "pending" || attestation.status === "confirmed")
  ) {
    return "revocation_pending" as const;
  }
  return attestation.status === "pending" && attestation.submissionHash
    ? ("submitted" as const)
    : attestation.status;
}

export async function getOpenAttestationPermit(
  userId: string,
  scope?: Pick<RegistryWallet, "networkId" | "chainId" | "registryAddress">,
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
          scope ? issuingRegistry(scope) : undefined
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
          eq(
            blockchainAttestations.chainAttestationId,
            input.chainAttestationId
          )
        )
      )
      .get()) ?? null
  );
}

export interface AttestationReceipt {
  blockHash: string;
  blockNumber: number;
  chainAttestationId: string;
  permitHash: string;
  txHash: string;
}

export function supersedeOlderIssuances(
  scope: RegistryWallet,
  attestationId: string,
  blockNumber: number,
  executor: DbExecutor
) {
  const id = blockchainAttestations.chainAttestationId;
  return executor
    .update(blockchainAttestations)
    .set({
      status: "superseded",
      version: sql`${blockchainAttestations.version} + 1`,
    })
    .where(
      and(
        registryWalletFilter(scope),
        eq(blockchainAttestations.status, "confirmed"),
        lte(blockchainAttestations.blockNumber, blockNumber),
        sql`(length(${id}), ${id}) < (length(${attestationId}), ${attestationId})`
      )
    )
    .run();
}

export async function updateIssuanceBinding(
  issuance: BlockchainAttestation,
  receipt: AttestationReceipt | null,
  executor: DbExecutor
): Promise<BlockchainAttestation | null> {
  const id = eq(blockchainAttestations.id, issuance.id);
  if (!receipt) {
    // An unconsumed permit still needs to be recognized until its finalized deadline.
    const retainPermit = !issuance.chainAttestationId;
    return (
      (await executor
        .update(blockchainAttestations)
        .set({
          userId: null,
          revocationRequestedAt: isoTimestampNow,
          version: sql`${blockchainAttestations.version} + 1`,
          issuedCommitment: null,
          issuedVerificationId: null,
          permitNonce: null,
          permitHash: retainPermit ? issuance.permitHash : null,
          permitDeadline: retainPermit ? issuance.permitDeadline : null,
          submissionHash: null,
          consentReceipt: null,
          consentScope: null,
          txHash: null,
          confirmingBlockHash: null,
          confirmedAt: null,
          createdAt: isoTimestampNow,
        })
        .where(id)
        .returning()
        .get()) ?? null
    );
  }

  const attached = issuance.userId !== null;
  return (
    (await executor
      .update(blockchainAttestations)
      .set({
        chainAttestationId: receipt.chainAttestationId,
        txHash: attached ? receipt.txHash : null,
        blockNumber: receipt.blockNumber,
        confirmingBlockHash: attached ? receipt.blockHash : null,
        ...(attached
          ? {}
          : {
              permitHash: null,
              permitDeadline: null,
              issuedCommitment: null,
            }),
      })
      .where(
        and(
          id,
          isNull(blockchainAttestations.chainAttestationId),
          eq(blockchainAttestations.permitHash, receipt.permitHash)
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
        eq(blockchainAttestations.permitHash, receipt.permitHash)
      )
    )
    .get();
}

function issuingRegistry(scope: Omit<RegistryWallet, "walletAddress">) {
  return and(
    eq(blockchainAttestations.networkId, scope.networkId),
    eq(blockchainAttestations.chainId, scope.chainId),
    eq(
      blockchainAttestations.registryAddress,
      scope.registryAddress.toLowerCase()
    )
  );
}

export async function expireAttestationPermits(
  scope: Omit<RegistryWallet, "walletAddress">,
  blockTimestamp: bigint,
  executor: DbExecutor
) {
  const expired = and(
    issuingRegistry(scope),
    sql`${blockchainAttestations.permitDeadline} < ${Number(blockTimestamp)}`,
    openPermit()
  );
  await executor
    .delete(blockchainAttestations)
    .where(and(expired, isNull(blockchainAttestations.userId)))
    .run();
  await executor
    .update(blockchainAttestations)
    .set({
      status: "expired",
      version: sql`${blockchainAttestations.version} + 1`,
    })
    .where(expired)
    .run();
}

export function listActiveIssuanceRegistries(
  networkId: string,
  chainId: number
) {
  return db
    .selectDistinct({ registryAddress: blockchainAttestations.registryAddress })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.networkId, networkId),
        eq(blockchainAttestations.chainId, chainId),
        inArray(blockchainAttestations.status, liveIssuanceStatuses)
      )
    )
    .all();
}

export async function hasPendingWalletRevocation(
  input: RegistryWallet,
  executor: DbExecutor = db
): Promise<boolean> {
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
        inArray(blockchainAttestations.status, liveIssuanceStatuses),
        isNotNull(blockchainAttestations.revocationRequestedAt)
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
  permitHash: string;
  deadline: number;
  consentReceipt: string;
  consentScope: string;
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
      (await getOpenAttestationPermit(input.userId, input, tx)) ||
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
        permitHash: input.permitHash,
        permitDeadline: input.deadline,
        consentReceipt: input.consentReceipt,
        consentScope: input.consentScope,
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
    .set({ submissionHash: txHash })
    .where(and(eq(blockchainAttestations.id, id), openPermit()))
    .run();
}

type MintReservation = typeof registrarMintReservations.$inferSelect;
type NewMint = Pick<
  MintReservation,
  | "userId"
  | "networkId"
  | "chainId"
  | "walletAddress"
  | "tokenAddress"
  | "amount"
>;

export function getOpenMintReservation(
  userId: string,
  executor: DbExecutor = db
) {
  return executor
    .select()
    .from(registrarMintReservations)
    .where(
      and(
        eq(registrarMintReservations.userId, userId),
        eq(registrarMintReservations.status, "pending")
      )
    )
    .get();
}

export function getLatestMintReservation(userId: string) {
  return db
    .select()
    .from(registrarMintReservations)
    .where(eq(registrarMintReservations.userId, userId))
    .orderBy(
      sql`case when ${registrarMintReservations.status} = 'pending' then 0 else 1 end`,
      desc(registrarMintReservations.createdAt),
      sql`rowid desc`
    )
    .get();
}

export function createMintReservation(input: NewMint) {
  return db.transaction(async (tx) => {
    const open = await getOpenMintReservation(input.userId, tx);
    if (open) {
      return open;
    }
    const cutoff = new Date(Date.now() - 3_600_000).toISOString();
    const recent = await tx
      .select({ count: count() })
      .from(registrarMintReservations)
      .where(
        and(
          eq(registrarMintReservations.userId, input.userId),
          eq(registrarMintReservations.networkId, input.networkId),
          gte(registrarMintReservations.createdAt, cutoff),
          or(
            ne(registrarMintReservations.status, "pending"),
            exists(
              tx
                .select({ id: registrarTransactions.id })
                .from(registrarTransactions)
                .where(
                  eq(
                    registrarTransactions.mintReservationId,
                    registrarMintReservations.id
                  )
                )
            )
          )
        )
      )
      .get();
    if ((recent?.count ?? 0) >= 3) {
      return null;
    }
    return await tx
      .insert(registrarMintReservations)
      .values(input)
      .returning()
      .get();
  });
}

export async function detachAttestationsForRevocation(
  userId: string,
  tx: DbExecutor
): Promise<void> {
  const issuances = await tx
    .select()
    .from(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .all();
  for (const issuance of issuances) {
    if (
      issuance.chainAttestationId ||
      (issuance.status !== "expired" &&
        issuance.permitHash &&
        issuance.permitDeadline)
    ) {
      await updateIssuanceBinding(issuance, null, tx);
    }
  }
  await tx
    .delete(blockchainAttestations)
    .where(eq(blockchainAttestations.userId, userId))
    .run();
}
