import type {
  FheStatus,
  IdentityBundle,
  IdentityJobStatus,
  IdentityVerification,
  IdentityVerificationDraft,
  IdentityVerificationJob,
  IdentityVerificationSession,
  NewIdentityVerification,
  NewIdentityVerificationSession,
  ValidityStatus,
  ValidityTransitionSource,
} from "../schema/identity";

import { and, asc, desc, eq, isNotNull, isNull, ne, sql } from "drizzle-orm";
// React.cache() is per-request memoization - NOT persistent across requests.
// Safe for shared computers: each HTTP request gets isolated cache scope.
import { cache } from "react";

import { POLICY_VERSION } from "@/lib/blockchain/attestation/policy";
import { resolveVerificationExpiry } from "@/lib/identity/validity/freshness-deadline";
import { recordValidityTransition } from "@/lib/identity/validity/transition";
import { computeDedupKey } from "@/lib/identity/verification/dedup";
import { selectLatestCompleteOcrProofRows } from "@/lib/identity/verification/ocr-completeness";
import {
  computeSecretBlobRef,
  secretBlobExists,
} from "@/lib/privacy/secrets/storage.server";
import {
  deleteRetiredSecretBlob,
  runSecretBlobTransaction,
} from "@/lib/privacy/secrets/uploads.server";
import { ProofType } from "@/lib/privacy/zk/proof-types";

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow } from "../schema/auth";
import { pushSubscriptions } from "../schema/ciba";
import {
  attestationEvidence,
  humanityChallenges,
  humanityCredentials,
  identityBundles,
  identityValidityEvents,
  identityVerificationDrafts,
  identityVerificationJobs,
  identityVerificationSessions,
  identityVerifications,
} from "../schema/identity";
import {
  encryptedAttributes,
  encryptedSecrets,
  proofArtifacts,
  proofSessions,
  secretWrappers,
  signedClaims,
  zkChallenges,
} from "../schema/privacy";
import { detachAttestationsForRevocation } from "./attestation";
import { retireHumanityCredentials } from "./humanity";
import { identityVerificationExpiry } from "./identity-validity";
import { deleteVaultSecrets } from "./privacy";

export function isChipVerified(v: IdentityVerification | null): boolean {
  return v?.method === "nfc_chip" && v.status === "verified";
}

interface AccountIdentity {
  bundle: IdentityBundle | null;
  effectiveVerification: IdentityVerification | null;
  groupedCredentials: IdentityVerification[];
  verificationExpiresAt: string | null;
}

export async function createIdentityVerificationSession(
  data: NewIdentityVerificationSession,
  executor: DbExecutor = db
): Promise<IdentityVerificationSession> {
  const [row] = await executor
    .insert(identityVerificationSessions)
    .values(data)
    .returning();
  if (!row) {
    throw new Error("Failed to create identity verification session");
  }
  return row;
}

export async function getIdentityVerificationSessionById(
  id: string
): Promise<IdentityVerificationSession | null> {
  const row = await db
    .select()
    .from(identityVerificationSessions)
    .where(eq(identityVerificationSessions.id, id))
    .limit(1)
    .get();
  return row ?? null;
}

export async function consumeIdentityVerificationSession(
  params: {
    id: string;
    requestId: string;
    verificationEvidence: NonNullable<
      IdentityVerificationSession["verificationEvidence"]
    >;
    verificationId: string;
  },
  executor: DbExecutor = db
): Promise<boolean> {
  const row = await executor
    .update(identityVerificationSessions)
    .set({
      requestId: params.requestId,
      verificationEvidence: params.verificationEvidence,
      status: "verified",
      consumedAt: Date.now(),
      verificationId: params.verificationId,
    })
    .where(
      and(
        eq(identityVerificationSessions.id, params.id),
        isNull(identityVerificationSessions.consumedAt)
      )
    )
    .returning({ id: identityVerificationSessions.id })
    .get();
  return Boolean(row);
}

function deriveBundleValidityStatusFromVerifications(
  verifications: readonly IdentityVerification[]
): ValidityStatus {
  if (
    verifications.some((verification) => verification.status === "verified")
  ) {
    return "verified";
  }
  if (verifications.some((verification) => verification.status === "pending")) {
    return "pending";
  }
  if (verifications.some((verification) => verification.status === "failed")) {
    return "failed";
  }
  if (verifications.some((verification) => verification.status === "revoked")) {
    return "revoked";
  }
  return "pending";
}

export async function loadIdentityBundleByUserId(
  userId: string,
  executor: DbExecutor = db
): Promise<IdentityBundle | null> {
  const row = await executor
    .select()
    .from(identityBundles)
    .where(eq(identityBundles.userId, userId))
    .limit(1)
    .get();

  return row ?? null;
}

/**
 * Profile secret is the sole bridge between verified identity and deliverable
 * identity claims — without it, identity.* OAuth scopes cannot be fulfilled.
 */
export async function hasProfileSecret(
  userId: string,
  executor: DbExecutor = db
): Promise<boolean> {
  const row = await executor
    .select({ id: encryptedSecrets.id })
    .from(encryptedSecrets)
    .innerJoin(secretWrappers, eq(secretWrappers.secretId, encryptedSecrets.id))
    .where(
      and(
        eq(encryptedSecrets.userId, userId),
        eq(encryptedSecrets.secretType, "profile")
      )
    )
    .limit(1)
    .get();

  if (!row) {
    return false;
  }

  return secretBlobExists(computeSecretBlobRef(row.id));
}

export async function getVerificationById(
  id: string,
  executor: DbExecutor = db
): Promise<IdentityVerification | null> {
  const row = await executor
    .select()
    .from(identityVerifications)
    .where(eq(identityVerifications.id, id))
    .get();
  return row ?? null;
}

export async function dedupKeyExistsForOtherUser(
  dedupKey: string,
  userId: string
): Promise<boolean> {
  const row = await db
    .select({ id: identityVerifications.id })
    .from(identityVerifications)
    .where(
      and(
        eq(identityVerifications.dedupKey, dedupKey),
        ne(identityVerifications.userId, userId),
        eq(identityVerifications.status, "verified")
      )
    )
    .get();

  return !!row;
}

export async function resolveDedupKeyForUser(args: {
  secret: string;
  userId: string;
  docNumber: string | null | undefined;
  country: string | null | undefined;
  dob: string | null | undefined;
}): Promise<{ dedupKey: string | null; duplicateForOther: boolean }> {
  if (!(args.docNumber && args.country && args.dob)) {
    return { dedupKey: null, duplicateForOther: false };
  }
  const dedupKey = computeDedupKey(
    args.secret,
    args.docNumber,
    args.country,
    args.dob
  );
  const duplicateForOther = await dedupKeyExistsForOtherUser(
    dedupKey,
    args.userId
  );
  return { dedupKey, duplicateForOther };
}

export async function deleteIdentityData(
  userId: string,
  executor?: DbExecutor & Pick<typeof db, "transaction">
): Promise<string[]> {
  const erase = async (tx: DbExecutor & Pick<typeof db, "transaction">) => {
    await detachAttestationsForRevocation(userId, tx);
    await tx
      .delete(pushSubscriptions)
      .where(eq(pushSubscriptions.userId, userId))
      .run();
    await tx
      .delete(attestationEvidence)
      .where(eq(attestationEvidence.userId, userId))
      .run();
    await tx
      .delete(humanityChallenges)
      .where(eq(humanityChallenges.userId, userId))
      .run();
    await tx
      .delete(humanityCredentials)
      .where(eq(humanityCredentials.userId, userId))
      .run();
    await tx.delete(signedClaims).where(eq(signedClaims.userId, userId)).run();
    await tx
      .delete(encryptedAttributes)
      .where(eq(encryptedAttributes.userId, userId))
      .run();
    const retiredVault = await deleteVaultSecrets([userId], tx);
    await tx
      .delete(proofArtifacts)
      .where(eq(proofArtifacts.userId, userId))
      .run();
    await tx.delete(zkChallenges).where(eq(zkChallenges.userId, userId)).run();
    await tx
      .delete(proofSessions)
      .where(eq(proofSessions.userId, userId))
      .run();
    await tx
      .delete(identityVerificationJobs)
      .where(eq(identityVerificationJobs.userId, userId))
      .run();
    await tx
      .delete(identityVerificationDrafts)
      .where(eq(identityVerificationDrafts.userId, userId))
      .run();
    await tx
      .delete(identityValidityEvents)
      .where(eq(identityValidityEvents.userId, userId))
      .run();
    await tx
      .delete(identityVerifications)
      .where(eq(identityVerifications.userId, userId))
      .run();
    await tx
      .delete(identityBundles)
      .where(eq(identityBundles.userId, userId))
      .run();
    return retiredVault;
  };
  if (executor) {
    return (await erase(executor)).blobIds;
  }
  const { blobIds } = await runSecretBlobTransaction(erase);
  for (const id of blobIds) {
    await deleteRetiredSecretBlob(id);
  }
  return blobIds;
}

export const getIdentityBundleByUserId = cache(
  async function getIdentityBundleByUserId(
    userId: string
  ): Promise<IdentityBundle | null> {
    return await loadIdentityBundleByUserId(userId);
  }
);

/**
 * Check if user has completed sign-up by verifying identity bundle exists.
 * The identity bundle is created during account creation (before FHE enrollment).
 */
export const hasCompletedSignUp = cache(async function hasCompletedSignUp(
  userId: string
): Promise<boolean> {
  const bundle = await getIdentityBundleByUserId(userId);
  return bundle !== null;
});

export const getLatestVerification = cache(async function getLatestVerification(
  userId: string
): Promise<IdentityVerification | null> {
  const row = await db
    .select()
    .from(identityVerifications)
    .where(
      and(
        eq(identityVerifications.userId, userId),
        ne(identityVerifications.status, "revoked")
      )
    )
    .orderBy(
      desc(identityVerifications.verifiedAt),
      desc(identityVerifications.createdAt)
    )
    .limit(1)
    .get();

  return row ?? null;
});

async function getVerificationsByUserId(
  userId: string,
  executor: DbExecutor = db
): Promise<IdentityVerification[]> {
  return await executor
    .select()
    .from(identityVerifications)
    .where(eq(identityVerifications.userId, userId))
    .orderBy(
      desc(identityVerifications.verifiedAt),
      desc(identityVerifications.createdAt)
    )
    .all();
}

async function selectEffectiveVerification(
  userId: string,
  verifications: readonly IdentityVerification[],
  executor: DbExecutor = db
): Promise<IdentityVerification | null> {
  if (verifications.length === 0) {
    return null;
  }

  for (const verification of verifications) {
    if (isChipVerified(verification)) {
      return verification;
    }
  }

  const [proofRows, claimRows] = await Promise.all([
    executor
      .select({
        verificationId: proofArtifacts.verificationId,
        proofSessionId: proofArtifacts.proofSessionId,
        proofType: proofArtifacts.proofType,
        policyVersion: proofArtifacts.policyVersion,
        verified: proofArtifacts.verified,
      })
      .from(proofArtifacts)
      .where(eq(proofArtifacts.userId, userId))
      .all(),
    executor
      .select({
        verificationId: signedClaims.verificationId,
        claimType: signedClaims.claimType,
      })
      .from(signedClaims)
      .where(eq(signedClaims.userId, userId))
      .all(),
  ]);

  const proofTypesByVerificationSession = new Map<
    string,
    Map<string, Set<string>>
  >();
  for (const row of proofRows) {
    if (
      !(
        row.verificationId &&
        row.proofSessionId &&
        row.verified &&
        row.policyVersion === POLICY_VERSION
      )
    ) {
      continue;
    }
    if (!proofTypesByVerificationSession.has(row.verificationId)) {
      proofTypesByVerificationSession.set(row.verificationId, new Map());
    }
    const sessionProofs =
      proofTypesByVerificationSession.get(row.verificationId) ?? new Map();
    if (!sessionProofs.has(row.proofSessionId)) {
      sessionProofs.set(row.proofSessionId, new Set());
    }
    sessionProofs.get(row.proofSessionId)?.add(row.proofType);
    proofTypesByVerificationSession.set(row.verificationId, sessionProofs);
  }

  const claimTypesByVerification = new Map<string, Set<string>>();
  for (const row of claimRows) {
    if (!row.verificationId) {
      continue;
    }
    if (!claimTypesByVerification.has(row.verificationId)) {
      claimTypesByVerification.set(row.verificationId, new Set());
    }
    claimTypesByVerification.get(row.verificationId)?.add(row.claimType);
  }

  const requiredProofs: string[] = Object.values(ProofType);
  const requiredClaims = ["ocr_result", "liveness_score", "face_match_score"];

  const hasAll = (set: Set<string> | undefined, required: string[]) =>
    required.every((item) => set?.has(item));

  for (const verification of verifications) {
    if (verification.status !== "verified") {
      continue;
    }
    const proofSessions = proofTypesByVerificationSession.get(verification.id);
    const hasCompleteProofSession = Boolean(
      proofSessions &&
        [...proofSessions.values()].some((proofs) =>
          hasAll(proofs, requiredProofs)
        )
    );
    const claims = claimTypesByVerification.get(verification.id);
    if (hasCompleteProofSession && hasAll(claims, requiredClaims)) {
      return verification;
    }
  }

  for (const verification of verifications) {
    if (verification.status === "verified") {
      return verification;
    }
  }

  return (
    verifications.find((verification) => verification.status !== "revoked") ??
    null
  );
}

function getEffectiveVerificationFromBundle(
  bundle: IdentityBundle | null,
  verifications: readonly IdentityVerification[]
): IdentityVerification | null {
  if (!bundle?.effectiveVerificationId) {
    return null;
  }

  return (
    verifications.find(
      (verification) => verification.id === bundle.effectiveVerificationId
    ) ?? null
  );
}

export async function loadAccountIdentity(
  userId: string,
  executor: DbExecutor = db
): Promise<AccountIdentity> {
  const [snapshot, groupedCredentials] = await Promise.all([
    executor
      .select({
        bundle: identityBundles,
        verificationExpiresAt: identityVerificationExpiry,
      })
      .from(identityBundles)
      .leftJoin(
        identityVerifications,
        eq(identityVerifications.id, identityBundles.effectiveVerificationId)
      )
      .where(eq(identityBundles.userId, userId))
      .get(),
    getVerificationsByUserId(userId, executor),
  ]);
  const bundle = snapshot?.bundle ?? null;

  return {
    bundle,
    effectiveVerification: getEffectiveVerificationFromBundle(
      bundle,
      groupedCredentials
    ),
    groupedCredentials,
    verificationExpiresAt: snapshot?.verificationExpiresAt ?? null,
  };
}

export const getAccountIdentity = cache(loadAccountIdentity);

export async function getIdentityDraftById(
  draftId: string
): Promise<IdentityVerificationDraft | null> {
  const row = await db
    .select()
    .from(identityVerificationDrafts)
    .where(eq(identityVerificationDrafts.id, draftId))
    .limit(1)
    .get();

  return row ?? null;
}

export async function getLatestIdentityDraftByUserId(
  userId: string
): Promise<IdentityVerificationDraft | null> {
  const row = await db
    .select()
    .from(identityVerificationDrafts)
    .where(eq(identityVerificationDrafts.userId, userId))
    .orderBy(desc(identityVerificationDrafts.updatedAt))
    .limit(1)
    .get();

  return row ?? null;
}

export async function deleteIdentityDraft(draftId: string): Promise<void> {
  await db
    .delete(identityVerificationDrafts)
    .where(eq(identityVerificationDrafts.id, draftId))
    .run();
}

export async function upsertIdentityDraft(
  data: Partial<IdentityVerificationDraft> & {
    id: string;
    userId: string;
    verificationId: string;
  }
): Promise<IdentityVerificationDraft> {
  const fields = {
    userId: data.userId,
    verificationId: data.verificationId,
    documentProcessed: data.documentProcessed ?? false,
    isDocumentValid: data.isDocumentValid ?? false,
    isDuplicateDocument: data.isDuplicateDocument ?? false,
    documentHashField: data.documentHashField ?? null,
    ageClaimHash: data.ageClaimHash ?? null,
    docValidityClaimHash: data.docValidityClaimHash ?? null,
    nationalityClaimHash: data.nationalityClaimHash ?? null,
    ocrIssues: data.ocrIssues ?? null,
    antispoofScore: data.antispoofScore ?? null,
    liveScore: data.liveScore ?? null,
    faceMatchConfidence: data.faceMatchConfidence ?? null,
  };

  const row = await db
    .insert(identityVerificationDrafts)
    .values({ ...fields, id: data.id })
    .onConflictDoUpdate({
      target: identityVerificationDrafts.id,
      set: fields,
    })
    .returning()
    .get();
  if (!row) {
    throw new Error("Failed to upsert identity draft");
  }
  return row;
}

export async function updateIdentityDraft(
  draftId: string,
  updates: Partial<IdentityVerificationDraft>
): Promise<void> {
  await db
    .update(identityVerificationDrafts)
    .set({ ...updates, updatedAt: isoTimestampNow })
    .where(eq(identityVerificationDrafts.id, draftId))
    .run();
}

export async function getIdentityVerificationJobById(
  jobId: string
): Promise<IdentityVerificationJob | null> {
  const row = await db
    .select()
    .from(identityVerificationJobs)
    .where(eq(identityVerificationJobs.id, jobId))
    .limit(1)
    .get();

  return row ?? null;
}

export async function getLatestIdentityVerificationJobForDraft(
  draftId: string
): Promise<IdentityVerificationJob | null> {
  const row = await db
    .select()
    .from(identityVerificationJobs)
    .where(eq(identityVerificationJobs.draftId, draftId))
    .orderBy(desc(identityVerificationJobs.createdAt))
    .limit(1)
    .get();

  return row ?? null;
}

export async function createIdentityVerificationJob(args: {
  id: string;
  draftId: string;
  verificationId?: string | null;
  userId: string;
  fheKeyId?: string | null;
}): Promise<void> {
  await db
    .insert(identityVerificationJobs)
    .values({
      id: args.id,
      draftId: args.draftId,
      verificationId: args.verificationId ?? null,
      userId: args.userId,
      status: "queued",
      fheKeyId: args.fheKeyId ?? null,
      attempts: 0,
    })
    .run();
}

export async function updateIdentityVerificationJobStatus(args: {
  jobId: string;
  status: IdentityJobStatus;
  error?: string | null;
  result?: string | null;
  startedAt?: string | null;
  finishedAt?: string | null;
  attempts?: number;
}): Promise<void> {
  await db
    .update(identityVerificationJobs)
    .set({
      status: args.status,
      error: args.error ?? null,
      result: args.result ?? null,
      startedAt: args.startedAt ?? null,
      finishedAt: args.finishedAt ?? null,
      attempts: args.attempts,
    })
    .where(eq(identityVerificationJobs.id, args.jobId))
    .run();
}

export async function clearVaultFheRegistration(
  userId: string,
  tx: Pick<typeof db, "delete" | "update">
): Promise<void> {
  await tx
    .update(identityBundles)
    .set({
      fheKeyId: null,
      fheStatus: null,
      fheError: null,
    })
    .where(eq(identityBundles.userId, userId))
    .run();
  await tx
    .delete(encryptedAttributes)
    .where(
      and(
        eq(encryptedAttributes.userId, userId),
        eq(encryptedAttributes.source, "web2_tfhe")
      )
    )
    .run();
}

export async function upsertIdentityBundle(
  data: {
    attestationExpiresAt?: string | null;
    effectiveVerificationId?: string | null;
    fheError?: string | null;
    fheKeyId?: string | null;
    fheStatus?: FheStatus | null;
    freshnessCheckedAt?: string | null;
    issuerId?: string | null;
    lastVerifiedAt?: string | null;
    policyVersion?: string | null;
    revokedAt?: string | null;
    revokedBy?: string | null;
    revokedReason?: string | null;
    nullifierSeed?: string | null;
    verificationExpiresAt?: string | null;
    userId: string;
    validityStatus?: ValidityStatus;
    verificationCount?: number;
    walletAddress?: string | null;
  },
  executor: DbExecutor = db
): Promise<void> {
  // Drizzle drops undefined entries from `set`, so only the supplied fields
  // change on conflict. On insert, omitted columns take their schema defaults.
  // `updatedAt` stays explicit because Drizzle rejects an empty `set` before
  // it applies `$onUpdate`, and `{ userId }` alone is a valid call.
  const { userId: _userId, ...changes } = data;

  await executor
    .insert(identityBundles)
    .values(data)
    .onConflictDoUpdate({
      target: identityBundles.userId,
      set: { ...changes, updatedAt: isoTimestampNow },
    })
    .run();
}

export async function updateIdentityBundleFheStatus(
  args: {
    userId: string;
    fheStatus: FheStatus | null;
    fheError?: string | null;
    fheKeyId: string | null;
  },
  executor: DbExecutor = db
): Promise<boolean> {
  const updated = await executor
    .update(identityBundles)
    .set({
      fheStatus: args.fheStatus ?? null,
      fheError: args.fheError ?? null,
    })
    .where(
      and(
        eq(identityBundles.userId, args.userId),
        args.fheKeyId === null
          ? isNull(identityBundles.fheKeyId)
          : eq(identityBundles.fheKeyId, args.fheKeyId)
      )
    )
    .returning({ userId: identityBundles.userId })
    .get();
  return Boolean(updated);
}

export async function updateIdentityBundleAttestationState(args: {
  userId: string;
  policyVersion?: string | null;
  issuerId?: string | null;
  attestationExpiresAt?: string | null;
}): Promise<void> {
  const updates: Partial<typeof identityBundles.$inferInsert> = {};

  if (args.policyVersion !== null) {
    updates.policyVersion = args.policyVersion;
  }
  if (args.issuerId !== null) {
    updates.issuerId = args.issuerId;
  }
  if (args.attestationExpiresAt !== null) {
    updates.attestationExpiresAt = args.attestationExpiresAt;
  }

  await db
    .update(identityBundles)
    .set({ ...updates, updatedAt: isoTimestampNow })
    .where(eq(identityBundles.userId, args.userId))
    .run();
}

export async function createVerification(
  data: Omit<NewIdentityVerification, "createdAt" | "updatedAt">,
  executor: DbExecutor = db
): Promise<void> {
  await executor.insert(identityVerifications).values(data).run();
}

export async function upsertVerification(
  data: Omit<NewIdentityVerification, "createdAt" | "updatedAt">,
  executor: DbExecutor = db
): Promise<void> {
  const { id: _id, ...updateFields } = data;
  await executor
    .insert(identityVerifications)
    .values(data)
    .onConflictDoUpdate({
      target: identityVerifications.id,
      set: updateFields,
    })
    .run();
}

function resolveBundleValidityStatus(args: {
  bundle: IdentityBundle | null;
  derivedValidityStatus: ValidityStatus;
  nextEffectiveVerificationId: string | null;
}): ValidityStatus {
  const currentValidityStatus = args.bundle?.validityStatus ?? null;

  if (
    !(currentValidityStatus === "revoked" || currentValidityStatus === "stale")
  ) {
    return args.derivedValidityStatus;
  }

  const effectiveVerificationChanged =
    (args.bundle?.effectiveVerificationId ?? null) !==
    args.nextEffectiveVerificationId;

  if (
    args.derivedValidityStatus === "verified" &&
    effectiveVerificationChanged
  ) {
    return "verified";
  }

  return currentValidityStatus;
}

async function markSupersededVerifications(
  args: {
    occurredAt: string;
    userId: string;
    verificationId: string;
  },
  executor: DbExecutor = db
): Promise<void> {
  await executor
    .update(identityVerifications)
    .set({
      supersededAt: args.occurredAt,
      supersededByVerificationId: args.verificationId,
      updatedAt: args.occurredAt,
    })
    .where(
      and(
        eq(identityVerifications.userId, args.userId),
        eq(identityVerifications.status, "verified"),
        ne(identityVerifications.id, args.verificationId)
      )
    )
    .run();

  await executor
    .update(identityVerifications)
    .set({
      supersededAt: null,
      supersededByVerificationId: null,
      updatedAt: args.occurredAt,
    })
    .where(eq(identityVerifications.id, args.verificationId))
    .run();
}

async function resolveVerificationDeadline(
  verification: IdentityVerification | null,
  executor: DbExecutor
): Promise<string | null> {
  if (!verification?.verifiedAt) {
    return null;
  }
  const identityDeadline = resolveVerificationExpiry(verification);
  if (verification.method === "nfc_chip") {
    const { verificationEvidence } = identityVerificationSessions;
    const session = await executor
      .select({ verificationEvidence })
      .from(identityVerificationSessions)
      .where(
        and(
          eq(identityVerificationSessions.userId, verification.userId),
          eq(identityVerificationSessions.verificationId, verification.id),
          isNotNull(identityVerificationSessions.consumedAt),
          // A vault recovery session cannot change the identity's deadline.
          eq(
            sql<string>`json_extract(${verificationEvidence}, '$.verifiedAt')`,
            verification.verifiedAt
          )
        )
      )
      .orderBy(asc(identityVerificationSessions.consumedAt))
      .get();
    return session?.verificationEvidence?.expiresAt ?? identityDeadline;
  }

  const proofRows = await executor
    .select({
      createdAt: proofArtifacts.createdAt,
      policyVersion: proofArtifacts.policyVersion,
      proofSessionId: proofArtifacts.proofSessionId,
      proofType: proofArtifacts.proofType,
      verificationEvidence: proofArtifacts.verificationEvidence,
    })
    .from(proofArtifacts)
    .where(
      and(
        eq(proofArtifacts.verificationId, verification.id),
        eq(proofArtifacts.verified, true)
      )
    )
    .all();
  // New ZK proofs cannot extend the lifetime of the underlying OCR checks.
  let deadline = identityDeadline;
  for (const proof of selectLatestCompleteOcrProofRows(proofRows)) {
    const expiresAt = proof.verificationEvidence?.expiresAt;
    if (expiresAt && deadline && expiresAt < deadline) {
      deadline = expiresAt;
    }
  }
  return deadline;
}

export async function reconcileIdentityBundle(
  userId: string,
  executor: DbExecutor = db
): Promise<{
  changed: boolean;
  credentialSuperseded: boolean;
  effectiveVerification: IdentityVerification | null;
  effectiveVerificationId: string | null;
  verificationExpiresAt: string | null;
  previousEffectiveVerificationId: string | null;
  previousValidityStatus: ValidityStatus | null;
  validityStatus: ValidityStatus;
}> {
  const occurredAt = new Date().toISOString();
  const [bundle, verifications] = await Promise.all([
    loadIdentityBundleByUserId(userId, executor),
    getVerificationsByUserId(userId, executor),
  ]);

  if (!bundle && verifications.length === 0) {
    return {
      changed: false,
      credentialSuperseded: false,
      effectiveVerification: null,
      effectiveVerificationId: null,
      verificationExpiresAt: null,
      previousEffectiveVerificationId: null,
      previousValidityStatus: null,
      validityStatus: "pending",
    };
  }

  const effectiveVerification = await selectEffectiveVerification(
    userId,
    verifications,
    executor
  );
  const previousEffectiveVerificationId =
    bundle?.effectiveVerificationId ?? null;
  const nextEffectiveVerificationId = effectiveVerification?.id ?? null;
  const nextNullifierSeed =
    bundle?.nullifierSeed ?? effectiveVerification?.nullifierSeed ?? null;
  const derivedValidityStatus =
    deriveBundleValidityStatusFromVerifications(verifications);
  const nextValidityStatus = resolveBundleValidityStatus({
    bundle,
    derivedValidityStatus,
    nextEffectiveVerificationId,
  });
  const nextLastVerifiedAt = effectiveVerification?.verifiedAt ?? null;
  const nextVerificationExpiresAt = await resolveVerificationDeadline(
    effectiveVerification,
    executor
  );
  const shouldRefreshFreshnessCheck =
    (bundle?.effectiveVerificationId ?? null) !== nextEffectiveVerificationId ||
    (bundle?.lastVerifiedAt ?? null) !== nextLastVerifiedAt ||
    (bundle?.validityStatus ?? null) !== nextValidityStatus;
  let nextFreshnessCheckedAt: string | null = null;
  if (effectiveVerification) {
    nextFreshnessCheckedAt = shouldRefreshFreshnessCheck
      ? occurredAt
      : (bundle?.freshnessCheckedAt ?? occurredAt);
  }
  const shouldIncrementVerificationCount =
    Boolean(effectiveVerification?.verifiedAt) &&
    (bundle?.lastVerifiedAt ?? null) !== nextLastVerifiedAt;
  const nextVerificationCount = shouldIncrementVerificationCount
    ? (bundle?.verificationCount ?? 0) + 1
    : (bundle?.verificationCount ?? 0);
  const shouldClearRevocationMetadata =
    nextValidityStatus !== "revoked" &&
    Boolean(bundle?.revokedAt || bundle?.revokedBy || bundle?.revokedReason);

  const shouldCreateBundle = !bundle;
  const shouldSyncEffectiveVerification =
    (bundle?.effectiveVerificationId ?? null) !== nextEffectiveVerificationId;
  const shouldSeedNullifier =
    !bundle?.nullifierSeed && Boolean(nextNullifierSeed);
  const shouldSyncValidityStatus =
    (bundle?.validityStatus ?? null) !== nextValidityStatus;
  const shouldSyncFreshness =
    (bundle?.lastVerifiedAt ?? null) !== nextLastVerifiedAt ||
    (bundle?.verificationExpiresAt ?? null) !== nextVerificationExpiresAt ||
    (bundle?.freshnessCheckedAt ?? null) !== nextFreshnessCheckedAt;
  const shouldSyncVerificationCount =
    (bundle?.verificationCount ?? 0) !== nextVerificationCount;
  const credentialSuperseded = Boolean(
    previousEffectiveVerificationId &&
      nextEffectiveVerificationId &&
      previousEffectiveVerificationId !== nextEffectiveVerificationId &&
      effectiveVerification?.status === "verified"
  );

  if (
    !(
      shouldCreateBundle ||
      shouldSyncEffectiveVerification ||
      shouldSeedNullifier ||
      shouldSyncValidityStatus ||
      shouldSyncFreshness ||
      shouldSyncVerificationCount ||
      shouldClearRevocationMetadata
    )
  ) {
    return {
      changed: false,
      credentialSuperseded,
      effectiveVerification,
      effectiveVerificationId: nextEffectiveVerificationId,
      verificationExpiresAt: nextVerificationExpiresAt,
      previousEffectiveVerificationId,
      previousValidityStatus: bundle?.validityStatus ?? null,
      validityStatus: nextValidityStatus,
    };
  }

  if (credentialSuperseded && nextEffectiveVerificationId) {
    await markSupersededVerifications(
      {
        occurredAt,
        userId,
        verificationId: nextEffectiveVerificationId,
      },
      executor
    );
  }

  await upsertIdentityBundle(
    {
      userId,
      validityStatus: nextValidityStatus,
      effectiveVerificationId: nextEffectiveVerificationId,
      lastVerifiedAt: nextLastVerifiedAt,
      verificationExpiresAt: nextVerificationExpiresAt,
      freshnessCheckedAt: nextFreshnessCheckedAt,
      verificationCount: nextVerificationCount,
      ...(nextNullifierSeed ? { nullifierSeed: nextNullifierSeed } : {}),
      ...(shouldClearRevocationMetadata
        ? {
            revokedAt: null,
            revokedBy: null,
            revokedReason: null,
          }
        : {}),
    },
    executor
  );

  return {
    changed: true,
    credentialSuperseded,
    effectiveVerification,
    effectiveVerificationId: nextEffectiveVerificationId,
    verificationExpiresAt: nextVerificationExpiresAt,
    previousEffectiveVerificationId,
    previousValidityStatus: bundle?.validityStatus ?? null,
    validityStatus: nextValidityStatus,
  };
}

/**
 * Check if a chip nullifier is already used by a different user.
 * Same passport cannot register on multiple accounts.
 */
export async function isNullifierUsedByOtherUser(
  chipNullifier: string,
  userId: string,
  executor: DbExecutor = db
): Promise<boolean> {
  const row = await executor
    .select({ id: identityVerifications.id })
    .from(identityVerifications)
    .where(
      and(
        eq(identityVerifications.chipNullifier, chipNullifier),
        eq(identityVerifications.status, "verified"),
        ne(identityVerifications.userId, userId)
      )
    )
    .get();
  return !!row;
}

/**
 * Cascading identity revocation.
 *
 * Steps 1-3 (verification, bundle, OID4VCI credentials) execute in a single
 * transaction. Step 4 (on-chain attestation) is best-effort — failures are
 * logged but don't roll back the DB revocation.
 */
export async function revokeIdentity(
  userId: string,
  revokedBy: string,
  reason: string,
  source: ValidityTransitionSource
): Promise<{
  eventId: string | null;
  revokedVerifications: number;
  scheduledDeliveries: number;
}> {
  const now = new Date().toISOString();
  let eventId: string | null = null;
  let revokedVerifications = 0;
  let scheduledDeliveries = 0;

  await db.transaction(async (tx) => {
    const currentBundle =
      (await tx
        .select()
        .from(identityBundles)
        .where(eq(identityBundles.userId, userId))
        .limit(1)
        .get()) ?? null;

    // Step 1: Revoke all active verifications
    const verificationResult = await tx
      .update(identityVerifications)
      .set({
        status: "revoked",
        revokedAt: now,
        revokedBy,
        revokedReason: reason,
        updatedAt: now,
      })
      .where(
        and(
          eq(identityVerifications.userId, userId),
          ne(identityVerifications.status, "revoked")
        )
      )
      .run();
    revokedVerifications = verificationResult.rowsAffected;

    // Step 2: Soft-delete active humanity credentials. Revoking the bundle
    // without revoking these would leave a row with `revokedAt is null`
    // disagreeing with the read model's `humanity.proven = false` (which
    // gates on bundle validity). Auditors can still read the row by
    // `revokedAt`; the unique-active index releases the provider slot for
    // a future re-attach.
    await retireHumanityCredentials(userId, now, tx);

    // Step 3: Clear selected credential state on the identity bundle
    let shouldRecordRevocation = false;
    if (currentBundle) {
      const bundleResult = await tx
        .update(identityBundles)
        .set({
          effectiveVerificationId: null,
          nullifierSeed: null,
          updatedAt: now,
        })
        .where(eq(identityBundles.userId, userId))
        .run();
      shouldRecordRevocation =
        bundleResult.rowsAffected > 0 &&
        currentBundle.validityStatus !== "revoked";
    } else {
      shouldRecordRevocation = verificationResult.rowsAffected > 0;
    }

    if (shouldRecordRevocation || verificationResult.rowsAffected > 0) {
      const { event, deliveries } = await recordValidityTransition({
        executor: tx,
        userId,
        verificationId: currentBundle?.effectiveVerificationId ?? null,
        eventKind: "revoked",
        source,
        triggeredBy: revokedBy,
        reason,
        occurredAt: now,
        bundleSnapshot: {
          validityStatus: "revoked",
          revokedAt: now,
          revokedBy,
          revokedReason: reason,
        },
      });
      eventId = event.id;
      scheduledDeliveries = deliveries.length;
    }
  });

  return { eventId, revokedVerifications, scheduledDeliveries };
}
