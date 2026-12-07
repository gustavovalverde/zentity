import "server-only";

import {
  and,
  eq,
  exists,
  gt,
  inArray,
  isNotNull,
  isNull,
  lte,
  notExists,
  or,
  type SQL,
  type SQLWrapper,
  sql,
} from "drizzle-orm";
import { cache } from "react";

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow } from "../schema/auth";
import {
  type HumanityChallenge,
  type HumanityCredential,
  humanityChallenges,
  humanityCredentials,
  identityBundles,
  identityVerifications,
} from "../schema/identity";
import {
  OIDC4VCI_PROVISIONAL_STATUS,
  OIDC4VCI_REVOKED_STATUS,
  OIDC4VCI_UNPUBLISHED_STATUSES,
  OIDC4VCI_VALID_STATUS,
  oidc4vciIssuedCredentials,
} from "../schema/oidc-credentials";
import { identityVerificationExpiry } from "./identity-validity";

// ─── Errors ──────────────────────────────────────────────────────────

export class HumanityCredentialAlreadyAttachedError extends Error {
  readonly code = "humanity_credential_already_attached";

  constructor(message = "Humanity credential is already attached") {
    super(message);
    this.name = "HumanityCredentialAlreadyAttachedError";
  }
}

// ─── Read paths ──────────────────────────────────────────────────────

type Executor = Pick<typeof db, "select">;

function activeHumanityCredentialsFilter(
  userId: string,
  now: string | SQL
): SQL {
  return and(
    eq(humanityCredentials.userId, userId),
    activeHumanityEvidence(now)
  ) as SQL;
}

function activeHumanityEvidence(now: string | SQL) {
  return and(
    isNull(humanityCredentials.revokedAt),
    or(
      isNull(humanityCredentials.expiresAt),
      gt(humanityCredentials.expiresAt, now)
    )
  );
}

async function selectActiveHumanityCredentials(
  userId: string,
  executor: Executor
): Promise<HumanityCredential[]> {
  return await executor
    .select()
    .from(humanityCredentials)
    .where(activeHumanityCredentialsFilter(userId, new Date().toISOString()))
    .all();
}

/**
 * Cached read used by server components and auth callbacks. Always uses
 * the module-level `db`. Inside transactions, call
 * `listActiveHumanityCredentials(userId, executor)` directly.
 */
export const getActiveHumanityCredentials = cache(
  async function getActiveHumanityCredentials(
    userId: string
  ): Promise<HumanityCredential[]> {
    return await selectActiveHumanityCredentials(userId, db);
  }
);

export async function listActiveHumanityCredentials(
  userId: string,
  executor: Executor
): Promise<HumanityCredential[]> {
  return await selectActiveHumanityCredentials(userId, executor);
}

export async function retireHumanityCredentials(
  userId: string,
  revokedAt: string,
  executor: DbExecutor
): Promise<void> {
  await executor
    .update(humanityCredentials)
    .set({ revokedAt, updatedAt: revokedAt })
    .where(
      and(
        eq(humanityCredentials.userId, userId),
        isNull(humanityCredentials.revokedAt)
      )
    )
    .run();
}

// ─── Challenge lifecycle ─────────────────────────────────────────────

export async function createHumanityChallenge(args: {
  expiresAt: string;
  id: string;
  nonce: string;
  provider: string;
  userId: string;
}): Promise<HumanityChallenge> {
  const row = await db
    .insert(humanityChallenges)
    .values(args)
    .returning()
    .get();
  if (!row) {
    throw new Error("Failed to create humanity challenge");
  }
  return row;
}

/**
 * Marks a matching, unexpired, unconsumed challenge consumed in one statement.
 * Returns null when no such challenge exists, so a challenge is consumed once.
 */
export async function consumeHumanityChallenge(args: {
  id: string;
  nonce: string;
  provider: string;
  userId: string;
}): Promise<HumanityChallenge | null> {
  const now = new Date().toISOString();
  const row = await db
    .update(humanityChallenges)
    .set({ consumedAt: now })
    .where(
      and(
        eq(humanityChallenges.id, args.id),
        eq(humanityChallenges.userId, args.userId),
        eq(humanityChallenges.provider, args.provider),
        eq(humanityChallenges.nonce, args.nonce),
        isNull(humanityChallenges.consumedAt),
        gt(humanityChallenges.expiresAt, now)
      )
    )
    .returning()
    .get();

  return row ?? null;
}

// ─── Attach / detach ─────────────────────────────────────────────────

export async function attachHumanityCredential(args: {
  expiresAt?: string | null;
  provider: string;
  providerMetadata?: Record<string, unknown> | null;
  providerSubjectHash: string;
  providerSubjectKind: string;
  userId: string;
}): Promise<HumanityCredential> {
  return await db.transaction(async (tx) => {
    const existingSubject = await tx
      .select()
      .from(humanityCredentials)
      .where(
        and(
          eq(humanityCredentials.provider, args.provider),
          eq(humanityCredentials.providerSubjectHash, args.providerSubjectHash),
          isNull(humanityCredentials.revokedAt)
        )
      )
      .limit(1)
      .get();

    if (existingSubject) {
      if (existingSubject.userId !== args.userId) {
        throw new HumanityCredentialAlreadyAttachedError();
      }
      return existingSubject;
    }

    const existingProvider = await tx
      .select()
      .from(humanityCredentials)
      .where(
        and(
          eq(humanityCredentials.userId, args.userId),
          eq(humanityCredentials.provider, args.provider),
          isNull(humanityCredentials.revokedAt)
        )
      )
      .limit(1)
      .get();

    if (existingProvider) {
      throw new HumanityCredentialAlreadyAttachedError(
        "Humanity provider is already attached"
      );
    }

    const row = await tx
      .insert(humanityCredentials)
      .values({
        userId: args.userId,
        provider: args.provider,
        providerSubjectHash: args.providerSubjectHash,
        providerSubjectKind: args.providerSubjectKind,
        providerMetadata: args.providerMetadata ?? null,
        expiresAt: args.expiresAt ?? null,
      })
      .returning()
      .get();
    if (!row) {
      throw new Error("Failed to attach humanity credential");
    }
    return row;
  });
}

export async function detachHumanityCredential(args: {
  provider: string;
  userId: string;
}): Promise<number> {
  return await db.transaction(async (tx) => {
    const now = new Date().toISOString();
    const result = await tx
      .update(humanityCredentials)
      .set({ revokedAt: now, updatedAt: now })
      .where(
        and(
          eq(humanityCredentials.userId, args.userId),
          eq(humanityCredentials.provider, args.provider),
          isNull(humanityCredentials.revokedAt)
        )
      )
      .run();

    if (result.rowsAffected > 0) {
      await revokeUnsupportedHumanityCredentialStatuses(now, tx, args.userId);
    }
    return result.rowsAffected;
  });
}

function revokedIdentity(userId: SQLWrapper | string, executor: DbExecutor) {
  return executor
    .select({ userId: identityBundles.userId })
    .from(identityBundles)
    .where(
      and(
        eq(identityBundles.userId, userId),
        eq(identityBundles.validityStatus, "revoked")
      )
    );
}

export async function revokeUnsupportedHumanityCredentialStatuses(
  now: string,
  executor: DbExecutor = db,
  userId?: string
): Promise<void> {
  const credential = oidc4vciIssuedCredentials;
  const activeEvidence = executor
    .select({ id: humanityCredentials.id })
    .from(humanityCredentials)
    .where(
      and(
        eq(humanityCredentials.id, credential.humanityEvidenceId),
        eq(humanityCredentials.userId, credential.userId),
        activeHumanityEvidence(now)
      )
    );
  const identityRevoked = exists(revokedIdentity(credential.userId, executor));
  // An untracked status can depend on evidence only while it was attached.
  const issuedAt = sql`strftime('%Y-%m-%dT%H:%M:%fZ', ${credential.createdAt} / 1000.0, 'unixepoch')`;
  const { attachedAt, expiresAt, revokedAt } = humanityCredentials;
  const lostAt = sql`coalesce(min(${expiresAt}, ${revokedAt}), ${expiresAt}, ${revokedAt})`;
  const lostEvidence = executor
    .select({ id: humanityCredentials.id })
    .from(humanityCredentials)
    .where(
      and(
        eq(humanityCredentials.userId, credential.userId),
        or(
          identityRevoked,
          and(
            lte(attachedAt, issuedAt),
            lte(issuedAt, lostAt),
            lte(lostAt, now)
          )
        )
      )
    );

  await executor
    .update(credential)
    .set({ status: OIDC4VCI_REVOKED_STATUS, revokedAt: new Date(now) })
    .where(
      and(
        inArray(credential.status, [
          ...OIDC4VCI_UNPUBLISHED_STATUSES,
          OIDC4VCI_VALID_STATUS,
        ]),
        userId === undefined ? undefined : eq(credential.userId, userId),
        or(
          and(
            isNotNull(credential.humanityEvidenceId),
            or(notExists(activeEvidence), identityRevoked)
          ),
          and(
            eq(credential.status, OIDC4VCI_VALID_STATUS),
            isNull(credential.humanityEvidenceId),
            isNull(credential.humanityIndependent),
            exists(lostEvidence)
          )
        )
      )
    )
    .run();
}

export type CredentialHumanityEvidence = Pick<
  HumanityCredential,
  "id" | "updatedAt" | "expiresAt"
>;

export interface CredentialDocumentEvidence {
  expiresAt: string;
  verificationId: string;
}

export async function bindCredentialEvidence(args: {
  documentEvidence: CredentialDocumentEvidence;
  humanityEvidence: CredentialHumanityEvidence | null;
  statusListId: string;
  statusListIndex: number;
  userId: string;
}): Promise<boolean> {
  const {
    documentEvidence,
    humanityEvidence,
    userId,
    statusListId,
    statusListIndex,
  } = args;
  const credential = oidc4vciIssuedCredentials;
  const currentHumanity =
    humanityEvidence &&
    db
      .select({ id: humanityCredentials.id })
      .from(humanityCredentials)
      .where(
        and(
          eq(humanityCredentials.id, humanityEvidence.id),
          eq(humanityCredentials.updatedAt, humanityEvidence.updatedAt),
          humanityEvidence.expiresAt === null
            ? isNull(humanityCredentials.expiresAt)
            : eq(humanityCredentials.expiresAt, humanityEvidence.expiresAt),
          activeHumanityCredentialsFilter(userId, isoTimestampNow)
        )
      );
  const currentDocument = db
    .select({ userId: identityBundles.userId })
    .from(identityBundles)
    .innerJoin(
      identityVerifications,
      eq(identityVerifications.id, identityBundles.effectiveVerificationId)
    )
    .where(
      and(
        eq(identityBundles.userId, userId),
        eq(
          identityBundles.effectiveVerificationId,
          documentEvidence.verificationId
        ),
        eq(identityBundles.validityStatus, "verified"),
        eq(identityVerificationExpiry, documentEvidence.expiresAt),
        gt(identityVerificationExpiry, isoTimestampNow)
      )
    );

  // Recheck both evidence snapshots in the write so a concurrent transition
  // either denies issuance or revokes the already-bound entry.
  const result = await db
    .update(credential)
    .set({
      humanityEvidenceId: humanityEvidence?.id ?? null,
      humanityIndependent: humanityEvidence === null ? true : null,
    })
    .where(
      and(
        eq(credential.userId, userId),
        eq(credential.statusListId, statusListId),
        eq(credential.statusListIndex, statusListIndex),
        eq(credential.status, OIDC4VCI_PROVISIONAL_STATUS),
        currentHumanity ? exists(currentHumanity) : undefined,
        exists(currentDocument),
        notExists(revokedIdentity(userId, db))
      )
    )
    .run();
  return result.rowsAffected === 1;
}
