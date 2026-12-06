import {
  and,
  desc,
  eq,
  inArray,
  isNotNull,
  lt,
  ne,
  or,
  type SQL,
  sql,
} from "drizzle-orm";
import { cache } from "react";
import { getAddress, isAddress } from "viem";

import { deletePairwiseSubjectsForUser } from "@/lib/auth/oidc/pairwise-subject-index";
import { WALLET_EMAIL_DOMAIN } from "@/lib/auth/synthetic-email";
import {
  deleteRetiredSecretBlob,
  runSecretBlobTransaction,
} from "@/lib/privacy/secrets/uploads.server";

import { type DbExecutor, db } from "../connection";
import {
  accounts,
  sessions,
  users,
  verifications,
  walletAddresses,
} from "../schema/auth";
import { oidc4vciIssuedCredentials } from "../schema/oidc-credentials";
import { invitations } from "../schema/organization";
import { denyPendingCibaRequestsForUser } from "./ciba";
import { deleteIdentityData } from "./identity";

/**
 * Updates a user's email, derives a display name from the local part,
 * marks the address unverified, and clears the anonymous flag.
 *
 * Uses raw Drizzle instead of better-auth's API because:
 * - `auth.api.updateUser()` explicitly blocks email changes
 * - `auth.api.changeEmail()` requires an email verification flow
 *
 * Refresh the browser session with `authClient.getSession()` after the update.
 */
export async function updateUserEmail(
  userId: string,
  email: string
): Promise<void> {
  const localPart = email.split("@")[0] ?? email;
  const name = localPart.replaceAll(/[._+-]+/g, " ").trim() || localPart;

  await db
    .update(users)
    .set({
      email,
      name,
      emailVerified: false,
      isAnonymous: false,
      updatedAt: new Date(),
    })
    .where(eq(users.id, userId))
    .run();
}

/**
 * Updates a wallet user's identity: sets a wallet-derived email and
 * abbreviated address as display name, and clears the anonymous flag.
 * Same raw-Drizzle constraint as `updateUserEmail` — see its JSDoc.
 */
export async function updateUserWalletIdentity(
  userId: string,
  walletAddress: string
): Promise<void> {
  const checksummed = getAddress(walletAddress);
  const abbrev = `${checksummed.slice(0, 6)}...${checksummed.slice(-4)}`;
  const walletEmail = `${checksummed.toLowerCase().slice(2, 10)}@${WALLET_EMAIL_DOMAIN}`;

  await db
    .update(users)
    .set({
      email: walletEmail,
      name: abbrev,
      isAnonymous: false,
      updatedAt: new Date(),
    })
    .where(eq(users.id, userId))
    .run();
}

/**
 * Clears the anonymous flag without changing email/name.
 * Used when a user completes sign-up without providing an email (passkey path).
 * Same raw-Drizzle constraint as `updateUserEmail` — see its JSDoc.
 */
export async function clearAnonymousFlag(userId: string): Promise<void> {
  await db
    .update(users)
    .set({
      isAnonymous: false,
      updatedAt: new Date(),
    })
    .where(eq(users.id, userId))
    .run();
}

/** Whether the user is still anonymous, i.e. has not finished sign-up. */
export async function isUserAnonymous(userId: string): Promise<boolean> {
  const row = await db
    .select({ isAnonymous: users.isAnonymous })
    .from(users)
    .where(eq(users.id, userId))
    .get();
  return row?.isAnonymous === true;
}

export const getUserCreatedAt = cache(async function getUserCreatedAt(
  userId: string
): Promise<string | null> {
  const row = await db
    .select({ createdAt: users.createdAt })
    .from(users)
    .where(eq(users.id, userId))
    .get();

  return row?.createdAt ? row.createdAt.toISOString() : null;
});

/**
 * Check if a user has a password set via any provider that challenges
 * with one at sensitive endpoints, such as a password change.
 * Users who signed up with passkey-only or OAuth won't have a password.
 *
 * Covers both the OPAQUE provider (our PAKE flow, stores in
 * `registrationRecord`) and better-auth's built-in `credential` provider
 * (stores in `password`). Either presence means the user can be password-
 * challenged.
 */
export const userHasPassword = cache(async function userHasPassword(
  userId: string
): Promise<boolean> {
  const row = await db
    .select({
      providerId: accounts.providerId,
      registrationRecord: accounts.registrationRecord,
      password: accounts.password,
    })
    .from(accounts)
    .where(
      and(
        eq(accounts.userId, userId),
        or(
          and(
            eq(accounts.providerId, "opaque"),
            isNotNull(accounts.registrationRecord)
          ),
          and(
            eq(accounts.providerId, "credential"),
            isNotNull(accounts.password)
          )
        )
      )
    )
    .get();

  if (!row) {
    return false;
  }
  if (row.providerId === "opaque") {
    return Boolean(row.registrationRecord && row.registrationRecord.length > 0);
  }
  return Boolean(row.password && row.password.length > 0);
});

type SessionRevocation =
  | { userId: string; exceptSessionId?: string | null }
  | { tokens: string[] };

export function revokeSessions(
  scope: SessionRevocation,
  executor?: DbExecutor
): Promise<number> {
  const revoke = async (tx: DbExecutor) => {
    const revoked = await tx
      .delete(sessions)
      .where(
        "userId" in scope
          ? and(
              eq(sessions.userId, scope.userId),
              scope.exceptSessionId
                ? ne(sessions.id, scope.exceptSessionId)
                : undefined
            )
          : inArray(sessions.token, scope.tokens)
      )
      .returning({ userId: sessions.userId })
      .all();
    const users =
      "userId" in scope
        ? [scope.userId]
        : new Set(revoked.map(({ userId }) => userId));
    for (const userId of users) {
      await denyPendingCibaRequestsForUser(userId, tx);
    }
    return revoked.length;
  };
  return executor ? revoke(executor) : runSecretBlobTransaction(revoke);
}

async function deleteUsersWithVaults(where: SQL | undefined): Promise<number> {
  if (!where) {
    throw new Error("User deletion requires a filter.");
  }
  const { blobIds, deleted } = await runSecretBlobTransaction(async (tx) => {
    const owners = await tx
      .select({ id: users.id, email: users.email })
      .from(users)
      .where(where)
      .all();
    const blobIds: string[] = [];
    for (const owner of owners) {
      const ownedSessionIds = tx
        .select({ id: sessions.id })
        .from(sessions)
        .where(eq(sessions.userId, owner.id));
      const linkedAddresses = tx
        .select({ address: sql`lower(${walletAddresses.address})` })
        .from(walletAddresses)
        .where(eq(walletAddresses.userId, owner.id));
      const payload = sql`case when json_valid(${verifications.value}) then ${verifications.value} else '{}' end`;
      await tx
        .delete(verifications)
        .where(
          or(
            eq(verifications.value, owner.id),
            eq(verifications.identifier, owner.email),
            sql`json_extract(${payload}, '$.userId') = ${owner.id}`,
            and(
              sql`substr(${verifications.identifier}, 1, 5) = 'siwe:'`,
              inArray(
                sql`lower(json_extract(${payload}, '$.address'))`,
                linkedAddresses
              )
            ),
            sql`json_extract(${payload}, '$.userData.id') = ${owner.id}`,
            sql`json_extract(${payload}, '$.user.id') = ${owner.id}`,
            sql`lower(json_extract(${payload}, '$.email')) = lower(${owner.email})`,
            inArray(
              sql`json_extract(${payload}, '$.sessionId')`,
              ownedSessionIds
            ),
            and(
              inArray(
                sql`substr(${verifications.identifier}, 1, instr(${verifications.identifier}, ':') - 1)`,
                ["magic-link-proof", "account-recovery", "passkey-enrollment"]
              ),
              inArray(
                sql`substr(${verifications.identifier}, instr(${verifications.identifier}, ':') + 1)`,
                ownedSessionIds
              )
            )
          )
        )
        .run();
      await tx
        .delete(invitations)
        .where(eq(invitations.email, owner.email))
        .run();
      await tx
        .update(oidc4vciIssuedCredentials)
        .set({
          userId: null,
          status: 1,
          revokedAt: sql`coalesce(${oidc4vciIssuedCredentials.revokedAt}, ${Date.now()})`,
        })
        .where(eq(oidc4vciIssuedCredentials.userId, owner.id))
        .run();
      await deletePairwiseSubjectsForUser(owner.id, tx);
      blobIds.push(...(await deleteIdentityData(owner.id, tx)));
    }
    const result = await tx.delete(users).where(where).run();
    return { blobIds, deleted: result.rowsAffected ?? 0 };
  });
  for (const id of blobIds) {
    await deleteRetiredSecretBlob(id);
  }
  return deleted;
}

export async function eraseUser(userId: string): Promise<void> {
  await deleteUsersWithVaults(eq(users.id, userId));
}

/**
 * Reaps anonymous users older than `maxAgeMs`. Cascades sessions, accounts,
 * passkeys, wallet addresses, etc. via FK `ON DELETE CASCADE`. Used by the
 * scheduled cleanup cron to keep orphaned sign-up state bounded.
 */
export function deleteExpiredAnonymousUsers(maxAgeMs: number): Promise<number> {
  const cutoff = new Date(Date.now() - maxAgeMs);
  return deleteUsersWithVaults(
    and(eq(users.isAnonymous, true), lt(users.createdAt, cutoff))
  );
}

/**
 * Returns true if a non-anonymous user other than `excludeUserId` already
 * owns this email. Used by sign-up to detect collisions privately, before
 * any UPDATE that would surface a UNIQUE-constraint conflict.
 */
export async function emailBelongsToAnotherAccount(
  email: string,
  excludeUserId: string
): Promise<boolean> {
  const row = await db
    .select({ id: users.id })
    .from(users)
    .where(
      and(
        eq(users.email, email),
        eq(users.isAnonymous, false),
        ne(users.id, excludeUserId)
      )
    )
    .limit(1)
    .get();
  return Boolean(row);
}

/**
 * Deletes any anonymous user rows that hold a given email, excluding the
 * current user. This cleans up stale rows from previous incomplete signup
 * attempts so the email can be reused without hitting a UNIQUE constraint.
 */
export async function deleteStaleAnonymousUserByEmail(
  email: string,
  excludeUserId: string
): Promise<void> {
  await deleteUsersWithVaults(
    and(
      eq(users.email, email),
      eq(users.isAnonymous, true),
      ne(users.id, excludeUserId)
    )
  );
}

/**
 * Delete an incomplete signup (anonymous, unverified user) and all related records.
 *
 * This enables idempotent signups: if a user's previous signup attempt failed
 * midway, they can retry with the same email by deleting the incomplete state.
 *
 * Cascade behavior:
 * - Most tables (sessions, accounts, passkeys, proofArtifacts, etc.) cascade on user delete
 * - identityVerificationDrafts cascades on user delete
 *
 * Passkey note: If a passkey was registered before failure, deleting the user
 * cascade-deletes the server-side passkey record. The client-side credential
 * remains in the authenticator but becomes orphaned. On retry, a new user ID
 * is generated, so WebAuthn sees it as a different user and allows creating
 * a fresh credential. The orphaned credential is harmless but not automatically
 * cleaned from the authenticator.
 */
export async function deleteIncompleteSignup(userId: string): Promise<void> {
  // Delete the user - cascades to:
  //    - sessions, accounts, passkeys (auth)
  //    - proofArtifacts, encryptedAttributes, signedClaims, encryptedSecrets, secretWrappers (crypto)
  //    - identityBundles, identityVerifications, identityVerificationJobs (identity)
  //    - attestationEvidence, attestationState (attestation)
  await eraseUser(userId);
}

/**
 * Whether the user's own sign-up linked this wallet. Only the Sign-In with
 * Ethereum sign-up (`/sign-up/siwe/complete`) writes a `wallet_address` row,
 * after it verifies the wallet's signatures, so a row proves the user
 * controls the address.
 */
export async function isWalletLinkedToUser(
  userId: string,
  address: string
): Promise<boolean> {
  if (!isAddress(address, { strict: false })) {
    return false;
  }
  const row = await db
    .select({ id: walletAddresses.id })
    .from(walletAddresses)
    .where(
      and(
        eq(walletAddresses.userId, userId),
        eq(walletAddresses.address, getAddress(address))
      )
    )
    .limit(1)
    .get();
  return Boolean(row);
}

export async function getPrimaryWalletAddress(userId: string): Promise<{
  address: string;
  chainId: number;
} | null> {
  const row = await db
    .select({
      address: walletAddresses.address,
      chainId: walletAddresses.chainId,
      isPrimary: walletAddresses.isPrimary,
      createdAt: walletAddresses.createdAt,
    })
    .from(walletAddresses)
    .where(eq(walletAddresses.userId, userId))
    .orderBy(desc(walletAddresses.isPrimary), desc(walletAddresses.createdAt))
    .limit(1)
    .get();

  if (!row) {
    return null;
  }

  return { address: row.address, chainId: row.chainId };
}
