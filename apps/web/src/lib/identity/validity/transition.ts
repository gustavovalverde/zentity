import "server-only";

import type {
  IdentityValidityEvent,
  ValidityEventKind,
  ValidityStatus,
  ValidityTransitionSource,
} from "@/lib/db/schema/identity";

import { and, eq, inArray, sql } from "drizzle-orm";
import { getAddress } from "viem";

import { type DbExecutor, db } from "@/lib/db/connection";
import {
  type AttestationReceipt,
  updateIssuanceBinding,
} from "@/lib/db/queries/attestation";
import { revokeUnsupportedHumanityCredentialStatuses } from "@/lib/db/queries/humanity";
import {
  appendIdentityValidityEvent,
  getIdentityValiditySnapshot,
  upsertIdentityValiditySnapshot,
} from "@/lib/db/queries/identity-validity";
import { isoTimestampNow, walletAddresses } from "@/lib/db/schema/auth";
import {
  type BlockchainAttestation,
  blockchainAttestations,
  identityVerifications,
} from "@/lib/db/schema/identity";
import {
  OIDC4VCI_REVOKED_STATUS,
  OIDC4VCI_UNPUBLISHED_STATUSES,
  OIDC4VCI_VALID_STATUS,
  oidc4vciIssuedCredentials,
} from "@/lib/db/schema/oidc-credentials";
import { logError } from "@/lib/logging/error-logger";

import {
  deliverPendingValidityDeliveries,
  scheduleValidityDeliveries,
} from "./delivery";
import {
  currentVerificationStatus,
  resolveVerificationExpiry,
} from "./freshness-deadline";

interface ValiditySnapshotInput {
  effectiveVerificationId?: string | null;
  freshnessCheckedAt?: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
  revokedReason: string | null;
  validityStatus: ValidityStatus;
  verificationExpiresAt?: string | null;
}

interface ValidityTransitionArgs {
  bundleSnapshot?: ValiditySnapshotInput;
  eventKind: ValidityEventKind;
  executor?: DbExecutor;
  expectedVerification?: { id: string | null; expiresAt: string | null };
  occurredAt?: string;
  reason?: string | null;
  registryOnly?: boolean;
  source: ValidityTransitionSource;
  sourceBlockNumber?: number | null;
  sourceEventId?: string | null;
  sourceNetwork?: string | null;
  triggeredBy?: string | null;
  userId: string;
  verificationId?: string | null;
}

interface ValidityTransitionResult {
  deliveries: Awaited<ReturnType<typeof scheduleValidityDeliveries>>;
  event: IdentityValidityEvent;
}

function persistValidityTransition(
  args: ValidityTransitionArgs
): Promise<IdentityValidityEvent | null> {
  // The event and the snapshot must land together, so a caller without its own
  // transaction gets one.
  return args.executor
    ? writeValidityTransition(args, args.executor)
    : db.transaction((tx) => writeValidityTransition(args, tx));
}

async function writeValidityTransition(
  args: ValidityTransitionArgs,
  executor: DbExecutor
): Promise<IdentityValidityEvent | null> {
  const currentSnapshot = await getIdentityValiditySnapshot(
    args.userId,
    executor
  );
  if (
    args.expectedVerification &&
    (currentSnapshot?.validityStatus !== "verified" ||
      currentSnapshot.effectiveVerificationId !==
        args.expectedVerification.id ||
      resolveVerificationExpiry(currentSnapshot) !==
        args.expectedVerification.expiresAt)
  ) {
    return null;
  }
  const nextSnapshot = args.bundleSnapshot ?? currentSnapshot;

  if (!(nextSnapshot || args.registryOnly)) {
    throw new Error(
      `Cannot apply validity transition without a bundle snapshot for user ${args.userId}`
    );
  }

  const validityStatus = currentVerificationStatus(
    nextSnapshot,
    args.occurredAt ? Date.parse(args.occurredAt) : undefined
  );
  const event = await appendIdentityValidityEvent(
    {
      eventKind: args.eventKind,
      reason: args.reason,
      source: args.source,
      sourceBlockNumber: args.sourceBlockNumber,
      sourceEventId: args.sourceEventId,
      sourceNetwork: args.sourceNetwork,
      triggeredBy: args.triggeredBy,
      userId: args.userId,
      validityStatus,
      verificationId: args.verificationId,
      createdAt: args.occurredAt,
    },
    executor
  );

  // A replayed source event changes nothing, snapshot included.
  if (event && args.bundleSnapshot) {
    await upsertIdentityValiditySnapshot(
      {
        effectiveVerificationId:
          args.bundleSnapshot.effectiveVerificationId ?? null,
        freshnessCheckedAt: args.bundleSnapshot.freshnessCheckedAt ?? null,
        verificationExpiresAt:
          args.bundleSnapshot.verificationExpiresAt ?? null,
        userId: args.userId,
        validityStatus: args.bundleSnapshot.validityStatus,
        revokedAt: args.bundleSnapshot.revokedAt,
        revokedBy: args.bundleSnapshot.revokedBy,
        revokedReason: args.bundleSnapshot.revokedReason,
      },
      executor
    );
  }

  const invalidatesIssuedCredentials =
    args.eventKind === "superseded" ||
    (args.eventKind === "stale" && validityStatus === "stale");
  if (event && (invalidatesIssuedCredentials || args.eventKind === "revoked")) {
    const statuses = invalidatesIssuedCredentials
      ? [...OIDC4VCI_UNPUBLISHED_STATUSES, OIDC4VCI_VALID_STATUS]
      : OIDC4VCI_UNPUBLISHED_STATUSES;
    await executor
      .update(oidc4vciIssuedCredentials)
      .set({
        status: OIDC4VCI_REVOKED_STATUS,
        revokedAt: new Date(event.createdAt),
      })
      .where(
        and(
          eq(oidc4vciIssuedCredentials.userId, args.userId),
          inArray(oidc4vciIssuedCredentials.status, statuses)
        )
      )
      .run();
  }

  if (event && args.eventKind === "revoked") {
    await revokeUnsupportedHumanityCredentialStatuses(
      event.createdAt,
      executor,
      args.userId
    );
  }

  return event;
}

/**
 * Records a validity transition, schedules its deliveries, and drains them in
 * the background.
 *
 * A transition with a `sourceEventId` is idempotent through the
 * (source, sourceNetwork, sourceEventId) unique index: replaying one records
 * nothing and resolves to null. A transition without a `sourceEventId` always
 * records.
 */
export async function recordValidityTransition(
  args: ValidityTransitionArgs & {
    expectedVerification?: undefined;
    sourceEventId?: null | undefined;
  }
): Promise<ValidityTransitionResult>;
export async function recordValidityTransition(
  args: ValidityTransitionArgs
): Promise<ValidityTransitionResult | null>;
export async function recordValidityTransition(
  args: ValidityTransitionArgs
): Promise<ValidityTransitionResult | null> {
  const event = await persistValidityTransition(args);
  if (!event) {
    return null;
  }
  const deliveries = await scheduleValidityDeliveries(event.id, args.executor, {
    ...(args.registryOnly && { registryOnly: true }),
  });

  // Drain the queued deliveries in the background. Anything that fails is
  // marked retrying with attempt-count semantics; the scheduler picks it up
  // on its next tick. We don't await here so the caller (a tRPC mutation,
  // a chain-ingest pass) returns without waiting for a Base Sepolia tx
  // receipt. The .catch() makes the promise non-floating per noFloatingPromises.
  if (!args.executor) {
    drainValidityEvent(event.id, args.eventKind);
  }

  return { event, deliveries };
}

function drainValidityEvent(eventId: string, operation: string): void {
  deliverPendingValidityDeliveries({ eventId }).catch((error: unknown) => {
    logError(error, { path: "validity.transition.drain", operation });
  });
}

export async function recordChainAttestationConfirmed(
  args: AttestationReceipt & {
    attestation: BlockchainAttestation;
  },
  tx: DbExecutor
) {
  const { attestation } = args;
  if (attestation.chainAttestationId) {
    return { status: "unmatched", eventCreated: false } as const;
  }
  const bound = await updateIssuanceBinding(attestation, args, tx);
  if (!bound) {
    return { status: "unmatched", eventCreated: false } as const;
  }
  if (!(bound.userId && bound.issuedVerificationId)) {
    await tx
      .update(blockchainAttestations)
      .set({
        status: "confirmed",
        revocationRequestedAt: bound.revocationRequestedAt ?? isoTimestampNow,
        version: sql`${blockchainAttestations.version} + 1`,
      })
      .where(eq(blockchainAttestations.id, bound.id))
      .run();
    return { status: "revocation_pending", eventCreated: false } as const;
  }
  const result = await finishAttestationConfirmation(
    bound,
    bound.userId,
    bound.issuedVerificationId,
    tx
  );
  return { status: result.status, eventCreated: Boolean(result.event) };
}

async function finishAttestationConfirmation(
  issued: BlockchainAttestation,
  userId: string,
  verificationId: string,
  tx: DbExecutor
) {
  const [snapshot, verification, link] = await Promise.all([
    getIdentityValiditySnapshot(userId, tx),
    tx
      .select({
        status: identityVerifications.status,
        userId: identityVerifications.userId,
      })
      .from(identityVerifications)
      .where(eq(identityVerifications.id, verificationId))
      .get(),
    tx
      .select({ id: walletAddresses.id })
      .from(walletAddresses)
      .where(
        and(
          eq(walletAddresses.userId, userId),
          eq(walletAddresses.address, getAddress(issued.walletAddress))
        )
      )
      .get(),
  ]);
  if (!snapshot) {
    throw new Error(
      `Cannot confirm attestation without a bundle snapshot for user ${userId}`
    );
  }
  const shouldRevoke =
    issued.revocationRequestedAt !== null ||
    snapshot.validityStatus === "revoked" ||
    verification?.status !== "verified" ||
    verification.userId !== userId ||
    !link;
  const status = shouldRevoke ? "revocation_pending" : "confirmed";
  await tx
    .update(blockchainAttestations)
    .set({
      status: "confirmed",
      confirmedAt: isoTimestampNow,
      revocationRequestedAt: shouldRevoke
        ? (issued.revocationRequestedAt ?? isoTimestampNow)
        : null,
      version: sql`${blockchainAttestations.version} + 1`,
    })
    .where(eq(blockchainAttestations.id, issued.id))
    .run();

  const event = await recordValidityTransition({
    executor: tx,
    userId,
    verificationId,
    eventKind: shouldRevoke ? "revoked" : "verified",
    source: "chain",
    sourceEventId: `${shouldRevoke ? "late-attestation" : "attestation"}:${issued.id}:${issued.confirmingBlockHash}`,
    sourceNetwork: issued.networkId,
    sourceBlockNumber: issued.blockNumber,
    reason: shouldRevoke
      ? "blockchain_attestation_no_longer_authorized"
      : "blockchain_attestation_confirmed",
  });
  return { status, event } as const;
}
