import "server-only";

import type { OnChainConsentReceipt } from "@/lib/blockchain/attestation/providers";
import type {
  IdentityValidityEvent,
  ValidityEventKind,
  ValidityStatus,
  ValidityTransitionSource,
} from "@/lib/db/schema/identity";

import { and, eq, inArray } from "drizzle-orm";
import { getAddress } from "viem";

import { type DbExecutor, db } from "@/lib/db/connection";
import {
  type AttestationReceipt,
  clearOrphanedAttestationConsent,
  updateIssuanceBinding,
  upsertAttestationEvidence,
} from "@/lib/db/queries/attestation";
import {
  appendIdentityValidityEvent,
  getIdentityValiditySnapshot,
  upsertIdentityValiditySnapshot,
} from "@/lib/db/queries/identity-validity";
import { isoTimestampNow, walletAddresses } from "@/lib/db/schema/auth";
import {
  type BlockchainAttestation,
  blockchainAttestations,
  identityValidityDeliveries,
  identityValidityEvents,
  identityVerifications,
} from "@/lib/db/schema/identity";
import { logError } from "@/lib/logging/error-logger";

import {
  deliverPendingValidityDeliveries,
  scheduleValidityDeliveries,
} from "./delivery";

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
  occurredAt?: string;
  reason?: string | null;
  registryOnly?: boolean;
  revokedRegistryIssuanceId?: string;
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
  const nextSnapshot = args.bundleSnapshot ?? currentSnapshot;

  if (!(nextSnapshot || args.registryOnly)) {
    throw new Error(
      `Cannot apply validity transition without a bundle snapshot for user ${args.userId}`
    );
  }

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
      validityStatus: nextSnapshot?.validityStatus ?? "pending",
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
  args: ValidityTransitionArgs & { sourceEventId?: null | undefined }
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
    ...(args.revokedRegistryIssuanceId && {
      revokedRegistryIssuanceId: args.revokedRegistryIssuanceId,
    }),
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
    consent: OnChainConsentReceipt | null;
  },
  tx: DbExecutor
) {
  const { attestation } = args;
  if (attestation.chainAttestationId || !attestation.issuedVerificationId) {
    return { status: "unmatched", eventCreated: false } as const;
  }
  const bound = await updateIssuanceBinding(attestation, args, tx);
  if (!bound) {
    return { status: "unmatched", eventCreated: false } as const;
  }
  const result = await finishAttestationConfirmation(
    bound,
    attestation.issuedVerificationId,
    tx,
    args.consent
  );
  return { status: result.status, eventCreated: Boolean(result.event) };
}

export async function rewindAttestationConfirmation(
  issuance: BlockchainAttestation,
  tx: DbExecutor
) {
  const result = await updateIssuanceBinding(issuance, null, tx);
  if (!result) {
    return;
  }
  await clearOrphanedAttestationConsent(issuance.id, tx);
  const oldEvents = tx
    .select({ id: identityValidityEvents.id })
    .from(identityValidityEvents)
    .where(
      and(
        eq(identityValidityEvents.source, "chain"),
        eq(identityValidityEvents.sourceNetwork, issuance.networkId),
        inArray(identityValidityEvents.sourceEventId, [
          `attestation:${issuance.id}:${issuance.confirmingBlockHash}`,
          `late-attestation:${issuance.id}:${issuance.confirmingBlockHash}`,
        ])
      )
    );
  await tx
    .update(identityValidityDeliveries)
    .set({ status: "delivered", deliveredAt: isoTimestampNow })
    .where(
      and(
        inArray(identityValidityDeliveries.eventId, oldEvents),
        inArray(identityValidityDeliveries.status, ["pending", "retrying"])
      )
    )
    .run();
  await recordValidityTransition({
    executor: tx,
    registryOnly: true,
    userId: issuance.userId,
    verificationId: issuance.issuedVerificationId,
    source: "chain",
    sourceNetwork: issuance.networkId,
    sourceEventId: `orphaned-attestation:${issuance.id}:${issuance.confirmingBlockHash}`,
    sourceBlockNumber: issuance.blockNumber,
    eventKind: "superseded",
    reason: "blockchain_attestation_orphaned",
  });
}

async function finishAttestationConfirmation(
  issued: BlockchainAttestation,
  verificationId: string,
  tx: DbExecutor,
  consent?: OnChainConsentReceipt | null
) {
  const [snapshot, verification, link] = await Promise.all([
    getIdentityValiditySnapshot(issued.userId, tx),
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
          eq(walletAddresses.userId, issued.userId),
          eq(walletAddresses.address, getAddress(issued.walletAddress))
        )
      )
      .get(),
  ]);
  if (!snapshot) {
    throw new Error(
      `Cannot confirm attestation without a bundle snapshot for user ${issued.userId}`
    );
  }
  const shouldRevoke =
    issued.status === "revocation_pending" ||
    snapshot.validityStatus === "revoked" ||
    verification?.status !== "verified" ||
    verification.userId !== issued.userId ||
    !link;
  const status = shouldRevoke ? "revocation_pending" : "confirmed";
  await tx
    .update(blockchainAttestations)
    .set({
      status,
      confirmedAt: issued.confirmedAt ?? isoTimestampNow,
      reconciliationReason: null,
    })
    .where(eq(blockchainAttestations.id, issued.id))
    .run();

  if (consent) {
    await upsertAttestationEvidence(
      {
        userId: issued.userId,
        verificationId,
        consentReceipt: consent.signature,
        consentIssuanceId: issued.id,
        consentScope: `0x${consent.attributeMask.toString(16).padStart(2, "0")}`,
      },
      tx
    );
  }
  const event = await recordValidityTransition({
    executor: tx,
    userId: issued.userId,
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
