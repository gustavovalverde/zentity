import "server-only";

import type { OnChainConsentReceipt } from "@/lib/blockchain/attestation/providers";
import type {
  IdentityValidityEvent,
  ValidityEventKind,
  ValidityStatus,
  ValidityTransitionSource,
} from "@/lib/db/schema/identity";

import { and, eq } from "drizzle-orm";
import { getAddress } from "viem";

import { type DbExecutor, db } from "@/lib/db/connection";
import {
  confirmLegacyAttestationFromReceipt,
  holdUnmatchedAttestationReceipt,
  recordReceiptRegistryEvidence,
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

export async function recordChainAttestationConfirmed(args: {
  attestation: BlockchainAttestation;
  chainAttestationId: string;
  commitment: string;
  blockNumber: number | null;
  txHash?: string;
  consent?: OnChainConsentReceipt | null;
}): Promise<{
  status: "confirmed" | "revocation_pending" | "revoked" | "unmatched" | "held";
  eventCreated: boolean;
}> {
  const result = await db.transaction(async (tx) => {
    let issued = await tx
      .select()
      .from(blockchainAttestations)
      .where(eq(blockchainAttestations.id, args.attestation.id))
      .get();
    if (!issued) {
      return { status: "unmatched", event: null } as const;
    }
    if (
      issued.txHash &&
      issued.txHash !== args.txHash &&
      (args.txHash || !issued.chainAttestationId)
    ) {
      if (args.txHash && !issued.chainAttestationId) {
        await holdUnmatchedAttestationReceipt(issued.id, issued.txHash, tx);
      }
      return { status: "unmatched", event: null } as const;
    }
    const receipt = args.txHash
      ? {
          commitment: args.commitment,
          chainAttestationId: args.chainAttestationId,
          txHash: args.txHash,
          blockNumber: args.blockNumber,
        }
      : null;
    if (
      receipt &&
      issued.txHash === receipt.txHash &&
      !(issued.issuedVerificationId && issued.issuedCommitment)
    ) {
      const confirmed = await confirmLegacyAttestationFromReceipt(
        issued,
        receipt,
        tx
      );
      if (!confirmed) {
        return { status: "unmatched", event: null } as const;
      }
      if (!confirmed.issuedVerificationId) {
        return { status: "held", event: null } as const;
      }
      issued = confirmed;
    }

    const verificationId = issued.issuedVerificationId;
    if (
      !verificationId ||
      issued.issuedCommitment !== args.commitment ||
      (issued.chainAttestationId &&
        issued.chainAttestationId !== args.chainAttestationId)
    ) {
      return { status: "unmatched", event: null } as const;
    }
    if (issued.status === "revoked" && issued.chainAttestationId) {
      return { status: "revoked", event: null } as const;
    }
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
      return { status: "unmatched", event: null } as const;
    }
    if (
      receipt &&
      !issued.chainAttestationId &&
      issued.txHash === receipt.txHash
    ) {
      await recordReceiptRegistryEvidence(issued, receipt, tx);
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
        chainAttestationId: args.chainAttestationId,
        blockNumber: args.blockNumber,
        ...(args.txHash && { txHash: args.txHash }),
        errorMessage: null,
        ...(issued.reconciliationReason === "receipt_unmatched" && {
          reconciliationReason: null,
        }),
      })
      .where(eq(blockchainAttestations.id, issued.id))
      .run();

    if (args.consent) {
      await upsertAttestationEvidence(
        {
          userId: issued.userId,
          verificationId,
          consentReceipt: args.consent.signature,
          consentScope: `0x${args.consent.attributeMask.toString(16).padStart(2, "0")}`,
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
      sourceEventId: `${shouldRevoke ? "late-attestation" : "attestation"}:${issued.id}`,
      sourceNetwork: issued.networkId,
      sourceBlockNumber: args.blockNumber,
      reason: shouldRevoke
        ? "blockchain_attestation_no_longer_authorized"
        : "blockchain_attestation_confirmed",
    });
    return { status, event } as const;
  });
  if (result.event) {
    drainValidityEvent(result.event.event.id, result.event.event.eventKind);
  }
  return { status: result.status, eventCreated: Boolean(result.event) };
}
