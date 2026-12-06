import "server-only";

import type {
  IdentityValidityDelivery,
  IdentityValidityEvent,
  ValidityDeliveryStatus,
  ValidityDeliveryTarget,
} from "@/lib/db/schema/identity";

import {
  and,
  asc,
  desc,
  eq,
  exists,
  inArray,
  isNull,
  lte,
  ne,
  notExists,
  or,
  sql,
} from "drizzle-orm";

import {
  writeMirrorCompliance,
  writeMirrorRevocation,
} from "@/lib/blockchain/attestation/mirror-writer";
import {
  canCreateProvider,
  createProvider,
} from "@/lib/blockchain/attestation/providers";
import {
  getBaseSepoliaMirrorConfig,
  getNetworkById,
} from "@/lib/blockchain/networks";
import { type DbExecutor, db } from "@/lib/db/connection";
import {
  confirmLegacyAttestationFromReceipt,
  getBlockchainAttestationById,
  getRevokedMirrorSource,
  holdRegistryIssuance,
  reconcileRegistryIssuance,
  resolveIssuanceVerificationId,
  verificationMatchesRevocation,
} from "@/lib/db/queries/attestation";
import {
  denyPendingCibaRequest,
  listPendingCibaRequestIdsByUserId,
} from "@/lib/db/queries/ciba";
import {
  createIdentityValidityDeliveries,
  getIdentityValidityEventById,
  listIdentityValidityDeliveriesForEvent,
  listProcessableIdentityValidityDeliveries,
  markIdentityValidityDeliveryDelivered,
  markIdentityValidityDeliveryRetrying,
} from "@/lib/db/queries/identity-validity";
import { isoTimestampNow } from "@/lib/db/schema/auth";
import {
  blockchainAttestations,
  identityValidityDeliveries,
  identityValidityEvents,
  identityVerifications,
} from "@/lib/db/schema/identity";
import { oidc4vciIssuedCredentials } from "@/lib/db/schema/oidc-credentials";
import {
  listRpValidityNoticeClients,
  postRpValidityNotice,
} from "@/lib/identity/validity/rp-notice";

const MAX_ATTEMPTS_BY_TARGET: Record<ValidityDeliveryTarget, number> = {
  oidc4vci_credential_status: 1,
  ciba_request_cancellation: 1,
  blockchain_attestation_revocation: 3,
  blockchain_attestation_revocation_fanout: 3,
  mirror_compliance_write: 3,
  mirror_revocation_write: 3,
  rp_validity_notice: 3,
};

const RETRY_DELAY_MS_BY_TARGET: Record<ValidityDeliveryTarget, number[]> = {
  oidc4vci_credential_status: [],
  ciba_request_cancellation: [],
  blockchain_attestation_revocation: [1000, 3000],
  blockchain_attestation_revocation_fanout: [1000, 3000],
  mirror_compliance_write: [1000, 3000],
  mirror_revocation_write: [1000, 3000],
  rp_validity_notice: [1000, 3000],
};

interface DeliveryTargetDescriptor {
  target: ValidityDeliveryTarget;
  targetKey: string;
}

function getNextAvailableAt(
  target: ValidityDeliveryTarget,
  attemptCount: number,
  now: Date
): string {
  const retryDelays = RETRY_DELAY_MS_BY_TARGET[target];
  const delayMs = retryDelays[Math.max(0, attemptCount - 1)] ?? 0;
  return new Date(now.getTime() + delayMs).toISOString();
}

function registryRevocationTargets(
  id: string,
  mirrorEnabled: boolean
): DeliveryTargetDescriptor[] {
  const targets: DeliveryTargetDescriptor[] = [
    { target: "blockchain_attestation_revocation", targetKey: id },
  ];
  if (mirrorEnabled) {
    targets.push({ target: "mirror_revocation_write", targetKey: id });
  }
  return targets;
}

const REVOCATION_BATCH_SIZE = 50;
const REGISTRY_REVOCATION = "blockchain_attestation_revocation";
const REGISTRY_REVOCATION_FANOUT = "blockchain_attestation_revocation_fanout";

async function scheduleRegistryRevocationBatch(
  event: IdentityValidityEvent,
  executor: DbExecutor
): Promise<boolean> {
  const scheduled = executor
    .select({ id: identityValidityDeliveries.id })
    .from(identityValidityDeliveries)
    .where(
      and(
        eq(identityValidityDeliveries.eventId, event.id),
        eq(identityValidityDeliveries.target, REGISTRY_REVOCATION),
        eq(identityValidityDeliveries.targetKey, blockchainAttestations.id)
      )
    );
  const revokedVerification = executor
    .select({ id: identityVerifications.id })
    .from(identityVerifications)
    .where(
      and(
        eq(
          identityVerifications.id,
          blockchainAttestations.issuedVerificationId
        ),
        eq(identityVerifications.userId, event.userId),
        eq(identityVerifications.status, "revoked"),
        lte(identityVerifications.revokedAt, event.createdAt)
      )
    );
  const rows = await executor
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.userId, event.userId),
        or(
          isNull(blockchainAttestations.issuedVerificationId),
          event.verificationId
            ? eq(
                blockchainAttestations.issuedVerificationId,
                event.verificationId
              )
            : undefined,
          event.source !== "chain" && event.validityStatus === "revoked"
            ? exists(revokedVerification)
            : undefined
        ),
        ne(blockchainAttestations.status, "revoked"),
        notExists(scheduled)
      )
    )
    .orderBy(asc(blockchainAttestations.id))
    .limit(REVOCATION_BATCH_SIZE + 1)
    .all();

  const ids = rows.slice(0, REVOCATION_BATCH_SIZE).map(({ id }) => id);
  const mirrorEnabled = Boolean(getBaseSepoliaMirrorConfig());
  await scheduleTargets(
    event,
    ids.flatMap((id) => registryRevocationTargets(id, mirrorEnabled)),
    executor
  );
  const lastId = ids.at(-1);
  if (lastId) {
    await executor
      .update(identityValidityEvents)
      .set({ registryRevocationCursor: lastId })
      .where(eq(identityValidityEvents.id, event.id))
      .run();
  }
  return rows.length > REVOCATION_BATCH_SIZE;
}

async function buildRevocationDeliveryTargets(
  userId: string,
  executor: DbExecutor
): Promise<DeliveryTargetDescriptor[]> {
  const [issuedCredentials, pendingCibaRequests, rpValidityClients] =
    await Promise.all([
      executor
        .select({ id: oidc4vciIssuedCredentials.id })
        .from(oidc4vciIssuedCredentials)
        .where(
          and(
            eq(oidc4vciIssuedCredentials.userId, userId),
            eq(oidc4vciIssuedCredentials.status, 0)
          )
        )
        .all(),
      listPendingCibaRequestIdsByUserId(userId),
      listRpValidityNoticeClients(userId),
    ]);
  return [
    ...issuedCredentials.map(({ id }) => ({
      target: "oidc4vci_credential_status" as const,
      targetKey: id,
    })),
    ...pendingCibaRequests.map((authReqId) => ({
      target: "ciba_request_cancellation" as const,
      targetKey: authReqId,
    })),
    ...rpValidityClients.map(({ clientId }) => ({
      target: "rp_validity_notice" as const,
      targetKey: clientId,
    })),
  ];
}

async function scheduleTargets(
  event: IdentityValidityEvent,
  targets: DeliveryTargetDescriptor[],
  executor: DbExecutor
): Promise<void> {
  const registryIds = targets
    .filter(({ target }) => target === REGISTRY_REVOCATION)
    .map(({ targetKey }) => targetKey);
  if (registryIds.length) {
    await executor
      .update(blockchainAttestations)
      .set({
        status: "revocation_pending",
        confirmedAt: sql`case when ${blockchainAttestations.status} = 'confirmed'
          then coalesce(${blockchainAttestations.confirmedAt}, ${blockchainAttestations.updatedAt})
          else ${blockchainAttestations.confirmedAt} end`,
        updatedAt: blockchainAttestations.updatedAt,
      })
      .where(
        and(
          inArray(blockchainAttestations.id, registryIds),
          ne(blockchainAttestations.status, "revoked")
        )
      )
      .run();
  }
  await createIdentityValidityDeliveries(
    targets.map((target) => ({
      eventId: event.id,
      userId: event.userId,
      ...target,
    })),
    executor
  );
}

async function buildMirrorComplianceWriteTargets(
  userId: string,
  sourceNetwork: string | null,
  executor: DbExecutor = db,
  issuanceId?: string
): Promise<DeliveryTargetDescriptor[]> {
  if (!getBaseSepoliaMirrorConfig()) {
    return [];
  }

  const conditions = [
    eq(blockchainAttestations.userId, userId),
    eq(blockchainAttestations.status, "confirmed"),
  ];
  if (issuanceId) {
    conditions.push(eq(blockchainAttestations.id, issuanceId));
  }
  if (sourceNetwork) {
    conditions.push(eq(blockchainAttestations.networkId, sourceNetwork));
  }

  return (
    await executor
      .select({ id: blockchainAttestations.id })
      .from(blockchainAttestations)
      .where(and(...conditions))
      .all()
  ).map((attestation) => ({
    target: "mirror_compliance_write" as const,
    targetKey: attestation.id,
  }));
}

async function buildRpValidityNoticeTargets(
  userId: string
): Promise<DeliveryTargetDescriptor[]> {
  const clients = await listRpValidityNoticeClients(userId);

  return clients.map((client) => ({
    target: "rp_validity_notice" as const,
    targetKey: client.clientId,
  }));
}

async function buildValidityChangeDeliveryTargets(
  userId: string,
  sourceNetwork: string | null,
  executor: DbExecutor = db,
  issuanceId?: string
): Promise<DeliveryTargetDescriptor[]> {
  const [rpValidityTargets, mirrorComplianceTargets] = await Promise.all([
    buildRpValidityNoticeTargets(userId),
    buildMirrorComplianceWriteTargets(
      userId,
      sourceNetwork,
      executor,
      issuanceId
    ),
  ]);

  return [...rpValidityTargets, ...mirrorComplianceTargets];
}

export async function scheduleValidityDeliveries(
  eventId: string,
  executor?: DbExecutor,
  options: { registryOnly?: boolean; revokedRegistryIssuanceId?: string } = {}
): Promise<IdentityValidityDelivery[]> {
  if (!executor) {
    return await db.transaction((tx) =>
      scheduleValidityDeliveries(eventId, tx, options)
    );
  }
  const { registryOnly, revokedRegistryIssuanceId } = options;
  const event = await getIdentityValidityEventById(eventId, executor);
  if (!event) {
    throw new Error(
      `Cannot schedule validity deliveries for missing event ${eventId}`
    );
  }

  let targets: DeliveryTargetDescriptor[] = [];

  switch (event.eventKind) {
    case "revoked":
      if (
        event.source === "chain" &&
        event.sourceEventId?.startsWith("late-attestation:")
      ) {
        const targetKey = event.sourceEventId.slice("late-attestation:".length);
        targets = registryRevocationTargets(
          targetKey,
          Boolean(getBaseSepoliaMirrorConfig())
        );
      } else {
        if (
          !registryOnly &&
          (event.source !== "chain" || event.validityStatus === "revoked")
        ) {
          targets = await buildRevocationDeliveryTargets(
            event.userId,
            executor
          );
        }
        if (revokedRegistryIssuanceId) {
          targets.push(
            ...registryRevocationTargets(
              revokedRegistryIssuanceId,
              Boolean(getBaseSepoliaMirrorConfig())
            )
          );
        }
        if (await scheduleRegistryRevocationBatch(event, executor)) {
          targets.push({
            target: REGISTRY_REVOCATION_FANOUT,
            targetKey: event.id,
          });
        }
      }
      break;
    case "verified":
    case "stale":
    case "superseded":
      targets = await buildValidityChangeDeliveryTargets(
        event.userId,
        event.source === "chain" ? event.sourceNetwork : null,
        executor,
        event.source === "chain" &&
          event.sourceEventId?.startsWith("attestation:")
          ? event.sourceEventId.slice("attestation:".length)
          : undefined
      );
      break;
    case "failed":
      targets = [];
      break;
    default: {
      const unreachableEventKind: never = event.eventKind;
      throw new Error(
        `Unsupported identity validity event kind: ${unreachableEventKind}`
      );
    }
  }

  await scheduleTargets(event, targets, executor);

  return await listIdentityValidityDeliveriesForEvent(eventId, executor);
}

async function deliverOidc4vciCredentialStatus(
  delivery: IdentityValidityDelivery
): Promise<void> {
  await db
    .update(oidc4vciIssuedCredentials)
    .set({
      status: 1,
      revokedAt: new Date(),
    })
    .where(
      and(
        eq(oidc4vciIssuedCredentials.id, delivery.targetKey),
        eq(oidc4vciIssuedCredentials.status, 0)
      )
    )
    .run();
}

async function deliverCibaRequestCancellation(
  delivery: IdentityValidityDelivery
): Promise<void> {
  await denyPendingCibaRequest(delivery.targetKey);
}

const deferredDeliveries = {
  awaiting_permit: {
    delay: 15_000,
    message: "Waiting for the outstanding attestation permit",
  },
  reconciliation: {
    delay: 60_000,
    message: "Waiting for attestation reconciliation",
  },
  registry_revocation_pending: {
    delay: 15_000,
    message: "Waiting for the issuing registry revocation",
  },
  continue_fanout: {
    delay: 0,
    message: "More attestation revocations to schedule",
  },
};

type DeferredDelivery = keyof typeof deferredDeliveries;

async function getPendingRegistryRevocation(
  delivery: IdentityValidityDelivery,
  executor: DbExecutor
) {
  const activeDelivery = await executor
    .select({ id: identityValidityDeliveries.id })
    .from(identityValidityDeliveries)
    .where(
      and(
        eq(identityValidityDeliveries.id, delivery.id),
        inArray(identityValidityDeliveries.status, ["pending", "retrying"])
      )
    )
    .get();
  if (!activeDelivery) {
    return null;
  }
  const issuance = await getBlockchainAttestationById(
    delivery.targetKey,
    executor
  );
  return issuance?.status === "revocation_pending" ? issuance : null;
}

async function markRegistryIssuanceRevoked(
  issuanceId: string,
  verificationId: string,
  executor: DbExecutor
): Promise<void> {
  await executor
    .update(blockchainAttestations)
    .set({
      status: "revoked",
      issuedVerificationId: verificationId,
      revokedAt: isoTimestampNow,
      reconciliationReason: null,
    })
    .where(eq(blockchainAttestations.id, issuanceId))
    .run();
}

async function deliverBlockchainAttestationRevocation(
  delivery: IdentityValidityDelivery
): Promise<DeferredDelivery | undefined> {
  const attestation = await getPendingRegistryRevocation(delivery, db);
  if (!attestation) {
    return;
  }

  const network = getNetworkById(attestation.networkId);
  if (
    !attestation.registryAddress ||
    network?.chainId !== attestation.chainId ||
    network.contracts.identityRegistry.toLowerCase() !==
      attestation.registryAddress ||
    !canCreateProvider(attestation.networkId)
  ) {
    await holdRegistryIssuance(
      attestation.id,
      "registry_unavailable",
      db,
      "revocation_pending"
    );
    return "reconciliation";
  }

  const provider = createProvider(attestation.networkId);
  const lookupTxHash = attestation.chainAttestationId
    ? null
    : attestation.txHash;
  const receipt = lookupTxHash
    ? await provider.checkTransaction(lookupTxHash)
    : null;
  const validation =
    lookupTxHash && receipt?.confirmed
      ? await provider.validateAttestationTransaction({
          txHash: lookupTxHash,
          userAddress: attestation.walletAddress,
        })
      : null;

  const active = await provider.getAttestationStatus(attestation.walletAddress);
  const registry = {
    networkId: attestation.networkId,
    chainId: attestation.chainId,
    registryAddress: attestation.registryAddress,
    walletAddress: attestation.walletAddress,
    commitment: active.proofSetHash,
    chainAttestationId: String(active.attestationId),
  };

  // Serialize the last delivery and binding check with operator reconciliation
  // through submission. The receipt may take longer than a database transaction.
  const result = await db.transaction(async (tx) => {
    let issuance = await getPendingRegistryRevocation(delivery, tx);
    if (!issuance) {
      return;
    }
    if (
      !issuance.chainAttestationId &&
      lookupTxHash &&
      issuance.txHash === lookupTxHash
    ) {
      const pinned =
        validation?.verdict === "valid" &&
        receipt?.attestationId !== undefined &&
        (issuance.permitDeadline === null ||
          validation.deadline === issuance.permitDeadline)
          ? await confirmLegacyAttestationFromReceipt(
              issuance,
              {
                txHash: lookupTxHash,
                commitment: validation.commitment,
                chainAttestationId: String(receipt.attestationId),
                blockNumber: receipt.blockNumber ?? null,
              },
              tx
            )
          : null;
      if (pinned) {
        issuance = pinned;
      } else if (
        !issuance.issuedCommitment ||
        (active.isAttested && issuance.issuedCommitment === registry.commitment)
      ) {
        await holdRegistryIssuance(issuance.id, "legacy_unmatched", tx);
        return { deferred: "reconciliation" } as const;
      }
    }
    if (!issuance.issuedCommitment) {
      if (issuance.issuedVerificationId) {
        await holdRegistryIssuance(issuance.id, "legacy_unmatched", tx);
        return { deferred: "reconciliation" } as const;
      }
      const match = await reconcileRegistryIssuance(
        registry,
        active.isAttested ? registry : null,
        attestation.id,
        tx
      );
      if (match.status !== "matched") {
        return { deferred: "reconciliation" } as const;
      }
      issuance = match.attestation;
    }

    const event = await getIdentityValidityEventById(delivery.eventId, tx);
    if (
      !event ||
      event.eventKind !== "revoked" ||
      event.userId !== issuance.userId
    ) {
      throw new Error(`Invalid registry revocation event ${delivery.eventId}`);
    }
    const verificationId = await resolveIssuanceVerificationId(issuance, tx);
    const verification =
      issuance.issuedVerificationId &&
      event.source !== "chain" &&
      event.verificationId !== verificationId
        ? await tx
            .select({
              status: identityVerifications.status,
              revokedAt: identityVerifications.revokedAt,
            })
            .from(identityVerifications)
            .where(
              and(
                eq(identityVerifications.id, issuance.issuedVerificationId),
                eq(identityVerifications.userId, event.userId)
              )
            )
            .get()
        : undefined;
    if (
      !(
        verificationId &&
        verificationMatchesRevocation(event, verificationId, verification)
      )
    ) {
      await holdRegistryIssuance(issuance.id, "legacy_ambiguous", tx);
      return { deferred: "reconciliation" } as const;
    }

    if (
      active.isAttested &&
      issuance.issuedCommitment === registry.commitment &&
      (!issuance.chainAttestationId ||
        issuance.chainAttestationId === registry.chainAttestationId)
    ) {
      if (!issuance.chainAttestationId) {
        if (issuance.txHash) {
          return { deferred: "awaiting_permit" } as const;
        }
        await tx
          .update(blockchainAttestations)
          .set({
            chainAttestationId: registry.chainAttestationId,
            confirmedAt: issuance.confirmedAt ?? isoTimestampNow,
          })
          .where(eq(blockchainAttestations.id, issuance.id))
          .run();
      }
      const txHash = await provider.revokeAttestation(
        issuance.walletAddress,
        active.attestationId
      );
      return { txHash, verificationId };
    }
    if (!(issuance.confirmedAt || issuance.chainAttestationId)) {
      const nonceStillValid =
        issuance.permitNonce === null ||
        active.nonce <= BigInt(issuance.permitNonce);
      const deadline =
        issuance.permitDeadline ??
        Math.floor(Date.parse(issuance.updatedAt) / 1000) + 3600;
      if (nonceStillValid && active.blockTimestamp <= BigInt(deadline)) {
        return { deferred: "awaiting_permit" } as const;
      }
    }
    await markRegistryIssuanceRevoked(issuance.id, verificationId, tx);
    return undefined;
  });
  if (result && !result.deferred) {
    await provider.confirmRevocation(result.txHash);
    await db.transaction(async (tx) => {
      const issuance = await getPendingRegistryRevocation(delivery, tx);
      if (
        issuance &&
        (!issuance.issuedVerificationId ||
          issuance.issuedVerificationId === result.verificationId)
      ) {
        await markRegistryIssuanceRevoked(
          issuance.id,
          result.verificationId,
          tx
        );
      }
    });
  }
  return result?.deferred;
}

async function continueRegistryRevocationFanout(
  eventId: string
): Promise<DeferredDelivery | undefined> {
  return await db.transaction(async (tx) => {
    const event = await getIdentityValidityEventById(eventId, tx);
    if (event && (await scheduleRegistryRevocationBatch(event, tx))) {
      return "continue_fanout";
    }
    return undefined;
  });
}

async function deliverRpValidityNotice(
  delivery: IdentityValidityDelivery
): Promise<void> {
  const event = await getIdentityValidityEventById(delivery.eventId);
  if (!event) {
    throw new Error(
      `Cannot deliver RP validity notice for missing event ${delivery.eventId}`
    );
  }

  await postRpValidityNotice({
    clientId: delivery.targetKey,
    deliveryId: delivery.id,
    event,
    userId: delivery.userId,
  });
}

async function deliverMirrorComplianceWrite(
  delivery: IdentityValidityDelivery
): Promise<void> {
  await writeMirrorCompliance(delivery.targetKey);
}

async function deliverMirrorRevocationWrite(
  delivery: IdentityValidityDelivery
): Promise<DeferredDelivery | undefined> {
  const registryDelivery = await db
    .select({ status: identityValidityDeliveries.status })
    .from(identityValidityDeliveries)
    .where(
      and(
        eq(identityValidityDeliveries.eventId, delivery.eventId),
        eq(identityValidityDeliveries.target, REGISTRY_REVOCATION),
        eq(identityValidityDeliveries.targetKey, delivery.targetKey)
      )
    )
    .get();
  if (
    registryDelivery?.status === "pending" ||
    registryDelivery?.status === "retrying"
  ) {
    return "registry_revocation_pending";
  }
  if (registryDelivery?.status === "dead_letter") {
    throw new Error("Issuing registry revocation failed");
  }
  if (!(await getRevokedMirrorSource(delivery.targetKey))) {
    return;
  }
  const result = await writeMirrorRevocation(delivery.targetKey);
  return result.status === "deferred" ? "reconciliation" : undefined;
}

async function deliverValidityTarget(
  delivery: IdentityValidityDelivery
): Promise<DeferredDelivery | undefined> {
  switch (delivery.target) {
    case "oidc4vci_credential_status":
      await deliverOidc4vciCredentialStatus(delivery);
      return;
    case "ciba_request_cancellation":
      await deliverCibaRequestCancellation(delivery);
      return;
    case "blockchain_attestation_revocation":
      return await deliverBlockchainAttestationRevocation(delivery);
    case REGISTRY_REVOCATION_FANOUT:
      return await continueRegistryRevocationFanout(delivery.eventId);
    case "mirror_compliance_write":
      await deliverMirrorComplianceWrite(delivery);
      return;
    case "mirror_revocation_write":
      return await deliverMirrorRevocationWrite(delivery);
    case "rp_validity_notice":
      await deliverRpValidityNotice(delivery);
      return;
    default: {
      const unreachableTarget: never = delivery.target;
      throw new Error(
        `Unsupported identity validity delivery target: ${unreachableTarget}`
      );
    }
  }
}

function summarizeStatuses(
  deliveries: IdentityValidityDelivery[]
): Record<ValidityDeliveryStatus, number> {
  return deliveries.reduce<Record<ValidityDeliveryStatus, number>>(
    (summary, delivery) => {
      summary[delivery.status] += 1;
      return summary;
    },
    {
      pending: 0,
      delivered: 0,
      retrying: 0,
      dead_letter: 0,
    }
  );
}

export async function deliverPendingValidityDeliveries(
  args: {
    eventId?: string;
    limit?: number;
    targets?: ValidityDeliveryTarget[];
  } = {}
): Promise<{
  attempted: number;
  delivered: number;
  retrying: number;
  deadLettered: number;
}> {
  const deliveries = await listProcessableIdentityValidityDeliveries({
    ...(args.eventId ? { eventId: args.eventId } : {}),
    ...(args.limit ? { limit: args.limit } : {}),
    ...(args.targets ? { targets: args.targets } : {}),
  });

  let delivered = 0;
  let retrying = 0;
  let deadLettered = 0;

  for (const delivery of deliveries) {
    const now = new Date();
    const attemptedAt = now.toISOString();
    const nextAttemptCount = delivery.attemptCount + 1;

    try {
      const deferred = await deliverValidityTarget(delivery);
      if (deferred) {
        const { delay, message } = deferredDeliveries[deferred];
        await markIdentityValidityDeliveryRetrying({
          deliveryId: delivery.id,
          attemptCount: delivery.attemptCount,
          availableAt: new Date(now.getTime() + delay).toISOString(),
          error: message,
          lastAttemptedAt: attemptedAt,
          status: "retrying",
        });
        retrying += 1;
        continue;
      }
      await markIdentityValidityDeliveryDelivered(
        delivery.id,
        nextAttemptCount,
        attemptedAt
      );
      delivered += 1;
    } catch (error) {
      const maxAttempts = MAX_ATTEMPTS_BY_TARGET[delivery.target];
      const nextStatus: Exclude<
        ValidityDeliveryStatus,
        "delivered" | "pending"
      > = nextAttemptCount >= maxAttempts ? "dead_letter" : "retrying";

      if (nextStatus === "dead_letter") {
        deadLettered += 1;
      } else {
        retrying += 1;
      }

      await markIdentityValidityDeliveryRetrying({
        deliveryId: delivery.id,
        attemptCount: nextAttemptCount,
        availableAt: getNextAvailableAt(delivery.target, nextAttemptCount, now),
        error: error instanceof Error ? error.message : String(error),
        lastAttemptedAt: attemptedAt,
        status: nextStatus,
      });
    }
  }

  return {
    attempted: deliveries.length,
    delivered,
    retrying,
    deadLettered,
  };
}

export async function getLatestValidityDeliveryState(userId: string): Promise<{
  latestEvent: IdentityValidityDelivery[];
  statusSummary: Record<ValidityDeliveryStatus, number>;
}> {
  const latestEvent = await db
    .select({ id: identityValidityEvents.id })
    .from(identityValidityEvents)
    .where(eq(identityValidityEvents.userId, userId))
    .orderBy(desc(identityValidityEvents.createdAt))
    .limit(1)
    .get();

  if (!latestEvent) {
    return {
      latestEvent: [],
      statusSummary: {
        pending: 0,
        delivered: 0,
        retrying: 0,
        dead_letter: 0,
      },
    };
  }

  const deliveries = await listIdentityValidityDeliveriesForEvent(
    latestEvent.id
  );
  return {
    latestEvent: deliveries,
    statusSummary: summarizeStatuses(deliveries),
  };
}
