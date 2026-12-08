import "server-only";

import type {
  IdentityValidityDelivery,
  IdentityValidityEvent,
  ValidityDeliveryStatus,
  ValidityDeliveryTarget,
} from "@/lib/db/schema/identity";

import {
  and,
  desc,
  eq,
  exists,
  inArray,
  isNull,
  lte,
  or,
  sql,
} from "drizzle-orm";

import { type DbExecutor, db } from "@/lib/db/connection";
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
import {
  blockchainAttestations,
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
  rp_validity_notice: 3,
};

const RETRY_DELAY_MS_BY_TARGET: Record<ValidityDeliveryTarget, number[]> = {
  oidc4vci_credential_status: [],
  ciba_request_cancellation: [],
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

async function markDesiredRegistryRevocation(
  event: IdentityValidityEvent,
  executor: DbExecutor
) {
  if (event.reason === "blockchain_attestation_no_longer_authorized") {
    return;
  }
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
  const applies = or(
    event.verificationId
      ? eq(blockchainAttestations.issuedVerificationId, event.verificationId)
      : undefined,
    event.source !== "chain" && event.validityStatus === "revoked"
      ? exists(revokedVerification)
      : undefined
  );
  if (applies) {
    await executor
      .update(blockchainAttestations)
      .set({
        revocationRequestedAt: event.createdAt,
        version: sql`${blockchainAttestations.version} + 1`,
      })
      .where(
        and(
          eq(blockchainAttestations.userId, event.userId),
          applies,
          inArray(blockchainAttestations.status, ["pending", "confirmed"]),
          isNull(blockchainAttestations.revocationRequestedAt)
        )
      )
      .run();
  }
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

async function buildRpValidityNoticeTargets(
  userId: string
): Promise<DeliveryTargetDescriptor[]> {
  const clients = await listRpValidityNoticeClients(userId);

  return clients.map((client) => ({
    target: "rp_validity_notice" as const,
    targetKey: client.clientId,
  }));
}

export async function scheduleValidityDeliveries(
  eventId: string,
  executor?: DbExecutor,
  options: { registryOnly?: boolean } = {}
): Promise<IdentityValidityDelivery[]> {
  if (!executor) {
    return await db.transaction((tx) =>
      scheduleValidityDeliveries(eventId, tx, options)
    );
  }
  const event = await getIdentityValidityEventById(eventId, executor);
  if (!event) {
    throw new Error(
      `Cannot schedule validity deliveries for missing event ${eventId}`
    );
  }
  let targets: DeliveryTargetDescriptor[] = [];
  if (event.eventKind === "revoked") {
    await markDesiredRegistryRevocation(event, executor);
    if (
      !options.registryOnly &&
      event.reason !== "blockchain_attestation_no_longer_authorized" &&
      (event.source !== "chain" || event.validityStatus === "revoked")
    ) {
      targets = await buildRevocationDeliveryTargets(event.userId, executor);
    }
  } else if (event.eventKind !== "failed") {
    targets = await buildRpValidityNoticeTargets(event.userId);
  }
  await createIdentityValidityDeliveries(
    targets.map((target) => ({
      eventId: event.id,
      userId: event.userId,
      ...target,
    })),
    executor
  );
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

async function deliverValidityTarget(
  delivery: IdentityValidityDelivery
): Promise<void> {
  switch (delivery.target) {
    case "oidc4vci_credential_status":
      await deliverOidc4vciCredentialStatus(delivery);
      return;
    case "ciba_request_cancellation":
      await deliverCibaRequestCancellation(delivery);
      return;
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
      await deliverValidityTarget(delivery);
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
