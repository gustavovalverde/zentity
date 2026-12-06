import "server-only";

import type {
  IdentityValidityDelivery,
  ValidityDeliveryStatus,
  ValidityDeliveryTarget,
} from "@/lib/db/schema/identity";

import { and, desc, eq, ne, or, sql } from "drizzle-orm";

import {
  writeMirrorCompliance,
  writeMirrorRevocation,
} from "@/lib/blockchain/attestation/mirror-writer";
import {
  canCreateProvider,
  createProvider,
} from "@/lib/blockchain/attestation/providers";
import { getBaseSepoliaMirrorConfig } from "@/lib/blockchain/networks";
import { type DbExecutor, db } from "@/lib/db/connection";
import {
  adoptLegacyRegistryIssuance,
  getBlockchainAttestationById,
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
  identityValidityEvents,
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
  mirror_compliance_write: 3,
  mirror_revocation_write: 3,
  rp_validity_notice: 3,
};

const RETRY_DELAY_MS_BY_TARGET: Record<ValidityDeliveryTarget, number[]> = {
  oidc4vci_credential_status: [],
  ciba_request_cancellation: [],
  blockchain_attestation_revocation: [1000, 3000],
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

async function buildRevocationDeliveryTargets(
  userId: string,
  occurredAt: string,
  executor: DbExecutor = db
): Promise<DeliveryTargetDescriptor[]> {
  const nowSeconds = Math.floor(Date.parse(occurredAt) / 1000);
  const mirrorEnabled = Boolean(getBaseSepoliaMirrorConfig());
  const [
    issuedCredentials,
    pendingCibaRequests,
    rpValidityClients,
    attestations,
  ] = await Promise.all([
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
    executor
      .select({ id: blockchainAttestations.id })
      .from(blockchainAttestations)
      .where(
        and(
          eq(blockchainAttestations.userId, userId),
          ne(blockchainAttestations.status, "revoked"),
          or(
            eq(blockchainAttestations.status, "confirmed"),
            sql`coalesce(${blockchainAttestations.permitDeadline}, unixepoch(${blockchainAttestations.updatedAt}) + 3600) >= ${nowSeconds}`
          )
        )
      )
      .all(),
  ]);

  return [
    ...issuedCredentials.map((credential) => ({
      target: "oidc4vci_credential_status" as const,
      targetKey: credential.id,
    })),
    ...pendingCibaRequests.map((authReqId) => ({
      target: "ciba_request_cancellation" as const,
      targetKey: authReqId,
    })),
    ...rpValidityClients.map((client) => ({
      target: "rp_validity_notice" as const,
      targetKey: client.clientId,
    })),
    ...attestations.flatMap((attestation) =>
      registryRevocationTargets(attestation.id, mirrorEnabled)
    ),
  ];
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
  executor: DbExecutor = db
): Promise<IdentityValidityDelivery[]> {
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
        targets = await buildRevocationDeliveryTargets(
          event.userId,
          event.createdAt,
          executor
        );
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

  for (const target of targets) {
    if (target.target === "blockchain_attestation_revocation") {
      await executor
        .update(blockchainAttestations)
        .set({
          status: "revocation_pending",
          confirmedAt: sql`CASE WHEN ${blockchainAttestations.status} = 'confirmed'
            THEN coalesce(${blockchainAttestations.confirmedAt}, ${blockchainAttestations.updatedAt})
            ELSE ${blockchainAttestations.confirmedAt} END`,
        })
        .where(
          and(
            eq(blockchainAttestations.id, target.targetKey),
            ne(blockchainAttestations.status, "revoked")
          )
        )
        .run();
    }
  }

  await createIdentityValidityDeliveries(
    targets.map((target) => ({
      eventId: event.id,
      userId: event.userId,
      target: target.target,
      targetKey: target.targetKey,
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

async function deliverBlockchainAttestationRevocation(
  delivery: IdentityValidityDelivery
): Promise<"awaiting_permit" | undefined> {
  const attestation = await getBlockchainAttestationById(delivery.targetKey);
  if (!attestation || attestation.status === "revoked") {
    return;
  }

  if (!canCreateProvider(attestation.networkId)) {
    throw new Error(
      `No blockchain attestation provider is configured for network ${attestation.networkId}`
    );
  }

  const provider = createProvider(attestation.networkId);
  const active = await provider.getAttestationStatus(attestation.walletAddress);
  const registry = {
    commitment: active.proofSetHash,
    chainAttestationId: String(active.attestationId),
  };
  const issuance =
    active.isAttested &&
    attestation.confirmedAt &&
    !attestation.issuedCommitment
      ? await adoptLegacyRegistryIssuance(attestation, registry)
      : attestation;

  if (
    active.isAttested &&
    issuance?.issuedCommitment === registry.commitment &&
    (!issuance.chainAttestationId ||
      issuance.chainAttestationId === registry.chainAttestationId)
  ) {
    await provider.revokeAttestation(
      attestation.walletAddress,
      active.attestationId
    );
  } else if (!(attestation.confirmedAt || attestation.chainAttestationId)) {
    const nonceStillValid =
      attestation.permitNonce === null ||
      active.nonce <= BigInt(attestation.permitNonce);
    const deadline =
      attestation.permitDeadline ??
      Math.floor(Date.parse(attestation.updatedAt) / 1000) + 3600;
    if (nonceStillValid && active.blockTimestamp <= BigInt(deadline)) {
      return "awaiting_permit";
    }
  }

  await db
    .update(blockchainAttestations)
    .set({ status: "revoked", revokedAt: isoTimestampNow })
    .where(eq(blockchainAttestations.id, attestation.id))
    .run();
  return undefined;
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
): Promise<void> {
  await writeMirrorRevocation(delivery.targetKey);
}

async function deliverValidityTarget(
  delivery: IdentityValidityDelivery
): Promise<"awaiting_permit" | undefined> {
  switch (delivery.target) {
    case "oidc4vci_credential_status":
      await deliverOidc4vciCredentialStatus(delivery);
      return;
    case "ciba_request_cancellation":
      await deliverCibaRequestCancellation(delivery);
      return;
    case "blockchain_attestation_revocation":
      return await deliverBlockchainAttestationRevocation(delivery);
    case "mirror_compliance_write":
      await deliverMirrorComplianceWrite(delivery);
      return;
    case "mirror_revocation_write":
      await deliverMirrorRevocationWrite(delivery);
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
      if ((await deliverValidityTarget(delivery)) === "awaiting_permit") {
        await markIdentityValidityDeliveryRetrying({
          deliveryId: delivery.id,
          attemptCount: delivery.attemptCount,
          availableAt: new Date(now.getTime() + 15_000).toISOString(),
          error: "Waiting for the outstanding attestation permit",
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
