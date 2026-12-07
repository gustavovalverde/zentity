import type {
  IdentityBundle,
  IdentityValidityDelivery,
  IdentityValidityEvent,
  IdentityValiditySourceCursor,
  NewIdentityValidityDelivery,
  NewIdentityValidityEvent,
  ValidityDeliveryStatus,
  ValidityDeliveryTarget,
  ValidityStatus,
  ValidityTransitionSource,
} from "../schema/identity";

import {
  and,
  asc,
  desc,
  eq,
  inArray,
  isNull,
  lte,
  ne,
  or,
  sql,
} from "drizzle-orm";

import {
  LEGACY_SECOND_TIMESTAMP_LENGTH,
  VERIFICATION_FRESHNESS_DAYS,
} from "@/lib/identity/validity/freshness-deadline";

import { type DbExecutor, db } from "../connection";
import { isoTimestampNow } from "../schema/auth";
import {
  identityBundles,
  identityValidityDeliveries,
  identityValidityEvents,
  identityValiditySourceCursors,
  identityVerifications,
} from "../schema/identity";

type IdentityValiditySnapshot = Pick<
  IdentityBundle,
  | "effectiveVerificationId"
  | "freshnessCheckedAt"
  | "revokedAt"
  | "revokedBy"
  | "revokedReason"
  | "userId"
  | "verificationExpiresAt"
> & { validityStatus: ValidityStatus };

const storedVerificationDate = sql`coalesce(${identityBundles.verificationExpiresAt}, ${identityVerifications.verifiedAt}, ${identityBundles.lastVerifiedAt})`;
const legacyDeadline = isNull(identityBundles.verificationExpiresAt);
const legacyDatePattern = "dddd-dd-ddTdd:dd:ddZ".replaceAll("d", "[0-9]");
const canonicalDatePattern = "dddd-dd-ddTdd:dd:dd.dddZ".replaceAll(
  "d",
  "[0-9]"
);
const canonicalDateFormat = "%Y-%m-%dT%H:%M:%fZ";
const canonicalVerificationDate = sql`case
  when ${legacyDeadline}
    and length(cast(${storedVerificationDate} as blob)) = ${LEGACY_SECOND_TIMESTAMP_LENGTH}
    and ${storedVerificationDate} glob ${legacyDatePattern}
  then substr(${storedVerificationDate}, 1, ${LEGACY_SECOND_TIMESTAMP_LENGTH - 1}) || '.000Z'
  else ${storedVerificationDate}
end`;

// libSQL can truncate TEXT at a NUL on read. Check byte length in SQLite.
// The date modifier makes SQLite normalize calendar overflow before comparison.
export const identityVerificationExpiry = sql<string | null>`case
  when length(cast(${canonicalVerificationDate} as blob)) = 24
    and ${canonicalVerificationDate} glob ${canonicalDatePattern}
    and ${canonicalVerificationDate} = strftime(${canonicalDateFormat}, ${canonicalVerificationDate}, '+0 days')
  then strftime(${canonicalDateFormat}, ${canonicalVerificationDate},
    case when ${legacyDeadline} then ${`+${VERIFICATION_FRESHNESS_DAYS} days`} else '+0 days' end)
end`;

export async function getIdentityValiditySnapshot(
  userId: string,
  executor: DbExecutor = db
): Promise<IdentityValiditySnapshot | null> {
  const row = await executor
    .select({
      effectiveVerificationId: identityBundles.effectiveVerificationId,
      freshnessCheckedAt: identityBundles.freshnessCheckedAt,
      verificationExpiresAt: identityVerificationExpiry,
      userId: identityBundles.userId,
      validityStatus: identityBundles.validityStatus,
      revokedAt: identityBundles.revokedAt,
      revokedBy: identityBundles.revokedBy,
      revokedReason: identityBundles.revokedReason,
    })
    .from(identityBundles)
    .leftJoin(
      identityVerifications,
      eq(identityVerifications.id, identityBundles.effectiveVerificationId)
    )
    .where(eq(identityBundles.userId, userId))
    .limit(1)
    .get();

  if (!row) {
    return null;
  }

  return { ...row, validityStatus: row.validityStatus ?? "pending" };
}

export async function upsertIdentityValiditySnapshot(
  snapshot: IdentityValiditySnapshot,
  executor: DbExecutor = db
): Promise<void> {
  const { userId: _userId, ...changes } = snapshot;

  await executor
    .insert(identityBundles)
    .values(snapshot)
    .onConflictDoUpdate({
      target: identityBundles.userId,
      set: changes,
    })
    .run();
}

/**
 * Appends a validity event. Returns null when the event's
 * (source, sourceNetwork, sourceEventId) was already recorded, so a replayed
 * source event is a no-op.
 */
export async function appendIdentityValidityEvent(
  args: Omit<NewIdentityValidityEvent, "id">,
  executor: DbExecutor = db
): Promise<IdentityValidityEvent | null> {
  const row = await executor
    .insert(identityValidityEvents)
    .values(args)
    .onConflictDoNothing({
      target: [
        identityValidityEvents.source,
        identityValidityEvents.sourceNetwork,
        identityValidityEvents.sourceEventId,
      ],
    })
    .returning()
    .get();

  return row ?? null;
}

export async function getIdentityValiditySourceCursor(
  source: ValidityTransitionSource,
  network: string,
  executor: DbExecutor = db
): Promise<IdentityValiditySourceCursor | null> {
  const row = await executor
    .select()
    .from(identityValiditySourceCursors)
    .where(
      and(
        eq(identityValiditySourceCursors.source, source),
        eq(identityValiditySourceCursors.network, network)
      )
    )
    .limit(1)
    .get();

  return row ?? null;
}

export async function upsertIdentityValiditySourceCursor(
  args: {
    cursor?: string | null;
    lastSeenBlockHash?: string | null | undefined;
    lastSeenBlockNumber?: number | null;
    network: string;
    source: ValidityTransitionSource;
  },
  executor: DbExecutor = db
): Promise<void> {
  const fields = {
    cursor: args.cursor ?? null,
    lastSeenBlockNumber: args.lastSeenBlockNumber ?? null,
    lastSeenBlockHash: args.lastSeenBlockHash ?? null,
    scanFailedAt: null,
  };

  await executor
    .insert(identityValiditySourceCursors)
    .values({
      ...fields,
      source: args.source,
      network: args.network,
    })
    .onConflictDoUpdate({
      target: [
        identityValiditySourceCursors.source,
        identityValiditySourceCursors.network,
      ],
      set: fields,
    })
    .run();
}

export async function recordRegistryScanFailure(scope: string): Promise<void> {
  const values = {
    source: "chain" as const,
    network: scope,
    scanFailedAt: isoTimestampNow,
  };
  await db
    .insert(identityValiditySourceCursors)
    .values(values)
    .onConflictDoUpdate({
      target: [
        identityValiditySourceCursors.source,
        identityValiditySourceCursors.network,
      ],
      set: { scanFailedAt: values.scanFailedAt },
    })
    .run();
}

export async function clearRegistryScanFailure(scope: string): Promise<void> {
  await db
    .update(identityValiditySourceCursors)
    .set({ scanFailedAt: null })
    .where(
      and(
        eq(identityValiditySourceCursors.source, "chain"),
        eq(identityValiditySourceCursors.network, scope)
      )
    )
    .run();
}

export async function listIdentityValiditySourceCursors(
  executor: DbExecutor = db
): Promise<IdentityValiditySourceCursor[]> {
  return await executor
    .select()
    .from(identityValiditySourceCursors)
    .orderBy(
      asc(identityValiditySourceCursors.source),
      asc(identityValiditySourceCursors.network)
    )
    .all();
}

export async function listExpiredIdentityBundles(
  args: { limit?: number; now?: string } = {}
): Promise<Array<{ userId: string }>> {
  const now = args.now ?? new Date().toISOString();
  const deadline = identityVerificationExpiry;

  return await db
    .select({ userId: identityBundles.userId })
    .from(identityBundles)
    .leftJoin(
      identityVerifications,
      eq(identityVerifications.id, identityBundles.effectiveVerificationId)
    )
    .where(
      and(
        eq(identityBundles.validityStatus, "verified"),
        or(
          isNull(deadline),
          lte(
            deadline,
            sql`strftime(${canonicalDateFormat}, ${now}, '+0 days')`
          )
        )
      )
    )
    .orderBy(asc(deadline), asc(identityBundles.userId))
    .limit(args.limit ?? 100)
    .all();
}

export async function getLatestIdentityValidityEvent(userId: string) {
  const row = await db
    .select()
    .from(identityValidityEvents)
    .where(eq(identityValidityEvents.userId, userId))
    .orderBy(desc(identityValidityEvents.createdAt))
    .limit(1)
    .get();

  return row ?? null;
}

export async function getIdentityValidityEventById(
  eventId: string,
  executor: DbExecutor = db
): Promise<IdentityValidityEvent | null> {
  const row = await executor
    .select()
    .from(identityValidityEvents)
    .where(eq(identityValidityEvents.id, eventId))
    .limit(1)
    .get();

  return row ?? null;
}

export async function createIdentityValidityDeliveries(
  deliveries: Array<
    Omit<
      NewIdentityValidityDelivery,
      | "attemptCount"
      | "availableAt"
      | "createdAt"
      | "id"
      | "status"
      | "updatedAt"
    > & {
      availableAt?: string;
      status?: ValidityDeliveryStatus;
    }
  >,
  executor: DbExecutor = db
): Promise<void> {
  const batchSize = 100;
  for (let index = 0; index < deliveries.length; index += batchSize) {
    const batch = deliveries.slice(index, index + batchSize);
    await executor
      .insert(identityValidityDeliveries)
      .values(
        batch.map((delivery) => ({
          eventId: delivery.eventId,
          userId: delivery.userId,
          target: delivery.target,
          targetKey: delivery.targetKey,
          status: delivery.status ?? "pending",
          availableAt: delivery.availableAt,
        }))
      )
      .onConflictDoNothing({
        target: [
          identityValidityDeliveries.eventId,
          identityValidityDeliveries.target,
          identityValidityDeliveries.targetKey,
        ],
      })
      .run();
  }
}

export async function listIdentityValidityDeliveriesForEvent(
  eventId: string,
  executor: DbExecutor = db
): Promise<IdentityValidityDelivery[]> {
  return await executor
    .select()
    .from(identityValidityDeliveries)
    .where(eq(identityValidityDeliveries.eventId, eventId))
    .orderBy(
      asc(identityValidityDeliveries.target),
      asc(identityValidityDeliveries.targetKey)
    )
    .all();
}

export async function listProcessableIdentityValidityDeliveries(
  args: {
    eventId?: string;
    limit?: number;
    now?: string;
    statuses?: ValidityDeliveryStatus[];
    targets?: ValidityDeliveryTarget[];
  } = {}
): Promise<IdentityValidityDelivery[]> {
  const now = args.now ?? new Date().toISOString();
  const statuses = args.statuses ?? ["pending", "retrying"];
  const conditions = [
    inArray(identityValidityDeliveries.status, statuses),
    lte(identityValidityDeliveries.availableAt, now),
  ];

  if (args.eventId) {
    conditions.push(eq(identityValidityDeliveries.eventId, args.eventId));
  }

  if (args.targets && args.targets.length > 0) {
    conditions.push(inArray(identityValidityDeliveries.target, args.targets));
  }

  return await db
    .select()
    .from(identityValidityDeliveries)
    .where(and(...conditions))
    .orderBy(
      asc(identityValidityDeliveries.availableAt),
      asc(identityValidityDeliveries.createdAt)
    )
    .limit(args.limit ?? 100)
    .all();
}

export async function markIdentityValidityDeliveryDelivered(
  deliveryId: string,
  attemptCount: number,
  deliveredAt: string
): Promise<void> {
  await db
    .update(identityValidityDeliveries)
    .set({
      status: "delivered",
      attemptCount,
      deliveredAt,
      lastAttemptedAt: deliveredAt,
      lastError: null,
      updatedAt: deliveredAt,
    })
    .where(
      and(
        eq(identityValidityDeliveries.id, deliveryId),
        ne(identityValidityDeliveries.status, "delivered")
      )
    )
    .run();
}

export async function markIdentityValidityDeliveryRetrying(args: {
  attemptCount: number;
  availableAt: string;
  deliveryId: string;
  error: string;
  lastAttemptedAt: string;
  status: Exclude<ValidityDeliveryStatus, "delivered" | "pending">;
}): Promise<void> {
  await db
    .update(identityValidityDeliveries)
    .set({
      status: args.status,
      attemptCount: args.attemptCount,
      availableAt: args.availableAt,
      lastAttemptedAt: args.lastAttemptedAt,
      lastError: args.error,
      updatedAt: args.lastAttemptedAt,
    })
    .where(
      and(
        eq(identityValidityDeliveries.id, args.deliveryId),
        ne(identityValidityDeliveries.status, "delivered")
      )
    )
    .run();
}
