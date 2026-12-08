import { APIError } from "better-auth";
import { sql } from "drizzle-orm";

import { db } from "@/lib/db/connection";
import { isoTimestampNow } from "@/lib/db/schema/auth";

const secondsPerDay = 24 * 60 * 60;
export function floorCredentialExpiry(
  documentDeadline: string | null | undefined,
  humanityDeadline: string | null | undefined
): number {
  return (
    Math.floor(
      Math.min(
        documentDeadline
          ? Date.parse(documentDeadline)
          : Number.POSITIVE_INFINITY,
        humanityDeadline
          ? Date.parse(humanityDeadline)
          : Number.POSITIVE_INFINITY
      ) /
        (secondsPerDay * 1000)
    ) * secondsPerDay
  );
}

export async function readCredentialDatabaseClock(): Promise<number> {
  const { now } = await db.get<{ now: string }>(
    sql`select ${isoTimestampNow} as now`
  );
  const time = Date.parse(now);
  if (!Number.isFinite(time)) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Invalid database time for credential issuance",
    });
  }
  return time;
}
