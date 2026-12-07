import "server-only";

import { asc, eq, lte } from "drizzle-orm";

import { db } from "@/lib/db/connection";
import { fheKeyRetirements } from "@/lib/db/schema/privacy";
import { logError } from "@/lib/logging/error-logger";
import { nextCleanupAttempt } from "@/lib/privacy/secrets/uploads.server";

import { retireFheKey } from "./backend";

export async function sweepFheKeyRetirements(): Promise<void> {
  const keys = await db
    .select()
    .from(fheKeyRetirements)
    .where(lte(fheKeyRetirements.nextAttemptAt, Date.now()))
    .orderBy(
      fheKeyRetirements.nextAttemptAt,
      asc(fheKeyRetirements.createdAt),
      fheKeyRetirements.keyId
    )
    .limit(10)
    .all();
  for (const { keyId, attempts } of keys) {
    try {
      await retireFheKey(keyId);
      await db
        .delete(fheKeyRetirements)
        .where(eq(fheKeyRetirements.keyId, keyId))
        .run();
    } catch (error) {
      await db
        .update(fheKeyRetirements)
        .set({
          attempts: attempts + 1,
          nextAttemptAt: nextCleanupAttempt(attempts),
        })
        .where(eq(fheKeyRetirements.keyId, keyId))
        .run();

      logError(error, { path: "fhe.key.retire" });
    }
  }
}
