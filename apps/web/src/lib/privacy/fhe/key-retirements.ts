import "server-only";

import { eq } from "drizzle-orm";

import { db } from "@/lib/db/connection";
import { fheKeyRetirements } from "@/lib/db/schema/privacy";
import { logError } from "@/lib/logging/error-logger";

import { retireFheKey } from "./backend";

export async function sweepFheKeyRetirements(): Promise<void> {
  const keys = await db
    .select({ keyId: fheKeyRetirements.keyId })
    .from(fheKeyRetirements)
    .orderBy(fheKeyRetirements.createdAt)
    .limit(10)
    .all();
  for (const { keyId } of keys) {
    try {
      await retireFheKey(keyId);
      await db
        .delete(fheKeyRetirements)
        .where(eq(fheKeyRetirements.keyId, keyId))
        .run();
    } catch (error) {
      logError(error, { path: "fhe.key.retire" });
    }
  }
}
