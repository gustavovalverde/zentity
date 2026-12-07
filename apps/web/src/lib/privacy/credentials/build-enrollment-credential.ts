"use client";

import type { EnrollmentCredential } from "../secrets/catalog";
import type { CachedBindingMaterial } from "./cache";

/**
 * Reconstruct a full EnrollmentCredential from cached binding material.
 * Used by both OCR (liveness) and NFC chip verification flows
 * to store the profile secret after verification completes.
 */
export function buildEnrollmentCredential(
  cached: CachedBindingMaterial,
  userId: string
): EnrollmentCredential {
  switch (cached.mode) {
    case "passkey":
      return {
        type: "passkey",
        context: {
          credentialId: cached.credentialId,
          userId,
          prfOutput: cached.prfOutput,
          prfSalt: cached.prfSalt,
        },
      };
    case "opaque":
      return {
        type: "opaque",
        context: { userId, exportKey: cached.exportKey },
      };
    case "recovery_key":
      return {
        type: "recovery_key",
        context: { userId, recoveryKey: cached.recoveryKey },
      };
    default: {
      const _exhaustive: never = cached;
      throw new Error("Unknown credential type");
    }
  }
}
