import "server-only";

import { revokeUnsupportedHumanityCredentialStatuses } from "@/lib/db/queries/humanity";
import {
  getIdentityValiditySnapshot,
  listExpiredIdentityBundles,
} from "@/lib/db/queries/identity-validity";

import {
  currentVerificationStatus,
  resolveVerificationExpiry,
} from "./freshness-deadline";
import { recordValidityTransition } from "./transition";

export async function markDueIdentitiesStale(
  args: { limit?: number; now?: string } = {}
): Promise<{
  evaluated: number;
  staleTransitionsCreated: number;
}> {
  const now = args.now ?? new Date().toISOString();
  await revokeUnsupportedHumanityCredentialStatuses(now);
  const dueBundles = await listExpiredIdentityBundles({
    ...(args.limit === undefined ? {} : { limit: args.limit }),
    now,
  });

  let staleTransitionsCreated = 0;

  for (const bundle of dueBundles) {
    const snapshot = await getIdentityValiditySnapshot(bundle.userId);
    if (
      snapshot?.validityStatus !== "verified" ||
      currentVerificationStatus(snapshot, Date.parse(now)) !== "stale"
    ) {
      continue;
    }

    const transitioned = await recordValidityTransition({
      userId: snapshot.userId,
      verificationId: snapshot.effectiveVerificationId,
      eventKind: "stale",
      source: "system",
      occurredAt: now,
      reason: "verification_freshness_expired",
      expectedVerification: {
        id: snapshot.effectiveVerificationId,
        expiresAt: resolveVerificationExpiry(snapshot),
      },
      bundleSnapshot: {
        ...snapshot,
        verificationExpiresAt: resolveVerificationExpiry(snapshot),
        freshnessCheckedAt: now,
        validityStatus: "stale",
      },
    });
    if (transitioned) {
      staleTransitionsCreated += 1;
    }
  }

  return {
    evaluated: dueBundles.length,
    staleTransitionsCreated,
  };
}
