import type { ValidityStatus } from "@/lib/db/schema/identity";

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const MAX_VERIFICATION_AGE_DAYS = 365;

export function computeFreshnessDeadline(verifiedAt: string): string {
  return new Date(
    new Date(verifiedAt).getTime() + MAX_VERIFICATION_AGE_DAYS * MS_PER_DAY
  ).toISOString();
}

export function currentVerificationStatus(
  snapshot:
    | {
        validityStatus: ValidityStatus | null;
        verificationExpiresAt?: string | null;
      }
    | null
    | undefined,
  now = Date.now()
): ValidityStatus {
  const status = snapshot?.validityStatus ?? "pending";
  const deadline = snapshot?.verificationExpiresAt;
  return status === "verified" && deadline && Date.parse(deadline) <= now
    ? "stale"
    : status;
}
