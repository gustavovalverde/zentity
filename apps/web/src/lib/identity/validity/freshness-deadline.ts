import type { ValidityStatus } from "@/lib/db/schema/identity";

const MS_PER_DAY = 24 * 60 * 60 * 1000;
export const VERIFICATION_FRESHNESS_DAYS = 365;
export const ISO_DATE_GLOB = "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*";
const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}/;

interface VerificationDates {
  lastVerifiedAt?: string | null | undefined;
  verificationExpiresAt?: string | null | undefined;
  verifiedAt?: string | null | undefined;
}

function parseStoredDate(value: string | null | undefined): number {
  return value && ISO_DATE_PATTERN.test(value) ? Date.parse(value) : Number.NaN;
}

const VERIFICATION_FRESHNESS_MS = VERIFICATION_FRESHNESS_DAYS * MS_PER_DAY;

export function computeFreshnessDeadline(verifiedAt: string): string {
  return new Date(
    Date.parse(verifiedAt) + VERIFICATION_FRESHNESS_MS
  ).toISOString();
}

export function resolveVerificationExpiry(
  dates: VerificationDates | null | undefined
): string | null {
  const deadline = dates?.verificationExpiresAt;
  const storedDate = parseStoredDate(
    deadline ?? dates?.verifiedAt ?? dates?.lastVerifiedAt
  );
  if (!Number.isFinite(storedDate)) {
    return null;
  }
  return new Date(
    storedDate + (deadline == null ? VERIFICATION_FRESHNESS_MS : 0)
  ).toISOString();
}

export function currentVerificationStatus(
  snapshot:
    | (VerificationDates & { validityStatus: ValidityStatus | null })
    | null
    | undefined,
  now = Date.now()
): ValidityStatus {
  const status = snapshot?.validityStatus ?? "pending";
  if (status !== "verified") {
    return status;
  }
  const expiry = resolveVerificationExpiry(snapshot);
  return expiry && Date.parse(expiry) > now ? "verified" : "stale";
}
