import type { ValidityStatus } from "../../db/schema/identity";

const MS_PER_DAY = 24 * 60 * 60 * 1000;
export const VERIFICATION_FRESHNESS_DAYS = 365;
const CANONICAL_TIMESTAMP_LENGTH = 24;
export const LEGACY_SECOND_TIMESTAMP_LENGTH = 20;

interface VerificationDates {
  lastVerifiedAt?: string | null | undefined;
  verificationExpiresAt?: string | null | undefined;
  verifiedAt?: string | null | undefined;
}

function parseStoredDate(value: string | null | undefined): number {
  if (value?.length !== CANONICAL_TIMESTAMP_LENGTH) {
    return Number.NaN;
  }
  const timestamp = new Date(value);
  return Number.isFinite(timestamp.getTime()) &&
    timestamp.toISOString() === value
    ? timestamp.getTime()
    : Number.NaN;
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
  const date = deadline ?? dates?.verifiedAt ?? dates?.lastVerifiedAt;
  // Legacy verification timestamps may omit the zero milliseconds.
  const canonicalDate =
    deadline == null &&
    date?.length === LEGACY_SECOND_TIMESTAMP_LENGTH &&
    date.endsWith("Z")
      ? `${date.slice(0, -1)}.000Z`
      : date;
  const storedDate = parseStoredDate(canonicalDate);
  if (!Number.isFinite(storedDate)) {
    return null;
  }
  const expiry = new Date(
    storedDate + (deadline == null ? VERIFICATION_FRESHNESS_MS : 0)
  ).toISOString();
  return expiry.length === CANONICAL_TIMESTAMP_LENGTH ? expiry : null;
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
