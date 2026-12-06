const MS_PER_DAY = 24 * 60 * 60 * 1000;
const MAX_VERIFICATION_AGE_DAYS = 365;

export function computeFreshnessDeadline(verifiedAt: string): string {
  return new Date(
    new Date(verifiedAt).getTime() + MAX_VERIFICATION_AGE_DAYS * MS_PER_DAY
  ).toISOString();
}

export function isVerificationExpired(
  deadline: string | null | undefined,
  now = Date.now()
): boolean {
  return Boolean(deadline && Date.parse(deadline) <= now);
}
