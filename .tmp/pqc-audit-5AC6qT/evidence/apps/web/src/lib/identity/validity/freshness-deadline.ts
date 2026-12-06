const MS_PER_DAY = 24 * 60 * 60 * 1000;
const MAX_VERIFICATION_AGE_DAYS = 365;

export function computeFreshnessDeadline(verifiedAt: string): string {
  return new Date(
    new Date(verifiedAt).getTime() + MAX_VERIFICATION_AGE_DAYS * MS_PER_DAY
  ).toISOString();
}
