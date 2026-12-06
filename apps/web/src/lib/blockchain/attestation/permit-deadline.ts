const PERMIT_LIFETIME_SECONDS = 3600n;
const MIN_SUBMISSION_WINDOW_SECONDS = 300n;

export class AttestationEvidenceExpiryError extends Error {
  constructor() {
    super(
      "Your identity verification is expired or expires soon. Re-verify your identity before registering on-chain."
    );
    this.name = "AttestationEvidenceExpiryError";
  }
}

export function getAttestationPermitDeadline(
  verificationExpiresAt: string | null,
  blockTimestamp?: bigint
): bigint | null {
  if (!verificationExpiresAt) {
    return null;
  }
  const expirySeconds = Math.floor(Date.parse(verificationExpiresAt) / 1000);
  if (!Number.isFinite(expirySeconds)) {
    return null;
  }

  const now = BigInt(Math.ceil(Date.now() / 1000));
  const chainTime = blockTimestamp ?? now;
  const evidenceDeadline = BigInt(expirySeconds);
  const permitDeadline = chainTime + PERMIT_LIFETIME_SECONDS;
  const deadline =
    evidenceDeadline < permitDeadline ? evidenceDeadline : permitDeadline;
  const submissionStart = chainTime > now ? chainTime : now;
  return deadline - submissionStart >= MIN_SUBMISSION_WINDOW_SECONDS
    ? deadline
    : null;
}
