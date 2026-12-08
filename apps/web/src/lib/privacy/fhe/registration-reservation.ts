import { createHmac } from "node:crypto";

// Relative imports only: operator scripts outside this app load this module.
import { computeFheBundleFingerprint } from "./bundle-fingerprint";

const RESERVATION_TTL_SECONDS = 10 * 60;

interface FheRegistrationReservation {
  bundleFingerprint: string;
  reservation: string;
  reservationExpiresAt: number;
}

/**
 * Signs the reservation the FHE service requires before it stores a key
 * bundle. The service recomputes the fingerprint from the uploaded keys and
 * checks this HMAC with the shared `FHE_RESERVATION_SECRET`.
 */
export function signFheRegistrationReservation(
  secret: string,
  args: {
    keyId: string;
    bundleFingerprint: string;
    reservationExpiresAt: number;
  }
): string {
  return createHmac("sha256", secret)
    .update(
      `zentity-fhe-registration-v1\n${args.keyId}\n${args.reservationExpiresAt}\n${args.bundleFingerprint}`
    )
    .digest("hex");
}

/** Fingerprints a key bundle and signs a short-lived reservation for it. */
export async function reserveFheRegistration(
  secret: string,
  args: { keyId: string; publicKey: Uint8Array; serverKey: Uint8Array }
): Promise<FheRegistrationReservation> {
  const bundleFingerprint = await computeFheBundleFingerprint(args);
  const reservationExpiresAt =
    Math.floor(Date.now() / 1000) + RESERVATION_TTL_SECONDS;
  return {
    bundleFingerprint,
    reservationExpiresAt,
    reservation: signFheRegistrationReservation(secret, {
      keyId: args.keyId,
      bundleFingerprint,
      reservationExpiresAt,
    }),
  };
}
