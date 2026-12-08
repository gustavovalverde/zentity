import { describe, expect, it } from "vitest";

import { computeFheBundleFingerprint } from "@/lib/privacy/fhe/bundle-fingerprint";
import {
  reserveFheRegistration,
  signFheRegistrationReservation,
} from "@/lib/privacy/fhe/registration-reservation";

const SECRET = "test-reservation-secret-0123456789abcdef";

describe("FHE registration reservation", () => {
  it("signs the message the FHE service verifies", () => {
    // openssl dgst -sha256 -hmac "$SECRET" over
    // "zentity-fhe-registration-v1\nkey-1\n1800000000\nabc123"
    expect(
      signFheRegistrationReservation(SECRET, {
        keyId: "key-1",
        reservationExpiresAt: 1_800_000_000,
        bundleFingerprint: "abc123",
      })
    ).toBe("803c03882c7f7aea5cca07afeb0743b015f3cb1f43b8a762832873c98ee64b69");
  });

  it("binds a short-lived reservation to the uploaded key bundle", async () => {
    const keys = {
      keyId: "key-2",
      publicKey: new Uint8Array([1, 2, 3]),
      serverKey: new Uint8Array([4, 5, 6]),
    };
    const now = Math.floor(Date.now() / 1000);

    const reservation = await reserveFheRegistration(SECRET, keys);

    expect(reservation.bundleFingerprint).toBe(
      await computeFheBundleFingerprint(keys)
    );
    expect(reservation.reservationExpiresAt).toBeGreaterThan(now);
    expect(reservation.reservationExpiresAt).toBeLessThanOrEqual(now + 600);
    expect(reservation.reservation).toBe(
      signFheRegistrationReservation(SECRET, {
        keyId: keys.keyId,
        reservationExpiresAt: reservation.reservationExpiresAt,
        bundleFingerprint: reservation.bundleFingerprint,
      })
    );
  });
});
