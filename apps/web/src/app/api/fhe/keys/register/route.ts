import { decode } from "@msgpack/msgpack";
import { z } from "zod";

import { requireBrowserSession } from "@/lib/auth/resource-auth";
import {
  getVaultEnrollment,
  recordVaultFheRegistration,
} from "@/lib/db/queries/privacy";
import { fheLimiter, rateLimitResponse } from "@/lib/http/rate-limit";
import {
  jsonError,
  msgpackResponse,
  sanitizeAndLogApiError,
} from "@/lib/http/route-responses";
import { registerFheKey } from "@/lib/privacy/fhe/backend";
import { computeFheBundleFingerprint } from "@/lib/privacy/fhe/bundle-fingerprint";

export const runtime = "nodejs";

const nonEmptyBytes = z.instanceof(Uint8Array).refine((v) => v.byteLength > 0);
const registerFheKeySchema = z.object({
  secretId: z.string().min(1),
  publicKey: nonEmptyBytes,
  serverKey: nonEmptyBytes,
});

export async function POST(req: Request) {
  const authResult = await requireBrowserSession(req.headers);
  if (!authResult.ok) {
    return authResult.response;
  }

  let decoded: unknown;
  try {
    decoded = decode(new Uint8Array(await req.arrayBuffer()));
  } catch {
    return jsonError("Invalid msgpack payload.", 400);
  }

  const parsed = registerFheKeySchema.safeParse(decoded);
  if (!parsed.success) {
    return jsonError(
      "serverKey and publicKey must be non-empty byte arrays.",
      400
    );
  }
  const payload = parsed.data;

  const userId = authResult.session.user.id;

  const { limited, retryAfter } = fheLimiter.check(userId);
  if (limited) {
    return rateLimitResponse(retryAfter);
  }

  const reservationExpiresAt = Math.floor(Date.now() / 1000) + 10 * 60;
  const existingSecret = await getVaultEnrollment(userId);
  if (
    !(existingSecret?.hasUnlockingWrapper && existingSecret.registrationId) ||
    existingSecret.secretId !== payload.secretId
  ) {
    return jsonError(
      "Secure your encryption keys before registering them.",
      409
    );
  }
  // The vault conceals the private key from the server. This binds registration
  // to the public and evaluation keys the vault declared at creation.
  const fingerprint = await computeFheBundleFingerprint(payload);
  if (fingerprint !== existingSecret.bundleFingerprint) {
    return jsonError("FHE key bundle does not match the saved vault.", 409);
  }
  if (existingSecret.keyId) {
    return msgpackResponse({ keyId: existingSecret.keyId });
  }

  try {
    const { keyId } = await registerFheKey({
      keyId: existingSecret.registrationId,
      bundleFingerprint: existingSecret.bundleFingerprint,
      reservationExpiresAt,
      serverKey: payload.serverKey,
      publicKey: payload.publicKey,
      requestId: req.headers.get("x-request-id") ?? undefined,
      flowId: req.headers.get("x-zentity-flow-id") ?? undefined,
    });

    if (keyId !== existingSecret.registrationId) {
      throw new Error("FHE service returned a different registration ID.");
    }

    const recordedKeyId = await recordVaultFheRegistration({
      userId,
      secretId: existingSecret.secretId,
      keyId,
    });

    if (!recordedKeyId) {
      return jsonError("Encryption keys changed. Please try again.", 409);
    }
    return msgpackResponse({ keyId: recordedKeyId });
  } catch (error) {
    const ref = sanitizeAndLogApiError(error, req, {
      operation: "fhe/keys/register",
    });
    return jsonError(`FHE key registration failed. (Ref: ${ref})`, 502);
  }
}
