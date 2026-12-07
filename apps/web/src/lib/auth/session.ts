import "server-only";

import type { headers } from "next/headers";

import { and, eq } from "drizzle-orm";
import { cache } from "react";

import { auth } from "@/lib/auth/auth-config";
import { db } from "@/lib/db/connection";
import { encryptedSecrets, secretWrappers } from "@/lib/db/schema/privacy";
import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
} from "@/lib/privacy/secrets/catalog";

type HeadersObject = Awaited<ReturnType<typeof headers>>;

// Per-request session memoization via React.cache(). Prevents waterfall
// getSession() calls across layout/page/child within a single request.
// Safe for shared browsers: cache is per-request, discarded on completion.
export const getCachedSession = cache(async (headersObj: HeadersObject) => {
  return await auth.api.getSession({ headers: headersObj });
});

// Bypass the encrypted session_data cookie cache when a flow depends on
// fields written to the DB after session creation (e.g. authContextId on
// interactive approval pages).
export const getFreshSession = cache(async (headersObj: HeadersObject) => {
  return await auth.api.getSession({
    headers: headersObj,
    query: { disableCookieCache: true },
  });
});

export type AuthMode = "passkey" | "opaque" | "recovery_key" | null;

// Which credential opens the user's vault, so consent and CIBA approval pages
// pick the vault-unlock UI. Priority: passkey > OPAQUE > recovery key.
export async function detectAuthMode(userId: string): Promise<AuthMode> {
  const secret = await db
    .select({ id: encryptedSecrets.id })
    .from(encryptedSecrets)
    .where(
      and(
        eq(encryptedSecrets.userId, userId),
        eq(encryptedSecrets.secretType, "fhe_keys")
      )
    )
    .limit(1)
    .get();

  if (!secret) {
    return null;
  }

  const wrappers = await db
    .select({
      credentialId: secretWrappers.credentialId,
      prfSalt: secretWrappers.prfSalt,
    })
    .from(secretWrappers)
    .where(eq(secretWrappers.secretId, secret.id))
    .all();

  if (wrappers.some((w) => w.prfSalt)) {
    return "passkey";
  }
  if (wrappers.some((w) => w.credentialId === OPAQUE_CREDENTIAL_ID)) {
    return "opaque";
  }
  if (wrappers.some((w) => w.credentialId === RECOVERY_KEY_CREDENTIAL_ID)) {
    return "recovery_key";
  }
  return null;
}
