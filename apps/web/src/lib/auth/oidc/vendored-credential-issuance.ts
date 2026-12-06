import type { DBAdapter } from "@better-auth/core/db/adapter";
import type { ResolveClaimsInput } from "@better-auth/oidc4vci";

import {
  defineRequestState,
  getRequestStateAsyncLocalStorage,
  type RequestStateWeakMap,
} from "@better-auth/core/context";
import { APIError } from "better-auth";
import { isAPIError } from "better-auth/api";
import { sql } from "drizzle-orm";
import { decodeJwt } from "jose";
import { z } from "zod";

import { db } from "@/lib/db/connection";
import {
  bindCredentialEvidence,
  type CredentialDocumentEvidence,
  type CredentialHumanityEvidence,
} from "@/lib/db/queries/humanity";
import { isoTimestampNow } from "@/lib/db/schema/auth";

import { loadCredentialClaimsAndHumanity } from "./disclosure/claims";

const secondsPerDay = 24 * 60 * 60;
const defaultCredentialLifetimeSeconds = 365 * secondsPerDay;
const issuedCredentialModel = "oidc4vciIssuedCredential";
const statusEntry = z.object({
  id: z.string(),
  userId: z.string(),
  statusListId: z.string(),
  statusListIndex: z.number(),
});
const credentialEvidence = defineRequestState<{
  documentEvidence: CredentialDocumentEvidence | null;
  humanityEvidence: CredentialHumanityEvidence | null;
  userId: string;
} | null>(() => null);

const credentialResponse = z.object({
  credentials: z.tuple([z.object({ credential: z.string() })]),
});
const boundEvidence = new WeakMap<
  RequestStateWeakMap,
  { expiryCap: number; statusEntryId: string }
>();
let requestStateStorage:
  | Awaited<ReturnType<typeof getRequestStateAsyncLocalStorage>>
  | undefined;

function getBoundEvidence() {
  const request = requestStateStorage?.getStore();
  return request && boundEvidence.get(request);
}

function credentialEvidenceChanged() {
  return new APIError(
    "BAD_REQUEST",
    {
      error: "credential_request_denied",
      error_description:
        "Credential evidence changed. Request a new credential.",
    },
    { "Cache-Control": "no-store", Pragma: "no-cache" }
  );
}

export async function resolveVendoredCredentialClaims({
  user,
  requestedClaims,
}: ResolveClaimsInput) {
  const { claims, humanityEvidence, model } =
    await loadCredentialClaimsAndHumanity(user.id, requestedClaims);
  if (humanityEvidence === undefined) {
    throw credentialEvidenceChanged();
  }
  const { verificationId, bundle } = model;
  const documentEvidence =
    bundle.validityStatus === "verified" &&
    verificationId &&
    bundle.verificationExpiresAt
      ? { verificationId, expiresAt: bundle.verificationExpiresAt }
      : null;
  await credentialEvidence.set({
    documentEvidence,
    humanityEvidence,
    userId: user.id,
  });
  return claims;
}

// The signer samples iat before reading the lifetime. The response check
// rejects a signature if those samples straddle a second and shift expiry.
export function vendoredCredentialLifetimeSeconds(): number | undefined {
  const evidence = getBoundEvidence();
  if (!evidence) {
    return;
  }
  const remaining = evidence.expiryCap - Math.floor(Date.now() / 1000);
  if (remaining <= 0) {
    throw credentialEvidenceChanged();
  }
  return Math.min(defaultCredentialLifetimeSeconds, remaining);
}

export async function checkVendoredCredentialResponse(
  returned: unknown,
  adapter: DBAdapter
): Promise<void> {
  const evidence = getBoundEvidence();
  if (!evidence || isAPIError(returned)) {
    return;
  }
  try {
    const response = credentialResponse.safeParse(returned);
    if (response.success) {
      const [jwt] = response.data.credentials[0].credential.split("~", 1);
      const { iat, exp } = decodeJwt(jwt ?? "");
      if (
        iat !== undefined &&
        exp ===
          Math.min(iat + defaultCredentialLifetimeSeconds, evidence.expiryCap)
      ) {
        const { now } = await db.get<{ now: string }>(
          sql`select ${isoTimestampNow} as now`
        );
        if (exp * 1000 > Date.parse(now)) {
          return;
        }
      }
    }
    throw credentialEvidenceChanged();
  } catch (error) {
    await adapter.delete({
      model: issuedCredentialModel,
      where: [{ field: "id", value: evidence.statusEntryId }],
    });
    throw error;
  }
}

// The vendored issuer awaits the status entry before signing in both flows.
export function bindVendoredCredentialStatus(adapter: DBAdapter): DBAdapter {
  const create = adapter.create;
  // Better Auth registers schema validation against this adapter instance.
  adapter.create = async <T extends Record<string, unknown>, R = T>(
    input: Parameters<typeof create<T, R>>[0]
  ) => {
    if (input.model !== issuedCredentialModel) {
      return await create<T, R>(input);
    }

    const dependency = await credentialEvidence.get();
    const entry = await create<T, R>(input);
    const { id, userId, statusListId, statusListIndex } =
      statusEntry.parse(entry);
    try {
      if (
        dependency?.userId !== userId ||
        !(await bindCredentialEvidence({
          documentEvidence: dependency.documentEvidence,
          humanityEvidence: dependency.humanityEvidence,
          userId,
          statusListId,
          statusListIndex,
        }))
      ) {
        throw credentialEvidenceChanged();
      }
      const documentDeadline = dependency.documentEvidence?.expiresAt;
      const humanityDeadline = dependency.humanityEvidence?.expiresAt;
      if (documentDeadline || humanityDeadline) {
        const expiryCap =
          Math.floor(
            Math.min(
              documentDeadline
                ? Date.parse(documentDeadline)
                : Number.POSITIVE_INFINITY,
              humanityDeadline
                ? Date.parse(humanityDeadline)
                : Number.POSITIVE_INFINITY
            ) /
              (secondsPerDay * 1000)
          ) * secondsPerDay;
        requestStateStorage ??= await getRequestStateAsyncLocalStorage();
        const request = requestStateStorage.getStore();
        if (!(request && Number.isFinite(expiryCap))) {
          throw credentialEvidenceChanged();
        }
        boundEvidence.set(request, { expiryCap, statusEntryId: id });
      }
    } catch (error) {
      await adapter.delete({
        model: issuedCredentialModel,
        where: [{ field: "id", value: id }],
      });
      throw error;
    }
    return entry;
  };
  return adapter;
}
