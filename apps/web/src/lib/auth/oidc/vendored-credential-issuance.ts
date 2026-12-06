import type { DBAdapter } from "@better-auth/core/db/adapter";
import type { ResolveClaimsInput } from "@better-auth/oidc4vci";

import {
  defineRequestState,
  getRequestStateAsyncLocalStorage,
  type RequestStateWeakMap,
} from "@better-auth/core/context";
import { APIError } from "better-auth";
import { isAPIError } from "better-auth/api";
import { decodeJwt } from "jose";
import { z } from "zod";

import {
  bindCredentialEvidence,
  type CredentialDocumentEvidence,
  type CredentialHumanityEvidence,
} from "@/lib/db/queries/humanity";

import { loadCredentialClaimsAndHumanity } from "./disclosure/claims";

const defaultCredentialLifetimeSeconds = 365 * 24 * 60 * 60;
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
  { expiresAt: number; statusEntryId: string }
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

// The signer samples iat before reading the lifetime. Using a second, later
// sample rounds the resulting expiry down even across a second boundary.
export function vendoredCredentialLifetimeSeconds(): number | undefined {
  const evidence = getBoundEvidence();
  if (!evidence) {
    return;
  }
  const remaining = evidence.expiresAt - Math.floor(Date.now() / 1000);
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
  const response = credentialResponse.safeParse(returned);
  if (response.success) {
    const [jwt] = response.data.credentials[0].credential.split("~", 1);
    const exp = decodeJwt(jwt ?? "").exp;
    if (
      exp !== undefined &&
      exp <= evidence.expiresAt &&
      exp > Date.now() / 1000
    ) {
      return;
    }
  }
  await adapter.delete({
    model: issuedCredentialModel,
    where: [{ field: "id", value: evidence.statusEntryId }],
  });
  throw credentialEvidenceChanged();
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
        const expiresAt = Math.floor(
          Math.min(
            documentDeadline
              ? Date.parse(documentDeadline)
              : Number.POSITIVE_INFINITY,
            humanityDeadline
              ? Date.parse(humanityDeadline)
              : Number.POSITIVE_INFINITY
          ) / 1000
        );
        requestStateStorage ??= await getRequestStateAsyncLocalStorage();
        const request = requestStateStorage.getStore();
        if (!(request && Number.isFinite(expiresAt))) {
          throw credentialEvidenceChanged();
        }
        boundEvidence.set(request, { expiresAt, statusEntryId: id });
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
