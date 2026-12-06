import type { DBAdapter } from "@better-auth/core/db/adapter";
import type { ResolveClaimsInput } from "@better-auth/oidc4vci";

import { defineRequestState } from "@better-auth/core/context";
import { APIError } from "better-auth";
import { z } from "zod";

import {
  type CredentialHumanityEvidence,
  recordCredentialHumanityDependency,
} from "@/lib/db/queries/humanity";

import { loadCredentialClaimsAndHumanity } from "./disclosure/claims";

const issuedCredentialModel = "oidc4vciIssuedCredential";
const statusEntry = z.object({
  id: z.string(),
  userId: z.string(),
  statusListId: z.string(),
  statusListIndex: z.number(),
});
const humanityDependency = defineRequestState<{
  evidence: CredentialHumanityEvidence | null;
  userId: string;
} | null>(() => null);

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
  const { claims, humanityEvidence } = await loadCredentialClaimsAndHumanity(
    user.id,
    requestedClaims
  );
  if (humanityEvidence === undefined) {
    throw credentialEvidenceChanged();
  }
  await humanityDependency.set({ evidence: humanityEvidence, userId: user.id });
  return claims;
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

    const dependency = await humanityDependency.get();
    const entry = await create<T, R>(input);
    const { id, userId, statusListId, statusListIndex } =
      statusEntry.parse(entry);
    try {
      if (
        dependency?.userId !== userId ||
        !(await recordCredentialHumanityDependency({
          evidence: dependency.evidence,
          userId,
          statusListId,
          statusListIndex,
        }))
      ) {
        throw credentialEvidenceChanged();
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
