import type { DBAdapter } from "@better-auth/core/db/adapter";
import type { ResolveClaimsInput } from "@better-auth/oidc4vci";

import { defineRequestState } from "@better-auth/core/context";
import { z } from "zod";

import {
  bindCredentialEvidence,
  type CredentialDocumentEvidence,
  type CredentialHumanityEvidence,
} from "@/lib/db/queries/humanity";

import {
  credentialEvidenceChanged,
  floorCredentialExpiry,
  recordCredentialExpiryCap,
} from "./credential-expiry";
import { loadCredentialClaimsAndHumanity } from "./disclosure/claims";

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
        await recordCredentialExpiryCap(
          floorCredentialExpiry(documentDeadline, humanityDeadline),
          { userId, statusListId, statusListIndex }
        );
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
