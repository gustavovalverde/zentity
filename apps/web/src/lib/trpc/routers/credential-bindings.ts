import "server-only";

import type { AuthenticationState } from "@zentity/sdk/protocol";

import crypto from "node:crypto";

import { TRPCError } from "@trpc/server";
import { and, eq } from "drizzle-orm";
import { z } from "zod";

import { getAuthenticationStateBySessionId } from "@/lib/auth/auth-context";
import { matchesRecoveryKeyVerifier } from "@/lib/auth/recovery-factors";
import { db } from "@/lib/db/connection";
import {
  getVaultEnrollment,
  upsertCredentialBindingCommitment,
} from "@/lib/db/queries/privacy";
import { passkeys } from "@/lib/db/schema/auth";
import { encryptedSecrets, secretWrappers } from "@/lib/db/schema/privacy";
import { RECOVERY_KEY_CREDENTIAL_ID } from "@/lib/privacy/secrets/catalog";

import { protectedProcedure, router } from "../server";

const CREDENTIAL_BINDING_FRESHNESS_MS = 5 * 60 * 1000;

export const credentialBindingCommitmentSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]+$/)
  .transform((value) => value.toLowerCase());

async function passkeyRegisteredAt(
  userId: string,
  credentialId: string
): Promise<number | null> {
  const passkey = await db
    .select({ createdAt: passkeys.createdAt })
    .from(passkeys)
    .where(
      and(eq(passkeys.userId, userId), eq(passkeys.credentialID, credentialId))
    )
    .limit(1)
    .get();
  return passkey ? passkey.createdAt.getTime() : null;
}

async function credentialConfirmedAt(params: {
  authContext: AuthenticationState | null;
  credentialId: string;
  credentialKind: "passkey" | "opaque" | "recovery_key";
  userId: string;
}): Promise<number | null> {
  const { authContext, credentialKind } = params;
  if (
    authContext &&
    (authContext.loginMethod === credentialKind ||
      credentialKind === "recovery_key")
  ) {
    return authContext.authenticatedAt * 1000;
  }
  return credentialKind === "passkey"
    ? await passkeyRegisteredAt(params.userId, params.credentialId)
    : null;
}

function isCredentialBindingConfirmationFresh(confirmedAtMs: number | null) {
  return (
    confirmedAtMs !== null &&
    Date.now() - confirmedAtMs <= CREDENTIAL_BINDING_FRESHNESS_MS
  );
}

export function requireFreshCredentialBindingConfirmation(
  confirmedAtMs: number | null,
  options: { recoveryKey?: boolean } = {}
) {
  if (confirmedAtMs === null) {
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "Fresh credential confirmation is required.",
    });
  }
  if (!isCredentialBindingConfirmationFresh(confirmedAtMs)) {
    throw new TRPCError({
      code: "FORBIDDEN",
      message: options.recoveryKey
        ? "Sign in again, then return here and enter the same recovery words."
        : "Credential confirmation expired. Please try again.",
    });
  }
}

const bindingInput = z.object({
  secretId: z.string().min(1),
  credentialId: z.string().min(1),
  credentialBindingCommitment: credentialBindingCommitmentSchema,
});

export const credentialBindingsRouter = router({
  enrollmentStatus: protectedProcedure.query(async ({ ctx }) => {
    const enrollment = await getVaultEnrollment(ctx.userId);
    return (
      enrollment && {
        secretId: enrollment.secretId,
        keyId: enrollment.keyId,
        hasUnlockingWrapper: enrollment.hasUnlockingWrapper,
        hasBinding: enrollment.commitments.length > 0,
      }
    );
  }),
  recoveryKeyConfirmation: protectedProcedure.query(async ({ ctx }) => {
    const authContext = await getAuthenticationStateBySessionId(
      ctx.session.session.id
    );
    return {
      confirmed:
        ctx.authenticatedWith === "session_cookie" &&
        isCredentialBindingConfirmationFresh(
          authContext ? authContext.authenticatedAt * 1000 : null
        ),
    };
  }),
  register: protectedProcedure
    .input(
      z.discriminatedUnion("credentialKind", [
        bindingInput.extend({ credentialKind: z.enum(["passkey", "opaque"]) }),
        bindingInput.extend({
          credentialKind: z.literal("recovery_key"),
          credentialId: z.literal(RECOVERY_KEY_CREDENTIAL_ID),
          recoveryKeyVerifier: z.base64url().length(43),
        }),
      ])
    )
    .mutation(async ({ ctx, input }) => {
      const authContext =
        (await getAuthenticationStateBySessionId(ctx.session.session.id)) ??
        ctx.authContext ??
        null;
      const confirmedAtMs = await credentialConfirmedAt({
        authContext,
        credentialId: input.credentialId,
        credentialKind: input.credentialKind,
        userId: ctx.userId,
      });
      requireFreshCredentialBindingConfirmation(confirmedAtMs, {
        recoveryKey: input.credentialKind === "recovery_key",
      });

      return await db.transaction(async (tx) => {
        const wrapper = await tx
          .select({ verifierHash: secretWrappers.verifierHash })
          .from(secretWrappers)
          .innerJoin(
            encryptedSecrets,
            eq(encryptedSecrets.id, secretWrappers.secretId)
          )
          .where(
            and(
              eq(encryptedSecrets.id, input.secretId),
              eq(encryptedSecrets.userId, ctx.userId),
              eq(encryptedSecrets.secretType, "fhe_keys"),
              eq(secretWrappers.credentialId, input.credentialId),
              eq(
                secretWrappers.kekSource,
                input.credentialKind === "passkey"
                  ? "prf"
                  : input.credentialKind
              )
            )
          )
          .limit(1)
          .get();

        if (!wrapper) {
          throw new TRPCError({
            code: "BAD_REQUEST",
            message:
              "Credential binding must match an enrolled FHE key wrapper.",
          });
        }
        if (
          input.credentialKind === "recovery_key" &&
          !(
            ctx.authenticatedWith === "session_cookie" &&
            wrapper.verifierHash &&
            matchesRecoveryKeyVerifier(
              input.recoveryKeyVerifier,
              wrapper.verifierHash
            )
          )
        ) {
          throw new TRPCError({
            code: "FORBIDDEN",
            message:
              "Confirm your current recovery key to bind your encryption keys.",
          });
        }

        const commitment = await upsertCredentialBindingCommitment(
          {
            id: crypto.randomUUID(),
            secretId: input.secretId,
            userId: ctx.userId,
            credentialId: input.credentialId,
            credentialKind: input.credentialKind,
            commitment: input.credentialBindingCommitment,
            authContextId: authContext?.id ?? null,
          },
          tx
        );

        return { credentialBindingId: commitment.id };
      });
    }),
});
