import "server-only";

import { TRPCError } from "@trpc/server";
import { z } from "zod";

import { getAuthenticationStateBySessionId } from "@/lib/auth/auth-context";
import { getVaultEnrollment } from "@/lib/db/queries/privacy";
import { BN254_FR_MODULUS } from "@/lib/privacy/zk/proof-types";

import { protectedProcedure, router } from "../server";

const CREDENTIAL_BINDING_FRESHNESS_MS = 5 * 60 * 1000;

export const credentialBindingCommitmentSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]{1,64}$/)
  .pipe(
    z.string().refine((value) => {
      const commitment = BigInt(value);
      return commitment > 0n && commitment < BN254_FR_MODULUS;
    }, "Commitment must be a nonzero binding circuit field element.")
  )
  .transform((value) => value.toLowerCase());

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

export const credentialBindingsRouter = router({
  enrollmentStatus: protectedProcedure.query(async ({ ctx }) => {
    const enrollment = await getVaultEnrollment(ctx.userId);
    return (
      enrollment && {
        secretId: enrollment.secretId,
        keyId: enrollment.keyId,
        hasUnlockingWrapper: enrollment.hasUnlockingWrapper,
        hasBinding: Boolean(enrollment.commitment),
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
});
