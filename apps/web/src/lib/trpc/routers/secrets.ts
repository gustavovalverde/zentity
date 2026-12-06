/**
 * Encrypted Secrets Router
 *
 * Stores credential-wrapped secrets without server access to plaintext.
 * Unlocking credentials wrap only the vault root; every other secret is
 * wrapped under the vault key.
 */
import "server-only";

import crypto from "node:crypto";

import { TRPCError } from "@trpc/server";
import { and, eq } from "drizzle-orm";
import { z } from "zod";

import { getAuthenticationStateBySessionId } from "@/lib/auth/auth-context";
import { notifyRecoveryFactorChange } from "@/lib/auth/recovery-factors";
import { clearVaultFheRegistration } from "@/lib/db/queries/identity";
import {
  deleteVaultSecrets,
  detachVaultCredential,
  getEncryptedSecretByUserAndType,
  getSecretWrappersBySecretId,
  getVaultEnrollment,
  retireStoredSecretBlobs,
  updateEncryptedSecretMetadata,
  upsertCredentialBindingCommitment,
  upsertSecretWrapper,
} from "@/lib/db/queries/privacy";
import {
  encryptedSecrets,
  type SecretWrapperRecord,
  secretWrappers,
} from "@/lib/db/schema/privacy";
import {
  kekSourceSchema,
  OPAQUE_CREDENTIAL_ID,
  prfSaltSchema,
  RECOVERY_KEY_CREDENTIAL_ID,
  secretTypeSchema,
  unlockingKekSourceSchema,
  VAULT_KEY_CREDENTIAL_ID,
  VAULT_ROOT_SECRET_TYPE,
  wrappedDekSchema,
} from "@/lib/privacy/secrets/catalog";
import {
  computeSecretBlobRef,
  getSecretBlobMaxBytes,
  isValidSecretBlobRef,
} from "@/lib/privacy/secrets/storage.server";
import {
  claimSecretUpload,
  deleteRetiredSecretBlob,
  discardPendingSecretUpload,
  runSecretBlobTransaction,
} from "@/lib/privacy/secrets/uploads.server";
import { getVaultAccess } from "@/lib/privacy/secrets/vault-access";

import {
  protectedProcedure,
  requirePasskeyRemoval,
  requireRecoveryFactorChange,
  router,
} from "../server";
import {
  credentialBindingCommitmentSchema,
  requireFreshCredentialBindingConfirmation,
} from "./credential-bindings";

const metadataSchema = z
  .record(z.string(), z.unknown())
  .refine(
    (metadata) =>
      !(
        Object.hasOwn(metadata, "keyId") ||
        Object.hasOwn(metadata, "publicKeyFingerprint")
      ),
    { message: "FHE registration fields are server-owned." }
  )
  .nullable()
  .optional();
const sha256HexSchema = z.string().regex(/^[a-fA-F0-9]{64}$/);

const VAULT_RESET_FRESHNESS_MS = 15 * 60 * 1000;

/**
 * Ids that name a factor other than a passkey. A passkey wrapper under one
 * would replace that factor's wrapper, since wrappers are keyed by
 * (secret, credential id).
 */
function isReservedCredentialId(credentialId: string): boolean {
  return (
    credentialId === OPAQUE_CREDENTIAL_ID ||
    credentialId === RECOVERY_KEY_CREDENTIAL_ID ||
    credentialId === VAULT_KEY_CREDENTIAL_ID
  );
}

function assertUnlockingWrapper(input: {
  credentialId: string;
  kekSource: z.infer<typeof unlockingKekSourceSchema>;
  prfSalt?: string | undefined;
}) {
  const valid =
    (input.kekSource === "prf" &&
      Boolean(input.prfSalt) &&
      !isReservedCredentialId(input.credentialId)) ||
    (input.kekSource === "opaque" &&
      input.credentialId === OPAQUE_CREDENTIAL_ID) ||
    (input.kekSource === "recovery_key" &&
      input.credentialId === RECOVERY_KEY_CREDENTIAL_ID);
  if (!valid) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "Credential does not match its key source.",
    });
  }
}

function assertWrapperForSecretType(input: {
  credentialId: string;
  kekSource: z.infer<typeof kekSourceSchema>;
  prfSalt?: string | undefined;
  secretType: z.infer<typeof secretTypeSchema>;
}) {
  if (input.secretType !== VAULT_ROOT_SECRET_TYPE) {
    if (
      input.kekSource !== "vault" ||
      input.credentialId !== VAULT_KEY_CREDENTIAL_ID
    ) {
      throw new TRPCError({
        code: "BAD_REQUEST",
        message: "Vault secrets must be wrapped under the vault key.",
      });
    }
    return;
  }

  const kekSource = unlockingKekSourceSchema.safeParse(input.kekSource);
  if (!kekSource.success) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "The vault root must be wrapped by a credential that opens it.",
    });
  }
  assertUnlockingWrapper({ ...input, kekSource: kekSource.data });
}

/** Only a recovery key wrapper carries a verifier, and it must. */
function assertRecoveryKeyVerifier(input: {
  credentialId: string;
  verifierHash?: string | undefined;
}): boolean {
  const writesRecoveryKey = input.credentialId === RECOVERY_KEY_CREDENTIAL_ID;
  if (writesRecoveryKey !== Boolean(input.verifierHash)) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "Only a recovery key carries a verifier, and it must.",
    });
  }
  return writesRecoveryKey;
}

/** A wrapper as the browser sees it: the recovery key verifier stays here. */
function clientWrapper({
  verifierHash: _verifierHash,
  ...wrapper
}: SecretWrapperRecord) {
  return wrapper;
}

async function requireVaultRoot(userId: string) {
  const root = await getEncryptedSecretByUserAndType(
    userId,
    VAULT_ROOT_SECRET_TYPE
  );
  if (!root) {
    throw new TRPCError({
      code: "NOT_FOUND",
      message: "Encryption keys are not set up.",
    });
  }
  return root;
}

export const secretsRouter = router({
  getPasskeyUser: protectedProcedure.query(({ ctx }) => ({
    userId: ctx.userId,
    email: ctx.session.user.email,
    displayName: ctx.session.user.email,
  })),

  getSecretBundle: protectedProcedure
    .input(z.object({ secretType: secretTypeSchema }))
    .query(async ({ ctx, input }) => {
      const secret = await getEncryptedSecretByUserAndType(
        ctx.userId,
        input.secretType
      );
      if (!secret) {
        return { secret: null, wrappers: [] };
      }

      const wrappers = await getSecretWrappersBySecretId(secret.id);
      return { secret, wrappers: wrappers.map(clientWrapper) };
    }),

  access: protectedProcedure.query(({ ctx }) => getVaultAccess(ctx.userId)),

  storeSecret: protectedProcedure
    .input(
      z.object({
        secretId: z.string().min(1),
        vaultRootId: z.string().min(1).optional(),
        secretType: secretTypeSchema,
        blobRef: z.string().min(1),
        blobHash: sha256HexSchema,
        blobSize: z.number().int().nonnegative(),
        wrappedDek: wrappedDekSchema,
        prfSalt: prfSaltSchema.optional(),
        credentialId: z.string().min(1),
        metadata: metadataSchema,
        publicKeyFingerprint: sha256HexSchema.optional(),
        credentialBindingCommitment:
          credentialBindingCommitmentSchema.optional(),
        kekSource: kekSourceSchema,
        /** Recovery key root only: SHA-256 of `deriveRecoveryKeyVerifier`'s output. */
        verifierHash: sha256HexSchema.optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const expectedBlobRef = computeSecretBlobRef(input.secretId);
      const normalizedBlobRef = input.blobRef.trim().toLowerCase();
      if (
        !isValidSecretBlobRef(normalizedBlobRef) ||
        normalizedBlobRef !== expectedBlobRef
      ) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "Invalid blob reference.",
        });
      }

      const maxBytes = getSecretBlobMaxBytes();
      if (input.blobSize > maxBytes) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "Secret blob too large.",
        });
      }

      assertWrapperForSecretType(input);
      const writesRecoveryKey = assertRecoveryKeyVerifier(input);
      const isRoot = input.secretType === VAULT_ROOT_SECRET_TYPE;
      if (isRoot !== Boolean(input.publicKeyFingerprint)) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Only the vault root must declare an FHE public key fingerprint.",
        });
      }
      const commitment = input.credentialBindingCommitment;
      if (writesRecoveryKey !== Boolean(commitment)) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Only a recovery-key vault must declare its binding at creation.",
        });
      }
      if (writesRecoveryKey) {
        await requireRecoveryFactorChange(ctx, "recovery_key");
      }
      const upload = { secretId: input.secretId, userId: ctx.userId };
      const metadata = input.metadata ?? null;
      const blobHash = input.blobHash.toLowerCase();

      const retiredBlobIds = await runSecretBlobTransaction(async (tx) => {
        const existing = await tx
          .select({
            id: encryptedSecrets.id,
            blobRef: encryptedSecrets.blobRef,
            blobHash: encryptedSecrets.blobHash,
            blobSize: encryptedSecrets.blobSize,
          })
          .from(encryptedSecrets)
          .where(
            and(
              eq(encryptedSecrets.userId, ctx.userId),
              eq(encryptedSecrets.secretType, input.secretType)
            )
          )
          .limit(1)
          .get();

        if (isRoot && existing) {
          await discardPendingSecretUpload(tx, upload);
          return null;
        }
        if (!isRoot) {
          const root = await getEncryptedSecretByUserAndType(
            ctx.userId,
            VAULT_ROOT_SECRET_TYPE,
            tx
          );
          if (!root || root.id !== input.vaultRootId) {
            await discardPendingSecretUpload(tx, upload);
            return null;
          }
        }
        const repeatsClaim =
          existing?.id === input.secretId &&
          existing.blobRef === expectedBlobRef &&
          existing.blobHash === blobHash &&
          existing.blobSize === input.blobSize;
        if (
          !(
            repeatsClaim ||
            (await claimSecretUpload(tx, {
              ...upload,
              blobHash,
              blobSize: input.blobSize,
            }))
          )
        ) {
          throw new TRPCError({
            code: "BAD_REQUEST",
            message: "Upload the encrypted blob before storing this secret.",
          });
        }

        const recoveryAuth =
          writesRecoveryKey && ctx.authenticatedWith === "session_cookie"
            ? await getAuthenticationStateBySessionId(
                ctx.session.session.id,
                tx
              )
            : null;
        if (writesRecoveryKey) {
          requireFreshCredentialBindingConfirmation(
            recoveryAuth ? recoveryAuth.authenticatedAt * 1000 : null,
            { recoveryKey: true }
          );
        }

        let retired: string[] = [];
        if (existing && existing.id !== input.secretId) {
          const filter = eq(encryptedSecrets.id, existing.id);
          retired = await retireStoredSecretBlobs(tx, filter);
          await tx
            .delete(secretWrappers)
            .where(eq(secretWrappers.secretId, existing.id))
            .run();
          await tx.delete(encryptedSecrets).where(filter).run();
        }

        await tx
          .insert(encryptedSecrets)
          .values({
            id: input.secretId,
            userId: ctx.userId,
            secretType: input.secretType,
            blobRef: expectedBlobRef,
            blobHash,
            blobSize: input.blobSize,
            fhePublicKeyFingerprint:
              input.publicKeyFingerprint?.toLowerCase() ?? null,
            fheRegistrationId: isRoot ? crypto.randomUUID() : null,
            metadata,
          })
          .onConflictDoUpdate({
            target: [encryptedSecrets.userId, encryptedSecrets.secretType],
            set: {
              blobRef: expectedBlobRef,
              blobHash,
              blobSize: input.blobSize,
              metadata,
            },
          })
          .run();

        await tx
          .insert(secretWrappers)
          .values({
            secretId: input.secretId,
            userId: ctx.userId,
            credentialId: input.credentialId,
            wrappedDek: input.wrappedDek,
            prfSalt: input.prfSalt ?? null,
            kekSource: input.kekSource,
            verifierHash: input.verifierHash?.toLowerCase() ?? null,
          })
          .onConflictDoUpdate({
            target: [secretWrappers.secretId, secretWrappers.credentialId],
            set: {
              wrappedDek: input.wrappedDek,
              prfSalt: input.prfSalt ?? null,
              kekSource: input.kekSource,
              verifierHash: input.verifierHash?.toLowerCase() ?? null,
            },
          })
          .run();

        if (commitment && recoveryAuth) {
          await upsertCredentialBindingCommitment(
            {
              id: crypto.randomUUID(),
              secretId: input.secretId,
              userId: ctx.userId,
              credentialId: input.credentialId,
              credentialKind: "recovery_key",
              commitment,
              authContextId: recoveryAuth.id,
            },
            tx
          );
        }

        return retired;
      });

      if (!retiredBlobIds) {
        throw new TRPCError({
          code: "CONFLICT",
          message: "Your vault changed. Continue with the current vault.",
        });
      }
      for (const id of retiredBlobIds) {
        await deleteRetiredSecretBlob(id);
      }
      if (writesRecoveryKey) {
        await notifyRecoveryFactorChange({
          notice: "recovery_key_added",
          userId: ctx.userId,
        });
      }

      const secret = await getEncryptedSecretByUserAndType(
        ctx.userId,
        input.secretType
      );
      const wrappers = secret
        ? await getSecretWrappersBySecretId(secret.id)
        : [];
      const wrapper = wrappers.find(
        (w) => w.credentialId === input.credentialId
      );

      if (!(secret && wrapper)) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: "Failed to store secret.",
        });
      }

      return { secret, wrapper: clientWrapper(wrapper) };
    }),

  addWrapper: protectedProcedure
    .input(
      z.object({
        secretId: z.string().min(1),
        credentialId: z.string().min(1),
        wrappedDek: wrappedDekSchema,
        prfSalt: prfSaltSchema.optional(),
        kekSource: unlockingKekSourceSchema,
        /** Recovery key only: SHA-256 of `deriveRecoveryKeyVerifier`'s output. */
        verifierHash: sha256HexSchema.optional(),
        credentialBindingCommitment:
          credentialBindingCommitmentSchema.optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      assertUnlockingWrapper(input);
      const writesRecoveryKey = assertRecoveryKeyVerifier(input);
      if (writesRecoveryKey) {
        await requireRecoveryFactorChange(ctx, "recovery_key");
      }
      const commitment = input.credentialBindingCommitment;
      if (commitment && !writesRecoveryKey) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "Only a recovery key can save a binding with its wrapper.",
        });
      }
      const authContext = commitment
        ? await getAuthenticationStateBySessionId(ctx.session.session.id)
        : null;

      const verifierHash = input.verifierHash?.toLowerCase();
      const { wrapper, notice } = await runSecretBlobTransaction(async (tx) => {
        const enrollment = await getVaultEnrollment(ctx.userId, tx);
        if (enrollment?.secretId !== input.secretId) {
          throw new TRPCError({
            code: "CONFLICT",
            message: "Encryption keys changed. Please try again.",
          });
        }
        const previous = writesRecoveryKey
          ? await tx
              .select()
              .from(secretWrappers)
              .where(
                and(
                  eq(secretWrappers.secretId, input.secretId),
                  eq(secretWrappers.credentialId, input.credentialId)
                )
              )
              .get()
          : undefined;
        const sameRecoveryKey =
          previous && previous.verifierHash === verifierHash;
        if (commitment && !enrollment.commitments.includes(commitment)) {
          requireFreshCredentialBindingConfirmation(
            authContext ? authContext.authenticatedAt * 1000 : null
          );
        }
        const wrapper = sameRecoveryKey
          ? previous
          : await upsertSecretWrapper(
              {
                secretId: input.secretId,
                userId: ctx.userId,
                credentialId: input.credentialId,
                wrappedDek: input.wrappedDek,
                prfSalt: input.prfSalt,
                kekSource: input.kekSource,
                verifierHash,
              },
              tx
            );
        if (commitment) {
          await upsertCredentialBindingCommitment(
            {
              id: crypto.randomUUID(),
              secretId: input.secretId,
              userId: ctx.userId,
              credentialId: input.credentialId,
              credentialKind: "recovery_key",
              commitment,
              authContextId: authContext?.id ?? null,
            },
            tx
          );
        }
        const change = previous
          ? "recovery_key_replaced"
          : "recovery_key_added";
        return {
          wrapper,
          notice: writesRecoveryKey && !sameRecoveryKey ? change : null,
        } as const;
      });
      if (notice) {
        await notifyRecoveryFactorChange({
          notice,
          userId: ctx.userId,
        });
      }

      return { wrapper: clientWrapper(wrapper) };
    }),

  removeCredential: protectedProcedure
    .input(z.object({ credentialId: z.string().min(1) }))
    .mutation(async ({ ctx, input }) => {
      const root = await requireVaultRoot(ctx.userId);
      const wrappers = await getSecretWrappersBySecretId(root.id);

      const wrapper = wrappers.find(
        (w) => w.credentialId === input.credentialId
      );
      const kekSource = unlockingKekSourceSchema.safeParse(wrapper?.kekSource);
      if (!kekSource.success) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "This credential does not unlock your encrypted data.",
        });
      }
      if (kekSource.data === "prf") {
        await requirePasskeyRemoval(ctx, input.credentialId);
      } else {
        await requireRecoveryFactorChange(
          ctx,
          kekSource.data === "opaque" ? "password" : "recovery_key"
        );
      }

      const remaining = wrappers.filter(
        (w) => w.credentialId !== input.credentialId
      );
      if (remaining.length === 0) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Add another way to open your encrypted data before removing this one.",
        });
      }

      await detachVaultCredential(ctx.userId, input.credentialId);
      if (input.credentialId === RECOVERY_KEY_CREDENTIAL_ID) {
        await notifyRecoveryFactorChange({
          notice: "recovery_key_removed",
          userId: ctx.userId,
        });
      }
      return { success: true };
    }),

  resetVault: protectedProcedure.mutation(async ({ ctx }) => {
    const authState =
      (await getAuthenticationStateBySessionId(ctx.session.session.id)) ??
      ctx.authContext ??
      null;
    if (
      !authState ||
      Date.now() - authState.authenticatedAt * 1000 > VAULT_RESET_FRESHNESS_MS
    ) {
      throw new TRPCError({
        code: "FORBIDDEN",
        message: "Sign in again to start over with new keys.",
      });
    }
    await requireRecoveryFactorChange(ctx, "vault_reset");

    const { blobIds, hadSecrets } = await runSecretBlobTransaction(
      async (tx) => {
        await clearVaultFheRegistration(ctx.userId, tx);
        return deleteVaultSecrets([ctx.userId], tx);
      }
    );
    for (const id of blobIds) {
      await deleteRetiredSecretBlob(id);
    }
    if (hadSecrets) {
      await notifyRecoveryFactorChange({
        notice: "vault_reset",
        userId: ctx.userId,
      });
    }

    return { success: true };
  }),

  updateSecretMetadata: protectedProcedure
    .input(
      z.object({
        secretType: secretTypeSchema,
        secretId: z.string().optional(),
        metadata: metadataSchema,
      })
    )
    .mutation(async ({ ctx, input }) => {
      const existing = await getEncryptedSecretByUserAndType(
        ctx.userId,
        input.secretType
      );
      if (!existing || (input.secretId && existing.id !== input.secretId)) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "Secret not found.",
        });
      }

      const mergedMetadata = { ...existing.metadata, ...input.metadata };

      const updated = await updateEncryptedSecretMetadata({
        userId: ctx.userId,
        secretType: input.secretType,
        secretId: existing.id,
        metadata: mergedMetadata,
      });

      if (!updated) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "Secret not found.",
        });
      }

      return { secret: updated };
    }),
});
