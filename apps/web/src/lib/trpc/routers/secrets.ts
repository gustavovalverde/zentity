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
import { and, eq, ne } from "drizzle-orm";
import { z } from "zod";

import { auth } from "@/lib/auth/auth-config";
import { getAuthenticationStateBySessionId } from "@/lib/auth/auth-context";
import { notifyRecoveryFactorChange } from "@/lib/auth/recovery-factors";
import { clearVaultFheRegistration } from "@/lib/db/queries/identity";
import {
  deleteVaultSecrets,
  getEncryptedSecretByUserAndType,
  getPasswordCredentialVersion,
  getSecretWrappersBySecretId,
  retireStoredSecretBlobs,
  updateEncryptedSecretMetadata,
} from "@/lib/db/queries/privacy";
import { accounts, passkeys } from "@/lib/db/schema/auth";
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
  vaultKeyCheckSchema,
  wrapperProofSchema,
} from "@/lib/privacy/secrets/wrapper-proof";
import {
  changeVaultWrapper,
  getWrapperCredentialReference,
  requireWrapperProof,
} from "@/lib/privacy/secrets/wrappers.server";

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
        Object.hasOwn(metadata, "bundleFingerprint")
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
function clientSecret<T extends { vaultKeyCheck: string | null }>({
  vaultKeyCheck: _keyCheck,
  ...secret
}: T) {
  return secret;
}

function clientWrapper({
  verifierHash: _verifierHash,
  ...wrapper
}: SecretWrapperRecord) {
  return wrapper;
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
      const passwordVersion = wrappers.some(
        (wrapper) => wrapper.kekSource === "opaque"
      )
        ? await getPasswordCredentialVersion(ctx.userId)
        : null;
      return {
        secret: clientSecret(secret),
        wrappers: wrappers
          .filter(
            (wrapper) =>
              wrapper.kekSource !== "opaque" ||
              (passwordVersion && wrapper.credentialVersion === passwordVersion)
          )
          .map(clientWrapper),
      };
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
        bundleFingerprint: sha256HexSchema.optional(),
        vaultKeyCheck: vaultKeyCheckSchema.optional(),
        proof: wrapperProofSchema.optional(),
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
      if (isRoot !== Boolean(input.bundleFingerprint)) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Only the vault root must declare an FHE public key fingerprint.",
        });
      }
      const commitment = input.credentialBindingCommitment;
      if (isRoot !== Boolean(commitment)) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "Only the vault root must declare its binding at creation.",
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

        if (isRoot) {
          await requireWrapperProof(
            tx,
            ctx.userId,
            {
              id: input.secretId,
              wrapperVersion: 0,
              vaultKeyCheck: input.vaultKeyCheck ?? null,
            },
            input,
            input.proof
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
            fheBundleFingerprint:
              input.bundleFingerprint?.toLowerCase() ?? null,
            fheRegistrationId: isRoot ? crypto.randomUUID() : null,
            bindingCommitment: commitment ?? null,
            vaultKeyCheck: isRoot ? input.vaultKeyCheck : null,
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
            credentialVersion: isRoot ? input.proof?.credentialVersion : null,
            ...(isRoot
              ? await getWrapperCredentialReference(
                  tx,
                  ctx.userId,
                  input.credentialId
                )
              : {}),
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

      return { secret: clientSecret(secret), wrapper: clientWrapper(wrapper) };
    }),

  addWrapper: protectedProcedure
    .input(
      z.object({
        secretId: z.string().min(1),
        credentialId: z.string().min(1),
        wrappedDek: wrappedDekSchema,
        proof: wrapperProofSchema.optional(),
        prfSalt: prfSaltSchema.optional(),
        kekSource: unlockingKekSourceSchema,
        /** Recovery key only: SHA-256 of `deriveRecoveryKeyVerifier`'s output. */
        verifierHash: sha256HexSchema.optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      assertUnlockingWrapper(input);
      const writesRecoveryKey = assertRecoveryKeyVerifier(input);
      const verifierHash = input.verifierHash?.toLowerCase();
      const { wrapper, notice, wrapperVersion } =
        await runSecretBlobTransaction(async (tx) => {
          const { previous, wrapper, wrapperVersion } =
            await changeVaultWrapper(
              tx,
              ctx.userId,
              { add: { ...input, userId: ctx.userId, verifierHash } },
              (factor) => requireRecoveryFactorChange(ctx, factor, tx),
              { proof: input.proof }
            );
          if (!wrapper) {
            throw new TRPCError({
              code: "INTERNAL_SERVER_ERROR",
              message: "Failed to write wrapper.",
            });
          }
          const change = previous
            ? "recovery_key_replaced"
            : "recovery_key_added";
          return {
            wrapper,
            wrapperVersion,
            notice: writesRecoveryKey && wrapper !== previous ? change : null,
          } as const;
        });
      if (notice) {
        await notifyRecoveryFactorChange({
          notice,
          userId: ctx.userId,
        });
      }

      return { wrapper: clientWrapper(wrapper), wrapperVersion };
    }),

  removeCredential: protectedProcedure
    .input(
      z.object({
        credentialId: z.string().min(1),
        proof: wrapperProofSchema.optional(),
        deleteCredential: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      if (
        input.deleteCredential &&
        ctx.authenticatedWith !== "session_cookie"
      ) {
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Sign in to remove this credential.",
        });
      }
      if (
        input.deleteCredential &&
        input.credentialId === OPAQUE_CREDENTIAL_ID
      ) {
        const { sessionConfig } = await auth.$context;
        if (
          sessionConfig.freshAge &&
          Date.now() - new Date(ctx.session.session.createdAt).getTime() >=
            sessionConfig.freshAge * 1000
        ) {
          throw new TRPCError({
            code: "FORBIDDEN",
            message: "Sign in again before removing your password.",
          });
        }
      }
      const { wrapperVersion } = await runSecretBlobTransaction((tx) =>
        changeVaultWrapper(
          tx,
          ctx.userId,
          { remove: input.credentialId },
          async (factor, credentialId) => {
            await requireRecoveryFactorChange(ctx, factor, tx);
            if (factor === "passkey") {
              await requirePasskeyRemoval(ctx, credentialId, tx);
            }
          },
          {
            proof: input.proof,
            deleteCredential: input.deleteCredential,
            credentialWrite: input.deleteCredential
              ? async () => {
                  if (input.credentialId === OPAQUE_CREDENTIAL_ID) {
                    const remaining = await tx
                      .select({ id: accounts.id })
                      .from(accounts)
                      .where(
                        and(
                          eq(accounts.userId, ctx.userId),
                          ne(accounts.providerId, "opaque")
                        )
                      )
                      .get();
                    if (!remaining) {
                      throw new TRPCError({
                        code: "BAD_REQUEST",
                        message:
                          "Link another sign-in account before removing your password.",
                      });
                    }
                    await tx
                      .delete(accounts)
                      .where(
                        and(
                          eq(accounts.userId, ctx.userId),
                          eq(accounts.providerId, "opaque")
                        )
                      )
                      .run();
                  } else if (
                    input.credentialId !== RECOVERY_KEY_CREDENTIAL_ID
                  ) {
                    await tx
                      .delete(passkeys)
                      .where(
                        and(
                          eq(passkeys.userId, ctx.userId),
                          eq(passkeys.credentialID, input.credentialId)
                        )
                      )
                      .run();
                  }
                }
              : undefined,
          }
        )
      );
      if (input.credentialId === RECOVERY_KEY_CREDENTIAL_ID) {
        await notifyRecoveryFactorChange({
          notice: "recovery_key_removed",
          userId: ctx.userId,
        });
      }
      if (
        input.deleteCredential &&
        input.credentialId !== RECOVERY_KEY_CREDENTIAL_ID
      ) {
        await notifyRecoveryFactorChange({
          notice:
            input.credentialId === OPAQUE_CREDENTIAL_ID
              ? "password_removed"
              : "passkey_removed",
          userId: ctx.userId,
        });
      }
      return { success: true, wrapperVersion };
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

      return { secret: clientSecret(updated) };
    }),
});
