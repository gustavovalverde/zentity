import "server-only";

import type { RecoveryFactorChange } from "@/lib/auth/recovery-factors";
import type { DbExecutor } from "@/lib/db/connection";
import type {
  EncryptedSecretRecord,
  SecretWrapperRecord,
} from "@/lib/db/schema/privacy";

import { createHash, timingSafeEqual } from "node:crypto";

import { TRPCError } from "@trpc/server";
import { and, eq, gt } from "drizzle-orm";

import {
  getEncryptedSecretByUserAndType,
  getPasswordCredentialVersion,
  getSecretWrappersBySecretId,
  upsertSecretWrapper,
} from "@/lib/db/queries/privacy";
import { accounts, passkeys, sessions } from "@/lib/db/schema/auth";
import { encryptedSecrets, secretWrappers } from "@/lib/db/schema/privacy";

import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
  VAULT_KEY_CREDENTIAL_ID,
  VAULT_ROOT_SECRET_TYPE,
} from "./catalog";
import { getVaultAccess } from "./vault-access";
import {
  verifyWrapperChange,
  type WrapperChange,
  type WrapperProof,
  wrapperWriteColumns,
} from "./wrapper-proof";

const WRAPPER_RECOVERY_FACTOR = {
  prf: "passkey",
  opaque: "password",
  recovery_key: "recovery_key",
} as const satisfies Record<string, RecoveryFactorChange>;

type WrapperInput = Parameters<typeof upsertSecretWrapper>[0];

export async function readCredentialVersion(
  tx: DbExecutor,
  userId: string,
  credentialId: string
): Promise<string | null> {
  if (credentialId === OPAQUE_CREDENTIAL_ID) {
    return getPasswordCredentialVersion(userId, tx);
  }
  if (credentialId === RECOVERY_KEY_CREDENTIAL_ID) {
    return credentialId;
  }
  const passkey = await tx
    .select({ credentialId: passkeys.credentialID })
    .from(passkeys)
    .where(
      and(eq(passkeys.userId, userId), eq(passkeys.credentialID, credentialId))
    )
    .get();
  return passkey?.credentialId ?? null;
}

export async function getWrapperCredentialReference(
  tx: DbExecutor,
  userId: string,
  credentialId: string
) {
  if (credentialId === OPAQUE_CREDENTIAL_ID) {
    const account = await tx
      .select({ id: accounts.id })
      .from(accounts)
      .where(
        and(eq(accounts.userId, userId), eq(accounts.providerId, "opaque"))
      )
      .get();
    if (account) {
      return { passwordAccountId: account.id };
    }
  } else if (
    credentialId === RECOVERY_KEY_CREDENTIAL_ID ||
    credentialId === VAULT_KEY_CREDENTIAL_ID
  ) {
    return {};
  } else {
    const passkey = await tx
      .select({ id: passkeys.id })
      .from(passkeys)
      .where(
        and(
          eq(passkeys.userId, userId),
          eq(passkeys.credentialID, credentialId)
        )
      )
      .get();
    if (passkey) {
      return { passkeyId: passkey.id };
    }
  }
  throw new TRPCError({
    code: "CONFLICT",
    message: "Your sign-in credential changed. Please try again.",
  });
}

type RootState = Pick<
  EncryptedSecretRecord,
  "id" | "wrapperVersion" | "vaultSigningPublicKey"
>;

async function requireWrapperProof(
  tx: DbExecutor,
  userId: string,
  root: RootState,
  change: WrapperChange,
  proof: WrapperProof | undefined
) {
  if (!(proof && root.vaultSigningPublicKey)) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "Open your vault before changing how it is protected.",
    });
  }
  const credentialVersion =
    change.credentialId === VAULT_KEY_CREDENTIAL_ID
      ? root.id
      : await readCredentialVersion(tx, userId, change.credentialId);
  if (
    proof.expectedVersion !== root.wrapperVersion ||
    proof.credentialVersion !== credentialVersion
  ) {
    throw new TRPCError({
      code: "CONFLICT",
      message: "Your vault or sign-in credential changed. Please try again.",
    });
  }
  if (!(await verifyWrapperChange(root.vaultSigningPublicKey, change, proof))) {
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "This operation could not confirm your vault key.",
    });
  }
  return proof;
}

async function reserveWrapperChange(tx: DbExecutor, root: RootState) {
  const claimed = await tx
    .update(encryptedSecrets)
    .set({ wrapperVersion: root.wrapperVersion + 1 })
    .where(
      and(
        eq(encryptedSecrets.id, root.id),
        eq(encryptedSecrets.wrapperVersion, root.wrapperVersion)
      )
    )
    .returning({ id: encryptedSecrets.id })
    .get();
  if (!claimed) {
    throw new TRPCError({
      code: "CONFLICT",
      message: "Your vault changed. Please try again.",
    });
  }
}

const RECOVERY_KEY_VERIFIER_BYTES = 32;

export function matchesRecoveryKeyVerifier(
  encodedVerifier: string,
  verifierHash: string
): boolean {
  const verifier = Buffer.from(encodedVerifier, "base64url");
  return (
    verifier.byteLength === RECOVERY_KEY_VERIFIER_BYTES &&
    timingSafeEqual(
      createHash("sha256").update(verifier).digest(),
      Buffer.from(verifierHash, "hex")
    )
  );
}

type WrapperWriteAuthorization =
  | {
      kind: "browser_session";
      sessionId: string;
      authorize: (
        factor: RecoveryFactorChange,
        credentialId: string
      ) => Promise<void> | void;
    }
  | {
      kind: "reset_link_recovery";
      resetUserId: string;
      recoveryKeyVerifier: string;
    };

export async function changeVaultWrapper(
  tx: DbExecutor,
  userId: string,
  change: { add: WrapperInput } | { remove: string },
  authorization: WrapperWriteAuthorization,
  options: {
    proof?: WrapperProof | undefined;
    replacementCredentialVersion?: string | undefined;
    replacementRegistrationDigest?: string | undefined;
    credentialWrite?: (() => Promise<void>) | undefined;
    deleteCredential?: boolean | undefined;
    store?: {
      root: RootState;
      secretType: string;
      persist: () => Promise<void>;
    };
  }
): Promise<{
  wrapperVersion: number;
  previous: SecretWrapperRecord | undefined;
  wrapper: SecretWrapperRecord | null;
}> {
  const current = await getEncryptedSecretByUserAndType(
    userId,
    VAULT_ROOT_SECRET_TYPE,
    tx
  );
  const store = options.store;
  const root = current ?? store?.root;
  const creatingRoot = store?.secretType === VAULT_ROOT_SECRET_TYPE;
  if (
    !root ||
    (store
      ? store.root.id !== root.id ||
        (creatingRoot ? Boolean(current) : !current)
      : "add" in change && change.add.secretId !== root.id)
  ) {
    throw new TRPCError({
      code: "CONFLICT",
      message: "Your vault changed. Please try again.",
    });
  }

  const credentialId =
    "add" in change ? change.add.credentialId : change.remove;
  const secretId = "add" in change ? change.add.secretId : root.id;
  const wrappers = await getSecretWrappersBySecretId(secretId, tx);
  const previous = wrappers.find(
    (wrapper) => wrapper.credentialId === credentialId
  );
  const source = "add" in change ? change.add.kekSource : previous?.kekSource;
  const factor =
    WRAPPER_RECOVERY_FACTOR[source as keyof typeof WRAPPER_RECOVERY_FACTOR];
  if (
    !(
      factor ||
      (store && source === "vault" && credentialId === VAULT_KEY_CREDENTIAL_ID)
    )
  ) {
    throw new TRPCError({
      code: "NOT_FOUND",
      message: "This credential does not unlock your encrypted data.",
    });
  }

  if (authorization.kind === "browser_session") {
    const session = await tx
      .select({ id: sessions.id })
      .from(sessions)
      .where(
        and(
          eq(sessions.id, authorization.sessionId),
          eq(sessions.userId, userId),
          gt(sessions.expiresAt, new Date())
        )
      )
      .get();
    if (!session) {
      throw new TRPCError({
        code: "FORBIDDEN",
        message: "Sign in again before changing your vault.",
      });
    }
    if (factor) {
      await authorization.authorize(factor, credentialId);
    }
  } else {
    const recovery = wrappers.find(
      (wrapper) => wrapper.credentialId === RECOVERY_KEY_CREDENTIAL_ID
    );
    if (
      authorization.resetUserId !== userId ||
      !(
        "add" in change &&
        factor === "password" &&
        options.replacementCredentialVersion &&
        recovery?.verifierHash
      ) ||
      !matchesRecoveryKeyVerifier(
        authorization.recoveryKeyVerifier,
        recovery.verifierHash
      )
    ) {
      throw new TRPCError({
        code: "FORBIDDEN",
        message: "Enter the recovery key that protects this vault.",
      });
    }
  }

  const verified = await requireWrapperProof(
    tx,
    userId,
    root,
    {
      ...("add" in change ? change.add : undefined),
      secretId,
      userId,
      rootId: root.id,
      credentialId,
      replacementRegistrationDigest: options.replacementRegistrationDigest,
      deleteCredential: options.deleteCredential,
    },
    options.proof
  );
  if (!creatingRoot) {
    await reserveWrapperChange(tx, root);
  }
  await store?.persist();
  let wrapper: SecretWrapperRecord | null = null;
  if ("add" in change) {
    await options.credentialWrite?.();
    wrapper = await upsertSecretWrapper(
      {
        ...wrapperWriteColumns(
          {
            ...change.add,
            userId,
          },
          verified
        ),
        credentialVersion:
          options.replacementCredentialVersion ?? verified.credentialVersion,
        kekSource: change.add.kekSource ?? "prf",
        ...(await getWrapperCredentialReference(tx, userId, credentialId)),
      },
      tx
    );
  } else {
    await tx
      .delete(secretWrappers)
      .where(
        and(
          eq(secretWrappers.secretId, root.id),
          eq(secretWrappers.credentialId, credentialId)
        )
      )
      .run();
    await options.credentialWrite?.();
  }

  const access = await getVaultAccess(userId, tx);
  if (!access?.unlockingCount) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message:
        "Add another way to open your encrypted data before removing this one.",
    });
  }
  return {
    previous,
    wrapper,
    wrapperVersion: root.wrapperVersion + (creatingRoot ? 0 : 1),
  };
}
