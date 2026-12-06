import "server-only";

import type { RecoveryFactorChange } from "@/lib/auth/recovery-factors";
import type { DbExecutor } from "@/lib/db/connection";
import type {
  EncryptedSecretRecord,
  SecretWrapperRecord,
} from "@/lib/db/schema/privacy";

import { TRPCError } from "@trpc/server";
import { and, eq } from "drizzle-orm";

import {
  getEncryptedSecretByUserAndType,
  getPasswordCredentialVersion,
  getSecretWrappersBySecretId,
  upsertSecretWrapper,
} from "@/lib/db/queries/privacy";
import { accounts, passkeys } from "@/lib/db/schema/auth";
import { encryptedSecrets, secretWrappers } from "@/lib/db/schema/privacy";

import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
  VAULT_ROOT_SECRET_TYPE,
} from "./catalog";
import { getVaultAccess } from "./vault-access";
import {
  verifyWrapperChange,
  type WrapperChange,
  type WrapperProof,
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
  } else if (credentialId === RECOVERY_KEY_CREDENTIAL_ID) {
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

export async function requireWrapperProof(
  tx: DbExecutor,
  userId: string,
  root: { id: string; wrapperVersion: number; vaultKeyCheck: string | null },
  change: WrapperChange,
  proof: WrapperProof | undefined
) {
  if (!(proof && root.vaultKeyCheck)) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message: "Open your vault before changing how it is protected.",
    });
  }
  const credentialVersion = await readCredentialVersion(
    tx,
    userId,
    change.credentialId
  );
  if (
    proof.expectedVersion !== root.wrapperVersion ||
    proof.credentialVersion !== credentialVersion
  ) {
    throw new TRPCError({
      code: "CONFLICT",
      message: "Your vault or sign-in credential changed. Please try again.",
    });
  }
  if (!(await verifyWrapperChange(root.vaultKeyCheck, change, proof))) {
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "This operation could not confirm your vault key.",
    });
  }
}

async function reserveWrapperChange(
  tx: DbExecutor,
  root: EncryptedSecretRecord
) {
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

export async function changeVaultWrapper(
  tx: DbExecutor,
  userId: string,
  change: { add: WrapperInput } | { remove: string },
  authorize: (
    factor: RecoveryFactorChange,
    credentialId: string
  ) => Promise<void> | void,
  options: {
    proof?: WrapperProof | undefined;
    replacementCredentialVersion?: string | undefined;
    credentialWrite?: (() => Promise<void>) | undefined;
    deleteCredential?: boolean | undefined;
  }
): Promise<{
  wrapperVersion: number;
  previous: SecretWrapperRecord | undefined;
  wrapper: SecretWrapperRecord | null;
}> {
  const root = await getEncryptedSecretByUserAndType(
    userId,
    VAULT_ROOT_SECRET_TYPE,
    tx
  );
  if (!root || ("add" in change && change.add.secretId !== root.id)) {
    throw new TRPCError({
      code: "CONFLICT",
      message: "Your vault changed. Please try again.",
    });
  }

  const credentialId =
    "add" in change ? change.add.credentialId : change.remove;
  const wrappers = await getSecretWrappersBySecretId(root.id, tx);
  const previous = wrappers.find(
    (wrapper) => wrapper.credentialId === credentialId
  );
  const source = (
    "add" in change ? change.add.kekSource : previous?.kekSource
  ) as keyof typeof WRAPPER_RECOVERY_FACTOR;
  const factor = WRAPPER_RECOVERY_FACTOR[source];
  if (!factor) {
    throw new TRPCError({
      code: "NOT_FOUND",
      message: "This credential does not unlock your encrypted data.",
    });
  }
  await authorize(factor, credentialId);

  await requireWrapperProof(
    tx,
    userId,
    root,
    {
      ...("add" in change ? change.add : undefined),
      secretId: root.id,
      credentialId,
      replacementCredentialVersion: options.replacementCredentialVersion,
      deleteCredential: options.deleteCredential,
    },
    options.proof
  );
  await reserveWrapperChange(tx, root);
  let wrapper: SecretWrapperRecord | null = null;
  if ("add" in change) {
    await options.credentialWrite?.();
    wrapper = await upsertSecretWrapper(
      {
        ...change.add,
        userId,
        credentialVersion:
          options.replacementCredentialVersion ??
          options.proof?.credentialVersion,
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
  return { previous, wrapper, wrapperVersion: root.wrapperVersion + 1 };
}
