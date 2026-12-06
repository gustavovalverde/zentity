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
  getSecretWrappersBySecretId,
  upsertSecretWrapper,
} from "@/lib/db/queries/privacy";
import { encryptedSecrets, secretWrappers } from "@/lib/db/schema/privacy";

import { VAULT_ROOT_SECRET_TYPE } from "./catalog";
import { getVaultAccess } from "./vault-access";

const WRAPPER_RECOVERY_FACTOR = {
  prf: "passkey",
  opaque: "password",
  recovery_key: "recovery_key",
} as const satisfies Record<string, RecoveryFactorChange>;

type WrapperInput = Parameters<typeof upsertSecretWrapper>[0];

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
  ) => Promise<void> | void
): Promise<{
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

  if (
    "add" in change &&
    factor === "recovery_key" &&
    previous &&
    previous.verifierHash === change.add.verifierHash
  ) {
    return { previous, wrapper: previous };
  }

  await reserveWrapperChange(tx, root);
  let wrapper: SecretWrapperRecord | null = null;
  if ("add" in change) {
    wrapper = await upsertSecretWrapper({ ...change.add, userId }, tx);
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
  }

  const access = await getVaultAccess(userId, tx);
  if (!access?.unlockingCount) {
    throw new TRPCError({
      code: "BAD_REQUEST",
      message:
        "Add another way to open your encrypted data before removing this one.",
    });
  }
  return { previous, wrapper };
}
