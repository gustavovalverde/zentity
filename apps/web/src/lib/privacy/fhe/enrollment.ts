"use client";

import "client-only";

import type { EnrollmentCredential } from "@/lib/privacy/secrets/catalog";
import type { VaultKey } from "@/lib/privacy/secrets/vault";

import {
  materialFromEnrollment,
  unlockVaultKey,
} from "@/lib/privacy/secrets/vault";
import { trpc } from "@/lib/trpc/client";

import { registerVaultBinding } from "../zk/binding-context";
import { getPreGeneratedKeys } from "./background-keygen";
import {
  getStoredFheKeys,
  persistFheKeyId,
  registerFheKeys,
  storeFheKeysWithCredential,
} from "./key-store";
import { generateFheKeyMaterialForStorage } from "./keygen-client";

export async function setFheEnrollmentComplete(keyId: string): Promise<void> {
  await trpc.identity.setFheStatus.mutate({
    fheKeyId: keyId,
    fheStatus: "complete",
  });
}

/**
 * Generate FHE keys, store them as the vault root wrapped by the credential,
 * and register the vault's identity binding. Returns the new vault key.
 */
export async function enrollFheKeys(params: {
  credential: EnrollmentCredential;
  onStage: (stage: "generating" | "encrypting" | "registering") => void;
}): Promise<VaultKey> {
  const { credential, onStage } = params;
  const userId = credential.context.userId;
  const vaultMaterial = materialFromEnrollment(credential);

  if (vaultMaterial.type === "recovery_key") {
    const vaultKey = await unlockVaultKey(vaultMaterial, { userId });
    if (vaultKey) {
      const keys = await getStoredFheKeys({
        credential: vaultMaterial,
        userId,
        secretId: vaultKey.secretId,
      });
      if (!keys) {
        throw new Error("Couldn't find your saved encryption keys.");
      }
      await registerVaultBinding(vaultKey, vaultMaterial);
      onStage("registering");
      const keyId = keys.keyId ?? (await registerFheKeys(keys));
      await persistFheKeyId(keyId, keys.publicKeyFingerprint);
      await setFheEnrollmentComplete(keyId);
      return vaultKey;
    }
  }

  onStage("generating");
  const material =
    (await getPreGeneratedKeys()) ?? (await generateFheKeyMaterialForStorage());
  const { storedKeys, publicKeyFingerprint: fingerprint } = material;

  onStage("encrypting");
  await storeFheKeysWithCredential({ keys: storedKeys, credential });
  const vaultKey = await unlockVaultKey(vaultMaterial, { userId });
  if (!vaultKey) {
    throw new Error("Your encryption keys were not saved. Please try again.");
  }
  await registerVaultBinding(vaultKey, vaultMaterial);

  onStage("registering");
  const keyId = await registerFheKeys(storedKeys);

  await persistFheKeyId(keyId, fingerprint);
  await setFheEnrollmentComplete(keyId);
  return vaultKey;
}
