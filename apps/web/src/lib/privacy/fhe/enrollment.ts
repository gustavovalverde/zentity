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

async function completeFheEnrollment(secretId: string, fheKeyId: string) {
  await trpc.identity.setFheStatus.mutate({
    secretId,
    fheKeyId,
    fheStatus: "complete",
  });
}

export async function completeSavedFheEnrollment(): Promise<boolean> {
  const saved = await trpc.credentialBindings.enrollmentStatus.query();
  if (!(saved?.hasUnlockingWrapper && saved.hasBinding && saved.keyId)) {
    return false;
  }
  await completeFheEnrollment(saved.secretId, saved.keyId);
  return true;
}

/**
 * Resume a saved vault with the same credential, or create one before binding
 * and registering its FHE keys.
 */
export async function enrollFheKeys(params: {
  credential: EnrollmentCredential;
  onStage: (stage: "generating" | "encrypting" | "registering") => void;
}): Promise<VaultKey> {
  const { credential, onStage } = params;
  const userId = credential.context.userId;
  const vaultMaterial = materialFromEnrollment(credential);
  const existing = await trpc.credentialBindings.enrollmentStatus.query();

  if (!existing?.hasUnlockingWrapper) {
    onStage("generating");
    const material =
      (await getPreGeneratedKeys()) ??
      (await generateFheKeyMaterialForStorage());
    onStage("encrypting");
    await storeFheKeysWithCredential({ keys: material.storedKeys, credential });
  }

  const vaultKey = await unlockVaultKey(vaultMaterial, { userId });
  if (!vaultKey) {
    throw new Error("Your encryption keys were not saved. Please try again.");
  }
  const current = existing?.secretId === vaultKey.secretId ? existing : null;
  if (!current?.hasBinding) {
    await registerVaultBinding(vaultKey, vaultMaterial);
  }

  onStage("registering");
  let keyId = current?.keyId;
  if (!keyId) {
    const keys = await getStoredFheKeys({
      credential: vaultMaterial,
      userId,
      secretId: vaultKey.secretId,
    });
    if (!keys) {
      throw new Error("Couldn't find your saved encryption keys.");
    }
    keyId = await registerFheKeys(vaultKey.secretId, keys);
    await persistFheKeyId(vaultKey.secretId, keyId, keys.publicKeyFingerprint);
  }
  await completeFheEnrollment(vaultKey.secretId, keyId);
  return vaultKey;
}
