"use client";

/**
 * Vault Module
 *
 * The vault is the set of a user's encrypted secrets. The root secret's DEK
 * (the vault key) is wrapped once per unlocking credential: passkey PRF,
 * OPAQUE export key, or recovery key. A wallet only signs in; it never opens
 * the vault. Every other secret's DEK is wrapped under a KEK derived from the
 * vault key, so any unlocking credential opens every secret, including ones
 * stored after the credential was added.
 *
 * Credential material is NEVER cached — each operation prompts for fresh material.
 */

import type {
  EnrollmentCredential,
  EnvelopeFormat,
  SecretType,
  UnlockingKekSource,
} from "./catalog";

import { authClient } from "@/lib/auth/auth-client";
import {
  forgetPasskeyOnDevice,
  withPasskeyConfirmation,
} from "@/lib/auth/passkey/client";
import {
  type ApprovalAssertion,
  evaluatePrf,
  serializeApprovalAssertion,
} from "@/lib/auth/passkey/prf";
import {
  clearPendingUnlock,
  getPendingUnlock,
  setPendingUnlock,
} from "@/lib/privacy/credentials/cache";
import {
  deriveKekFromOpaqueExport,
  deriveKekFromPrf,
  deriveKekFromRecoveryKey,
  deriveKekFromVaultKey,
  deriveRecoveryKeyVerifier,
} from "@/lib/privacy/credentials/derivation";
import { unwrapDek, wrapDek } from "@/lib/privacy/credentials/wrap";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  sha256Hex,
} from "@/lib/privacy/primitives/symmetric";
import { trpc } from "@/lib/trpc/client";

import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
  SECRET_TYPES,
  VAULT_KEY_CREDENTIAL_ID,
  VAULT_ROOT_SECRET_TYPE,
} from "./catalog";
import { decryptWithDek, encryptWithDek, generateDek } from "./envelope";
import { downloadSecretBlob, uploadSecretBlob } from "./storage";
import {
  deriveVaultSigningSeed,
  signWrapperChange,
  vaultSigningPublicKey,
} from "./wrapper-proof";

export type { EnrollmentCredential } from "./catalog";

const ENVELOPE_FORMAT_METADATA_KEY = "envelopeFormat";

/**
 * Credential material that can wrap or unwrap the vault key.
 */
export type VaultCredentialMaterial =
  | {
      type: "passkey";
      credentialId: string;
      prfOutput: Uint8Array;
      prfSalt: Uint8Array;
    }
  | {
      type: "opaque";
      exportKey: Uint8Array;
      credentialVersion?: string | undefined;
    }
  | { type: "recovery_key"; recoveryKey: Uint8Array };

/**
 * A passkey prompt that also confirms a CIBA decision: it signs the server's
 * challenge and hands the assertion back.
 */
export interface PasskeyStepUp {
  challenge: Uint8Array;
  onAssertion: (assertion: ApprovalAssertion) => void;
}

/**
 * How to unlock the vault: explicit credential material, or a WebAuthn
 * prompt over the vault's passkey wrappers (optionally narrowed).
 */
export type VaultUnlock =
  | VaultCredentialMaterial
  | {
      type: "passkey_prompt";
      credentialIds?: readonly string[];
      stepUp?: PasskeyStepUp;
    };

export interface VaultKey {
  key: Uint8Array;
  secretId: string;
  unlockedWith: string;
  userId: string;
  wrapperVersion?: number | undefined;
}

interface SecretWrapper {
  credentialId: string;
  credentialVersion?: string | null;
  prfSalt?: string | null;
  wrappedDek: string;
}

interface SecretBundle {
  secret: {
    blobHash: string;
    fheBundleFingerprint: string | null;
    id: string;
    metadata: Record<string, unknown> | null;
    wrapperVersion: number;
  } | null;
  wrappers: SecretWrapper[];
}

interface SecretLoadResult {
  bundleFingerprint: string | null;
  envelopeFormat: EnvelopeFormat;
  metadata: Record<string, unknown> | null;
  plaintext: Uint8Array;
  secretId: string;
}

interface SecretReadOptions {
  expectedEnvelopeFormat?: EnvelopeFormat | undefined;
  secretLabel?: string | undefined;
  secretType: SecretType;
}

function getSecretBundle(secretType: SecretType): Promise<SecretBundle> {
  return trpc.secrets.getSecretBundle.query({ secretType });
}

async function resolveUserId(
  providedUserId: string | undefined,
  errorLabel: string
): Promise<string> {
  const userId =
    providedUserId ?? (await authClient.getSession()).data?.user?.id;
  if (!userId) {
    throw new Error(`Please sign in to access your ${errorLabel}.`);
  }
  return userId;
}

async function resolvePasskeyUnlock(
  credentialIdToSalt: Record<string, Uint8Array>,
  stepUp?: PasskeyStepUp
): Promise<{ credentialId: string; prfOutput: Uint8Array }> {
  const credentialIds = Object.keys(credentialIdToSalt);
  if (credentialIds.length === 0) {
    throw new Error("No passkeys are registered for this secret.");
  }

  // Deduplicate concurrent WebAuthn prompts (not a time-based cache). A
  // step-up signs its own challenge, so it never joins another prompt.
  const pendingKey = [...credentialIds]
    .sort((a, b) => a.localeCompare(b))
    .join("|");
  const pending = stepUp ? null : getPendingUnlock();
  if (pending?.key === pendingKey) {
    return pending.promise;
  }

  const unlockPromise = (async () => {
    const { assertion, prfOutputs, selectedCredentialId } = await evaluatePrf({
      credentialIdToSalt,
      challenge: stepUp?.challenge,
    });
    stepUp?.onAssertion(serializeApprovalAssertion(assertion));

    const resolvedCredentialId =
      (selectedCredentialId && prfOutputs.has(selectedCredentialId)
        ? selectedCredentialId
        : null) ??
      credentialIds.find((id) => prfOutputs.has(id)) ??
      prfOutputs.keys().next().value;

    const prfOutput = resolvedCredentialId
      ? prfOutputs.get(resolvedCredentialId)
      : null;

    if (!(resolvedCredentialId && prfOutput)) {
      throw new Error(
        "Your passkey didn't return the expected data. Please try again or use a different sign-in method."
      );
    }

    return { credentialId: resolvedCredentialId, prfOutput };
  })();

  setPendingUnlock(pendingKey, unlockPromise);

  try {
    return await unlockPromise;
  } finally {
    clearPendingUnlock(unlockPromise);
  }
}

export function vaultCredentialId(material: VaultCredentialMaterial): string {
  switch (material.type) {
    case "passkey":
      return material.credentialId;
    case "opaque":
      return OPAQUE_CREDENTIAL_ID;
    case "recovery_key":
      return RECOVERY_KEY_CREDENTIAL_ID;
    default: {
      const _exhaustive: never = material;
      throw new Error("Unknown credential type");
    }
  }
}

function vaultKekSource(material: VaultCredentialMaterial): UnlockingKekSource {
  return material.type === "passkey" ? "prf" : material.type;
}

function deriveCredentialKek(
  material: VaultCredentialMaterial,
  userId: string
): Promise<CryptoKey> {
  switch (material.type) {
    case "passkey":
      return deriveKekFromPrf(
        material.prfOutput,
        userId,
        undefined,
        material.prfSalt
      );
    case "opaque":
      return deriveKekFromOpaqueExport(material.exportKey, userId);
    case "recovery_key":
      return deriveKekFromRecoveryKey(material.recoveryKey, userId);
    default: {
      const _exhaustive: never = material;
      throw new Error("Unknown credential type");
    }
  }
}

/**
 * What the server keeps to check a recovery key in an account recovery
 * (`/recovery-key/verify`), for the wrapper of a recovery key.
 */
async function recoveryKeyVerifierHash(
  material: VaultCredentialMaterial,
  userId: string
): Promise<{ verifierHash: string } | Record<string, never>> {
  if (material.type !== "recovery_key") {
    return {};
  }
  return {
    verifierHash: await sha256Hex(
      await deriveRecoveryKeyVerifier(material.recoveryKey, userId)
    ),
  };
}

async function wrapForCredential(
  material: VaultCredentialMaterial,
  target: { secretId: string; userId: string; dek: Uint8Array }
): Promise<string> {
  return wrapDek({
    ...target,
    credentialId: vaultCredentialId(material),
    kek: await deriveCredentialKek(material, target.userId),
  });
}

async function unwrapForCredential(
  material: VaultCredentialMaterial,
  source: { secretId: string; userId: string; wrappedDek: string }
): Promise<Uint8Array> {
  return unwrapDek({
    ...source,
    credentialId: vaultCredentialId(material),
    kek: await deriveCredentialKek(material, source.userId),
  });
}

export class VaultCredentialMismatchError extends Error {}

const MISMATCH_MESSAGES: Record<VaultCredentialMaterial["type"], string> = {
  passkey: "This passkey can't open your encrypted data.",
  opaque: "This password can't open your encrypted data.",
  recovery_key:
    "This recovery key doesn't match your account. Check the words and try again.",
};

export function materialFromEnrollment(
  credential: EnrollmentCredential
): VaultCredentialMaterial {
  switch (credential.type) {
    case "passkey":
      return {
        type: "passkey",
        credentialId: credential.context.credentialId,
        prfOutput: credential.context.prfOutput,
        prfSalt: credential.context.prfSalt,
      };
    case "opaque":
      return {
        type: "opaque",
        exportKey: credential.context.exportKey,
        credentialVersion: credential.context.credentialVersion,
      };
    case "recovery_key":
      return {
        type: "recovery_key",
        recoveryKey: credential.context.recoveryKey,
      };
    default: {
      const _exhaustive: never = credential;
      throw new Error("Unknown credential type");
    }
  }
}

async function resolveUnlockMaterial(
  unlock: VaultUnlock,
  wrappers: SecretWrapper[]
): Promise<VaultCredentialMaterial> {
  if (unlock.type !== "passkey_prompt") {
    return unlock;
  }

  const saltByCredential: Record<string, Uint8Array> = {};
  for (const wrapper of wrappers) {
    if (
      wrapper.prfSalt &&
      (!unlock.credentialIds ||
        unlock.credentialIds.includes(wrapper.credentialId))
    ) {
      saltByCredential[wrapper.credentialId] = base64ToBytes(wrapper.prfSalt);
    }
  }

  const { credentialId, prfOutput } = await resolvePasskeyUnlock(
    saltByCredential,
    unlock.stepUp
  );
  const prfSalt = saltByCredential[credentialId];
  if (!prfSalt) {
    throw new Error("Selected passkey is not registered for this secret.");
  }
  return { type: "passkey", credentialId, prfOutput, prfSalt };
}

/**
 * Unlock the vault key with a credential. Returns null when the user has no
 * vault yet.
 */
export async function unlockVaultKey(
  unlock: VaultUnlock,
  options: { userId?: string | undefined } = {}
): Promise<VaultKey | null> {
  const bundle = await getSecretBundle(VAULT_ROOT_SECRET_TYPE);
  if (!bundle.secret) {
    return null;
  }

  const userId = await resolveUserId(options.userId, "encrypted data");
  const material = await resolveUnlockMaterial(unlock, bundle.wrappers);
  const credentialId = vaultCredentialId(material);
  const wrapper = bundle.wrappers.find((w) => w.credentialId === credentialId);
  if (!wrapper) {
    throw new VaultCredentialMismatchError(MISMATCH_MESSAGES[material.type]);
  }

  let key: Uint8Array;
  try {
    key = await unwrapForCredential(material, {
      secretId: bundle.secret.id,
      userId,
      wrappedDek: wrapper.wrappedDek,
    });
  } catch {
    throw new VaultCredentialMismatchError(MISMATCH_MESSAGES[material.type]);
  }

  return {
    key,
    secretId: bundle.secret.id,
    unlockedWith: credentialId,
    userId,
    wrapperVersion: bundle.secret.wrapperVersion,
  };
}

export async function preparePasswordVaultWrapper(
  vault: Pick<VaultKey, "key" | "secretId" | "userId" | "wrapperVersion">,
  currentCredentialVersion: string,
  exportKey: Uint8Array,
  replacementRegistrationDigest: string
) {
  const { secretId, userId, key } = vault;
  const wrappedDek = await wrapForCredential(
    { type: "opaque", exportKey },
    {
      secretId,
      userId,
      dek: key,
    }
  );
  const proof = await signWrapperChange(
    await deriveVaultSigningSeed(key, secretId),
    {
      secretId,
      userId,
      credentialId: OPAQUE_CREDENTIAL_ID,
      kekSource: "opaque",
      wrappedDek,
      replacementRegistrationDigest,
    },
    {
      expectedVersion: vault.wrapperVersion ?? 0,
      credentialVersion: currentCredentialVersion,
    }
  );
  return { secretId, wrappedDek, proof };
}

export async function openVaultForPasswordChange(
  oldExportKey: Uint8Array,
  credentialVersion: string
) {
  const bundle = await getSecretBundle(VAULT_ROOT_SECRET_TYPE);
  if (
    !bundle.wrappers.some(
      (wrapper) => wrapper.credentialId === OPAQUE_CREDENTIAL_ID
    )
  ) {
    return;
  }
  const vault = await unlockVaultKey({
    type: "opaque",
    exportKey: oldExportKey,
    credentialVersion,
  });
  if (!vault) {
    throw new Error("Your vault changed. Please try again.");
  }
  return (newExportKey: Uint8Array, nextVersion: string) =>
    preparePasswordVaultWrapper(
      vault,
      credentialVersion,
      newExportKey,
      nextVersion
    );
}

export async function rewrapVaultForPasswordReset(
  vault: import("@/lib/auth/opaque/client").PasswordResetVault,
  recoveryKey: Uint8Array,
  exportKey: Uint8Array,
  replacementRegistrationDigest: string
) {
  if (!vault.recoveryWrappedDek) {
    throw new Error(
      "A connected recovery key is required to reset this password."
    );
  }
  const { secretId, userId } = vault;
  let key: Uint8Array;
  try {
    key = await unwrapForCredential(
      { type: "recovery_key", recoveryKey },
      {
        secretId,
        userId,
        wrappedDek: vault.recoveryWrappedDek,
      }
    );
  } catch {
    throw new Error("This recovery key can't open your encrypted data.");
  }
  const wrapper = await preparePasswordVaultWrapper(
    { ...vault, key },
    vault.credentialVersion,
    exportKey,
    replacementRegistrationDigest
  );
  return {
    ...wrapper,
    recoveryKeyVerifier: bytesToBase64Url(
      await deriveRecoveryKeyVerifier(recoveryKey, userId)
    ),
  };
}

function readEnvelopeFormat(
  metadata: Record<string, unknown> | null | undefined
): EnvelopeFormat | null {
  const value = metadata?.[ENVELOPE_FORMAT_METADATA_KEY];
  return value === "json" || value === "msgpack" ? value : null;
}

function resolveEnvelopeFormat(
  metadata: Record<string, unknown> | null,
  options: SecretReadOptions,
  label: string
): EnvelopeFormat {
  const storedFormat = readEnvelopeFormat(metadata);
  if (!storedFormat) {
    throw new Error(
      `Missing envelope format metadata. Please re-secure your ${label}.`
    );
  }
  if (
    options.expectedEnvelopeFormat &&
    storedFormat !== options.expectedEnvelopeFormat
  ) {
    throw new Error(
      `Secret envelope format mismatch. Please re-secure your ${label}.`
    );
  }

  return storedFormat;
}

async function resolveSecretDek(
  vaultKey: VaultKey,
  secretType: SecretType,
  bundle: SecretBundle & { secret: NonNullable<SecretBundle["secret"]> },
  label: string
): Promise<Uint8Array> {
  if (secretType === VAULT_ROOT_SECRET_TYPE) {
    if (bundle.secret.id !== vaultKey.secretId) {
      throw new Error(
        `Your ${label} changed while unlocking. Please try again.`
      );
    }
    return vaultKey.key;
  }

  const wrapper = bundle.wrappers.find(
    (w) => w.credentialId === VAULT_KEY_CREDENTIAL_ID
  );
  if (!wrapper) {
    throw new Error(`No credentials are registered for this ${label}.`);
  }

  const kek = await deriveKekFromVaultKey(vaultKey.key, vaultKey.userId);
  return unwrapDek({
    secretId: bundle.secret.id,
    credentialId: VAULT_KEY_CREDENTIAL_ID,
    userId: vaultKey.userId,
    wrappedDek: wrapper.wrappedDek,
    kek,
  });
}

/**
 * Decrypt one vault secret with an unlocked vault key.
 */
export async function loadSecretWithVaultKey(
  vaultKey: VaultKey,
  options: SecretReadOptions
): Promise<SecretLoadResult | null> {
  const bundle = await getSecretBundle(options.secretType);
  const secret = bundle.secret;
  if (!secret) {
    return null;
  }

  const label = options.secretLabel ?? "secret";
  const envelopeFormat = resolveEnvelopeFormat(secret.metadata, options, label);
  const dek = await resolveSecretDek(
    vaultKey,
    options.secretType,
    { ...bundle, secret },
    label
  );
  const encryptedBlob = await downloadSecretBlob(secret.id, {
    expectedHash: secret.blobHash,
  });

  const plaintext = await decryptWithDek({
    secretId: secret.id,
    secretType: options.secretType,
    encryptedBlob,
    dek,
    envelopeFormat,
  });

  return {
    secretId: secret.id,
    plaintext,
    metadata: secret.metadata,
    bundleFingerprint: secret.fheBundleFingerprint,
    envelopeFormat,
  };
}

/**
 * Store a secret. The root secret is wrapped for the given credential; any
 * other secret is wrapped under the vault key, which the credential unlocks.
 */
function credentialVersionForMaterial(
  material: VaultCredentialMaterial
): string {
  const version =
    material.type === "opaque"
      ? material.credentialVersion
      : vaultCredentialId(material);
  if (!version) {
    throw new Error(
      "Verify your current password before connecting it to your vault."
    );
  }
  return version;
}

export async function storeSecretWithCredential(params: {
  secretType: SecretType;
  plaintext: Uint8Array;
  credential: EnrollmentCredential;
  envelopeFormat: EnvelopeFormat;
  metadata?: Record<string, unknown> | null | undefined;
  bundleFingerprint?: string | undefined;
}): Promise<{ secretId: string; envelopeFormat: EnvelopeFormat }> {
  const material = materialFromEnrollment(params.credential);
  const userId = params.credential.context.userId;
  const secretId = crypto.randomUUID();
  const dek = generateDek();

  let vaultRootId: string | undefined;
  let credentialBindingCommitment: string | undefined;
  let rootPublicKey: string | undefined;
  let seed: string;
  let expectedVersion: number;
  let credentialVersion: string;
  let wrapper: {
    credentialId: string;
    kekSource: UnlockingKekSource | "vault";
    prfSalt?: string;
    verifierHash?: string;
    wrappedDek: string;
  };

  if (params.secretType === VAULT_ROOT_SECRET_TYPE) {
    wrapper = {
      credentialId: vaultCredentialId(material),
      kekSource: vaultKekSource(material),
      wrappedDek: await wrapForCredential(material, { secretId, userId, dek }),
      ...(material.type === "passkey"
        ? { prfSalt: bytesToBase64(material.prfSalt) }
        : {}),
      ...(await recoveryKeyVerifierHash(material, userId)),
    };
    seed = await deriveVaultSigningSeed(dek, secretId);
    rootPublicKey = await vaultSigningPublicKey(seed);
    expectedVersion = 0;
    credentialVersion = credentialVersionForMaterial(material);
    const { deriveVaultBindingCommitment } = await import(
      "@/lib/privacy/zk/prove"
    );
    credentialBindingCommitment = await deriveVaultBindingCommitment({
      key: dek,
      userId,
    });
  } else {
    const vaultKey = await unlockVaultKey(material, { userId });
    if (!vaultKey) {
      throw new Error("Set up your encryption keys before saving this data.");
    }
    vaultRootId = vaultKey.secretId;
    seed = await deriveVaultSigningSeed(vaultKey.key, vaultRootId);
    expectedVersion = vaultKey.wrapperVersion ?? 0;
    credentialVersion = vaultRootId;
    const kek = await deriveKekFromVaultKey(vaultKey.key, userId);
    wrapper = {
      credentialId: VAULT_KEY_CREDENTIAL_ID,
      kekSource: "vault",
      wrappedDek: await wrapDek({
        secretId,
        credentialId: VAULT_KEY_CREDENTIAL_ID,
        userId,
        dek,
        kek,
      }),
    };
  }

  const envelope = await encryptWithDek({
    secretId,
    secretType: params.secretType,
    plaintext: params.plaintext,
    dek,
    envelopeFormat: params.envelopeFormat,
  });

  const blobMetadata = await uploadSecretBlob({
    secretId: envelope.secretId,
    secretType: params.secretType,
    payload: envelope.encryptedBlob,
  });

  const write = {
    secretId,
    vaultRootId,
    secretType: params.secretType,
    ...blobMetadata,
    ...wrapper,
    credentialBindingCommitment,
    vaultSigningPublicKey: rootPublicKey,
    bundleFingerprint: params.bundleFingerprint,
    metadata: {
      ...params.metadata,
      [ENVELOPE_FORMAT_METADATA_KEY]: params.envelopeFormat,
    },
  };
  const proof = await signWrapperChange(
    seed,
    { ...write, userId, rootId: vaultRootId },
    { expectedVersion, credentialVersion }
  );

  await withPasskeyConfirmation(() =>
    trpc.secrets.storeSecret.mutate({ ...write, proof })
  );

  return { secretId, envelopeFormat: params.envelopeFormat };
}

/**
 * Load a secret, prompting for a passkey when the vault has passkey
 * wrappers. Password and recovery key vaults throw asking for that credential
 * (credential material is never cached).
 */
export async function loadSecret(
  params: SecretReadOptions & { passkeyStepUp?: PasskeyStepUp; userId?: string }
): Promise<SecretLoadResult | null> {
  const label = params.secretLabel ?? "secret";
  const [target, root] = await Promise.all([
    getSecretBundle(params.secretType),
    getSecretBundle(VAULT_ROOT_SECRET_TYPE),
  ]);
  if (!(target.secret && root.secret)) {
    return null;
  }

  if (root.wrappers.some((w) => w.prfSalt)) {
    const vaultKey = await unlockVaultKey(
      {
        type: "passkey_prompt",
        ...(params.passkeyStepUp ? { stepUp: params.passkeyStepUp } : {}),
      },
      { userId: params.userId }
    );
    return vaultKey ? loadSecretWithVaultKey(vaultKey, params) : null;
  }

  if (root.wrappers.some((w) => w.credentialId === OPAQUE_CREDENTIAL_ID)) {
    throw new Error(
      `Please sign in again to access your ${label}. Your session key has expired.`
    );
  }

  if (
    root.wrappers.some((w) => w.credentialId === RECOVERY_KEY_CREDENTIAL_ID)
  ) {
    throw new Error(`Enter your recovery key to access your ${label}.`);
  }

  throw new Error(`No credentials are registered for this ${label}.`);
}

/**
 * Load a secret using explicitly provided credential material.
 */
export async function loadSecretWithCredential(
  params: SecretReadOptions & {
    credential: VaultCredentialMaterial;
    userId?: string;
  }
): Promise<SecretLoadResult | null> {
  const vaultKey = await unlockVaultKey(params.credential, {
    userId: params.userId,
  });
  return vaultKey ? loadSecretWithVaultKey(vaultKey, params) : null;
}

/**
 * Wrap the vault key for another credential. Replaces any existing wrapper
 * for the same credential.
 */
export async function prepareVaultCredential(
  vaultKey: VaultKey,
  material: VaultCredentialMaterial
) {
  const wrappedDek = await wrapForCredential(material, {
    secretId: vaultKey.secretId,
    userId: vaultKey.userId,
    dek: vaultKey.key,
  });

  const input = {
    secretId: vaultKey.secretId,
    credentialId: vaultCredentialId(material),
    wrappedDek,
    kekSource: vaultKekSource(material),
    ...(material.type === "passkey"
      ? { prfSalt: bytesToBase64(material.prfSalt) }
      : {}),
    ...(await recoveryKeyVerifierHash(material, vaultKey.userId)),
  };
  const expectedVersion = vaultKey.wrapperVersion ?? 0;
  const proof = await signWrapperChange(
    await deriveVaultSigningSeed(vaultKey.key, vaultKey.secretId),
    { ...input, userId: vaultKey.userId },
    {
      expectedVersion,
      credentialVersion: credentialVersionForMaterial(material),
    }
  );
  return { ...input, proof };
}

export async function addVaultCredential(
  vaultKey: VaultKey,
  material: VaultCredentialMaterial
): Promise<void> {
  const change = await prepareVaultCredential(vaultKey, material);
  const result = await withPasskeyConfirmation(() =>
    trpc.secrets.addWrapper.mutate(change)
  );
  vaultKey.wrapperVersion = result.wrapperVersion;
}

/** Stop a credential from unlocking the vault. */
export async function removeVaultCredential(
  credentialId: string,
  vaultKey: VaultKey,
  deleteCredential?: boolean
): Promise<void> {
  const bundle = await getSecretBundle(VAULT_ROOT_SECRET_TYPE);
  if (
    !bundle.secret ||
    bundle.secret.id !== vaultKey.secretId ||
    bundle.secret.wrapperVersion !== vaultKey.wrapperVersion
  ) {
    throw new Error(
      "Your vault changed. Open it again before removing a credential."
    );
  }
  const wrapper = bundle.wrappers.find(
    (item) => item.credentialId === credentialId
  );
  const proof = await signWrapperChange(
    await deriveVaultSigningSeed(vaultKey.key, vaultKey.secretId),
    {
      secretId: vaultKey.secretId,
      userId: vaultKey.userId,
      credentialId,
      deleteCredential,
    },
    {
      expectedVersion: bundle.secret.wrapperVersion,
      credentialVersion: wrapper?.credentialVersion ?? credentialId,
    }
  );
  const result = await withPasskeyConfirmation(() =>
    trpc.secrets.removeCredential.mutate({
      credentialId,
      proof,
      deleteCredential,
    })
  );
  vaultKey.wrapperVersion = result.wrapperVersion;
}

export async function removePasskey(
  passkey: {
    credentialId: string;
    id: string;
    opensVault: boolean;
  },
  vaultKey?: VaultKey
) {
  if (passkey.opensVault) {
    if (!vaultKey) {
      throw new Error("Open your encrypted data before removing this passkey.");
    }
    await removeVaultCredential(passkey.credentialId, vaultKey, true);
    forgetPasskeyOnDevice(passkey.credentialId);
    return { error: null };
  }
  const result = await withPasskeyConfirmation(() =>
    authClient.passkey.deletePasskey({ id: passkey.id })
  );
  if (!result.error) {
    forgetPasskeyOnDevice(passkey.credentialId);
  }
  return result;
}

/**
 * The PRF salt of every passkey that opens the vault, so one passkey
 * sign-in can also unlock it (`signInWithPasskey`'s `credentialIdToSalt`).
 */
export async function vaultPasskeySalts(): Promise<Record<string, Uint8Array>> {
  const bundle = await getSecretBundle(VAULT_ROOT_SECRET_TYPE);
  const salts: Record<string, Uint8Array> = {};
  for (const wrapper of bundle.wrappers) {
    if (wrapper.prfSalt) {
      salts[wrapper.credentialId] = base64ToBytes(wrapper.prfSalt);
    }
  }
  return salts;
}

/**
 * Prove a credential opens the vault: unlock the vault key with it and
 * decrypt every other vault secret. Returns the secret types it opened.
 */
export async function verifyVaultCredential(
  material: VaultCredentialMaterial
): Promise<SecretType[]> {
  const vaultKey = await unlockVaultKey(material);
  if (!vaultKey) {
    return [];
  }

  const opened: SecretType[] = [VAULT_ROOT_SECRET_TYPE];
  for (const secretType of Object.values(SECRET_TYPES)) {
    if (secretType === VAULT_ROOT_SECRET_TYPE) {
      continue;
    }
    const result = await loadSecretWithVaultKey(vaultKey, { secretType });
    if (result) {
      opened.push(secretType);
    }
  }
  return opened;
}
