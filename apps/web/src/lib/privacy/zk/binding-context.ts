"use client";

import "client-only";

/**
 * Binding Context Retrieval
 *
 * Unlocks the vault key with fresh credential material and derives the
 * identity binding secret from it.
 *
 * Passkey vaults prompt via WebAuthn. Password and recovery key vaults return
 * "cache_expired", and the caller asks for that credential.
 */

import type { BindingContext } from "@/lib/identity/verification/finalize-and-prove";
import type { CachedBindingMaterial } from "@/lib/privacy/credentials/cache";
import type {
  VaultCredentialMaterial,
  VaultKey,
} from "@/lib/privacy/secrets/vault";

import { evaluatePrf } from "@/lib/auth/passkey/prf";
import { buildEnrollmentCredential } from "@/lib/privacy/credentials/build-enrollment-credential";
import {
  clearCachedBindingMaterial,
  getCachedBindingMaterial,
} from "@/lib/privacy/credentials/cache";
import { deriveRecoveryKeyVerifier } from "@/lib/privacy/credentials/derivation";
import {
  base64ToBytes,
  bytesToBase64Url,
} from "@/lib/privacy/primitives/symmetric";
import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
  SECRET_TYPES,
} from "@/lib/privacy/secrets/catalog";
import {
  materialFromEnrollment,
  unlockVaultKey,
  vaultCredentialId,
} from "@/lib/privacy/secrets/vault";
import { trpc } from "@/lib/trpc/client";

import {
  deriveBindingSecret,
  prepareBindingProofInputs,
} from "./binding-secret";
import { AuthMode } from "./proof-types";
import { generateBaseCommitment } from "./prove";

interface PasskeyCredentialSalt {
  credentialId: string;
  prfSalt: Uint8Array;
}

/**
 * The credential that opens the user's vault, in the order `loadSecret`
 * tries them.
 */
type AuthModeInfo =
  | { mode: "passkey"; passkeyCreds: PasskeyCredentialSalt[] }
  | { mode: "opaque" }
  | { mode: "recovery_key" };

/**
 * Result of binding context retrieval attempt.
 */
type BindingContextResult =
  | { success: true; context: BindingContext }
  | {
      success: false;
      reason: "no_wrappers" | "cache_expired" | "error";
      authMode?: AuthModeInfo["mode"];
      message: string;
    };

const CACHE_EXPIRED_MESSAGES: Record<AuthModeInfo["mode"], string> = {
  passkey: "Please authenticate with your passkey to continue",
  opaque: "Session expired. Please sign in again with your password",
  recovery_key: "Enter your recovery key to continue",
};

/**
 * Detect which credential opens the vault from its wrappers.
 * Returns null if no wrappers are registered.
 */
export async function detectAuthMode(): Promise<AuthModeInfo | null> {
  const bundle = await trpc.secrets.getSecretBundle.query({
    secretType: SECRET_TYPES.FHE_KEYS,
  });

  if (!bundle?.wrappers?.length) {
    return null;
  }

  const passkeyCreds = bundle.wrappers.flatMap((w) =>
    w.prfSalt
      ? [{ credentialId: w.credentialId, prfSalt: base64ToBytes(w.prfSalt) }]
      : []
  );
  if (passkeyCreds.length > 0) {
    return { mode: "passkey", passkeyCreds };
  }

  if (bundle.wrappers.some((w) => w.credentialId === OPAQUE_CREDENTIAL_ID)) {
    return { mode: "opaque" };
  }

  if (
    bundle.wrappers.some((w) => w.credentialId === RECOVERY_KEY_CREDENTIAL_ID)
  ) {
    return { mode: "recovery_key" };
  }

  return null;
}

/**
 * Prompt WebAuthn PRF and return the material that unlocks the vault and can
 * be cached for the rest of the flow. Returns null if the user cancels.
 */
export async function acquirePasskeyMaterial(
  creds: PasskeyCredentialSalt[]
): Promise<CachedBindingMaterial | null> {
  const saltByCredential: Record<string, Uint8Array> = {};
  for (const cred of creds) {
    saltByCredential[cred.credentialId] = cred.prfSalt;
  }

  try {
    const { prfOutputs, selectedCredentialId } = await evaluatePrf({
      credentialIdToSalt: saltByCredential,
    });

    const credentialId =
      (selectedCredentialId && prfOutputs.has(selectedCredentialId)
        ? selectedCredentialId
        : null) ?? prfOutputs.keys().next().value;

    if (!credentialId) {
      return null;
    }
    const prfOutput = prfOutputs.get(credentialId);
    if (!prfOutput) {
      return null;
    }

    const cred = creds.find((c) => c.credentialId === credentialId);
    if (!cred) {
      return null;
    }

    return {
      mode: "passkey",
      prfOutput,
      credentialId,
      prfSalt: cred.prfSalt,
    };
  } catch {
    return null;
  }
}

/**
 * Retrieve binding context for identity binding proof generation.
 * Uses cached credential material when present; otherwise passkey vaults
 * prompt and other vaults return cache_expired.
 */
export async function getBindingContext(
  userId: string,
  verificationId: string,
  options: { promptPasskey?: boolean } = {}
): Promise<BindingContextResult> {
  const { promptPasskey = true } = options;

  try {
    const authModeInfo = await detectAuthMode();
    if (!authModeInfo) {
      return {
        success: false,
        reason: "no_wrappers",
        message: "No authentication credentials registered",
      };
    }

    const claims = await trpc.zk.getSignedClaims.query({ verificationId });
    const documentHash = claims.ocr?.documentHashField;
    if (!documentHash) {
      return {
        success: false,
        reason: "error",
        message: "Missing document hash in signed claims",
      };
    }

    const cached = getCachedBindingMaterial();
    const material =
      cached ??
      (authModeInfo.mode === "passkey" && promptPasskey
        ? await acquirePasskeyMaterial(authModeInfo.passkeyCreds)
        : null);

    if (!material) {
      return {
        success: false,
        reason: "cache_expired",
        authMode: authModeInfo.mode,
        message: CACHE_EXPIRED_MESSAGES[authModeInfo.mode],
      };
    }

    const vaultKey = await unlockVaultKey(
      materialFromEnrollment(buildEnrollmentCredential(material, userId)),
      { userId }
    );
    if (cached) {
      clearCachedBindingMaterial();
    }
    if (!vaultKey) {
      return {
        success: false,
        reason: "no_wrappers",
        message: "No authentication credentials registered",
      };
    }

    const bindingResult = await deriveBindingSecret({
      authMode: AuthMode.VAULT,
      vaultKey: vaultKey.key,
      userId,
      documentHash,
    });

    return {
      success: true,
      context: { bindingResult, userId },
    };
  } catch (error) {
    return {
      success: false,
      reason: "error",
      message:
        error instanceof Error
          ? error.message
          : "Failed to prepare binding context",
    };
  }
}

/**
 * Register the identity-binding commitment of the vault under the credential
 * that just unlocked or wrapped it, so identity binding proofs verify. The
 * session must have just confirmed the password or passkey, or prove
 * possession of the recovery key in this request.
 */
export async function registerVaultBinding(
  vaultKey: VaultKey,
  material: VaultCredentialMaterial
): Promise<void> {
  const secret = await deriveBindingSecret({
    authMode: AuthMode.VAULT,
    vaultKey: vaultKey.key,
    userId: vaultKey.userId,
    documentHash: "0x00",
  });
  const inputs = prepareBindingProofInputs(secret);
  const commitment = await generateBaseCommitment(
    inputs.bindingSecretField,
    inputs.userIdHashField
  );
  const binding = {
    secretId: vaultKey.secretId,
    credentialId: vaultCredentialId(material),
    credentialBindingCommitment: commitment,
  };
  if (material.type === "recovery_key") {
    const verifier = await deriveRecoveryKeyVerifier(
      material.recoveryKey,
      vaultKey.userId
    );
    await trpc.credentialBindings.register.mutate({
      ...binding,
      credentialId: RECOVERY_KEY_CREDENTIAL_ID,
      credentialKind: material.type,
      recoveryKeyVerifier: bytesToBase64Url(verifier),
    });
    return;
  }
  await trpc.credentialBindings.register.mutate({
    ...binding,
    credentialKind: material.type,
  });
}
