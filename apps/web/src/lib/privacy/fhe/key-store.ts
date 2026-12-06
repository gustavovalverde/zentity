"use client";

import type { EnvelopeFormat } from "@/lib/privacy/secrets/catalog";

import { decode, encode } from "@msgpack/msgpack";

import { SECRET_TYPES } from "@/lib/privacy/secrets/catalog";
import {
  type EnrollmentCredential,
  loadSecret,
  loadSecretWithCredential,
  storeSecretWithCredential,
  type VaultCredentialMaterial,
} from "@/lib/privacy/secrets/vault";
import { trpc } from "@/lib/trpc/client";

import { computePublicKeyFingerprint } from "./keygen-client";

interface StoredFheKeys {
  clientKey: Uint8Array;
  createdAt: string;
  keyId?: string | undefined;
  publicKey: Uint8Array;
  publicKeyFingerprint?: string | undefined;
  serverKey: Uint8Array;
}

const SECRET_TYPE = SECRET_TYPES.FHE_KEYS;
const FHE_ENVELOPE_FORMAT: EnvelopeFormat = "msgpack";
const CACHE_TTL_MS = 15 * 60 * 1000;

let cached:
  | {
      keys: StoredFheKeys;
      secretId: string;
      cachedAt: number;
    }
  | undefined;

function serializeKeys(keys: StoredFheKeys): Uint8Array {
  return encode({
    clientKey: keys.clientKey,
    publicKey: keys.publicKey,
    serverKey: keys.serverKey,
    createdAt: keys.createdAt,
  });
}

function deserializeKeys(
  payload: Uint8Array,
  metadata?: Record<string, unknown> | null
): StoredFheKeys {
  const parsed = decode(payload) as {
    clientKey: Uint8Array;
    publicKey: Uint8Array;
    serverKey: Uint8Array;
    createdAt: string;
  };
  return {
    clientKey: parsed.clientKey,
    publicKey: parsed.publicKey,
    serverKey: parsed.serverKey,
    createdAt: parsed.createdAt,
    keyId: typeof metadata?.keyId === "string" ? metadata.keyId : undefined,
    publicKeyFingerprint:
      typeof metadata?.publicKeyFingerprint === "string"
        ? metadata.publicKeyFingerprint
        : undefined,
  };
}

function cacheKeys(secretId: string, keys: StoredFheKeys) {
  cached = { keys, secretId, cachedAt: Date.now() };
}

function getCachedKeys(): StoredFheKeys | null {
  if (!cached) {
    return null;
  }
  if (Date.now() - cached.cachedAt > CACHE_TTL_MS) {
    cached = undefined;
    return null;
  }
  return cached.keys;
}

export async function storeFheKeysWithCredential(params: {
  keys: StoredFheKeys;
  credential: EnrollmentCredential;
}): Promise<{ secretId: string }> {
  const secretPayload = serializeKeys(params.keys);
  const result = await storeSecretWithCredential({
    secretType: SECRET_TYPE,
    plaintext: secretPayload,
    credential: params.credential,
    envelopeFormat: FHE_ENVELOPE_FORMAT,
  });

  cacheKeys(result.secretId, params.keys);

  return { secretId: result.secretId };
}

export async function registerFheKeys(
  secretId: string,
  storedKeys: {
    serverKey: Uint8Array;
    publicKey: Uint8Array;
  }
): Promise<string> {
  const { fetchMsgpack } = await import("@/lib/http/binary-transport");
  const { keyId } = await fetchMsgpack<{ keyId: string }>(
    "/api/fhe/keys/register",
    {
      secretId,
      serverKey: storedKeys.serverKey,
      publicKey: storedKeys.publicKey,
    },
    { credentials: "include" }
  );
  return keyId;
}

export async function getStoredFheKeys(confirmed?: {
  credential: VaultCredentialMaterial;
  userId: string;
  secretId: string;
}): Promise<StoredFheKeys | null> {
  const cachedKeys =
    !confirmed || confirmed.secretId === cached?.secretId
      ? getCachedKeys()
      : null;
  if (cachedKeys) {
    return cachedKeys;
  }

  const options = {
    secretType: SECRET_TYPE,
    expectedEnvelopeFormat: FHE_ENVELOPE_FORMAT,
    secretLabel: "encryption keys",
  };
  const result = confirmed
    ? await loadSecretWithCredential({ ...options, ...confirmed })
    : await loadSecret(options);

  if (!result) {
    return null;
  }

  const keys = deserializeKeys(result.plaintext, result.metadata);

  if (keys.publicKeyFingerprint) {
    const actual = await computePublicKeyFingerprint(keys.publicKey);
    if (actual !== keys.publicKeyFingerprint) {
      throw new Error("FHE public key fingerprint mismatch.");
    }
  }

  cacheKeys(result.secretId, keys);
  return keys;
}

export async function persistFheKeyId(
  secretId: string,
  keyId: string,
  publicKeyFingerprint?: string
): Promise<void> {
  let fingerprint = publicKeyFingerprint;
  if (!fingerprint && cached?.keys.publicKey) {
    fingerprint = await computePublicKeyFingerprint(cached.keys.publicKey);
  }

  await trpc.secrets.updateSecretMetadata.mutate({
    secretId,
    secretType: SECRET_TYPE,
    metadata: {
      keyId,
      ...(fingerprint ? { publicKeyFingerprint: fingerprint } : {}),
    },
  });

  if (cached?.secretId === secretId) {
    cached.keys.keyId = keyId;
    if (fingerprint) {
      cached.keys.publicKeyFingerprint = fingerprint;
    }
  }
}

/**
 * Clear the FHE key store cache.
 * Call this during sign-out and before sign-in to ensure clean state
 * when users switch on shared browsers.
 */
export function resetFheKeyStoreCache(): void {
  cached = undefined;
}
