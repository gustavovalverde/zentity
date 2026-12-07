import { z } from "zod";

import {
  base64UrlToBytes,
  bytesToHex,
  encodeAad,
  hexToBytes,
  hkdfBits,
  sha256Hex,
  toArrayBuffer,
} from "@/lib/privacy/primitives/symmetric";

export const vaultSigningPublicKeySchema = z.string().regex(/^[0-9a-f]{64}$/);

export const wrapperProofSchema = z.object({
  expectedVersion: z.number().int().nonnegative(),
  credentialVersion: z.string().min(1),
  signature: z.string().regex(/^[0-9a-f]{128}$/),
});

export type WrapperProof = z.infer<typeof wrapperProofSchema>;
type WrapperState = Omit<WrapperProof, "signature">;

interface SecretColumns {
  blobHash: string;
  blobRef: string;
  blobSize: number;
  secretType: string;
}

interface SecretDetails {
  bundleFingerprint?: string | undefined;
  credentialBindingCommitment?: string | undefined;
  metadata?: Record<string, unknown> | null | undefined;
  vaultSigningPublicKey?: string | undefined;
}

export interface WrapperChange extends Partial<SecretColumns>, SecretDetails {
  credentialId: string;
  deleteCredential?: boolean | undefined;
  kekSource?: string | undefined;
  prfSalt?: string | null | undefined;
  replacementRegistrationDigest?: string | undefined;
  rootId?: string | undefined;
  secretId: string;
  userId: string;
  verifierHash?: string | null | undefined;
  wrappedDek?: string | undefined;
}

export function secretWriteColumns<T extends Partial<SecretColumns>>(
  change: T & SecretDetails & Pick<WrapperChange, "secretId" | "userId">
) {
  return {
    id: change.secretId,
    userId: change.userId,
    secretType: change.secretType as T["secretType"],
    blobRef: change.blobRef as T["blobRef"],
    blobHash: change.blobHash?.toLowerCase() as T["blobHash"],
    blobSize: change.blobSize as T["blobSize"],
    bindingCommitment: change.credentialBindingCommitment ?? null,
    vaultSigningPublicKey: change.vaultSigningPublicKey ?? null,
    fheBundleFingerprint: change.bundleFingerprint?.toLowerCase() ?? null,
    metadata: change.metadata ?? null,
  };
}

export function wrapperWriteColumns<T extends WrapperChange>(
  change: T,
  state: WrapperState
) {
  return {
    secretId: change.secretId,
    userId: change.userId,
    credentialId: change.credentialId,
    credentialVersion: state.credentialVersion,
    kekSource:
      change.kekSource ?? (change.wrappedDek === undefined ? null : "prf"),
    prfSalt: change.prfSalt ?? null,
    verifierHash: change.verifierHash?.toLowerCase() ?? null,
    wrappedDek: change.wrappedDek as T["wrappedDek"],
  };
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_field, item: unknown) =>
    item && typeof item === "object" && !Array.isArray(item)
      ? Object.fromEntries(
          Object.entries(item).sort(([a], [b]) => (a < b ? -1 : Number(a > b)))
        )
      : item
  );
}

export async function deriveVaultSigningSeed(dek: Uint8Array, rootId: string) {
  return bytesToHex(
    await hkdfBits(dek, {
      bits: 256,
      info: "zentity:vault:wrapper-signature:ed25519:v1",
      salt: new TextEncoder().encode(rootId),
    })
  );
}

// RFC 8410 wraps the 32-byte Ed25519 seed in a PKCS#8 private key.
function importSigningKey(seed: string, extractable = false) {
  return crypto.subtle.importKey(
    "pkcs8",
    toArrayBuffer(hexToBytes(`302e020100300506032b657004220420${seed}`)),
    "Ed25519",
    extractable,
    ["sign"]
  );
}

export async function vaultSigningPublicKey(seed: string) {
  const key = await importSigningKey(seed, true);
  const { x } = await crypto.subtle.exportKey("jwk", key);
  if (!x) {
    throw new Error("Missing Ed25519 public key");
  }
  return bytesToHex(base64UrlToBytes(x));
}

async function wrapperMessage(change: WrapperChange, state: WrapperState) {
  const digest = await sha256Hex(
    encodeAad([
      canonicalJson(secretWriteColumns(change)),
      canonicalJson(wrapperWriteColumns(change, state)),
    ])
  );
  return toArrayBuffer(
    encodeAad([
      "zentity:vault:write:v2",
      change.userId,
      change.rootId ?? change.secretId,
      String(state.expectedVersion),
      change.credentialId,
      state.credentialVersion,
      change.deleteCredential ? "delete" : "",
      change.replacementRegistrationDigest ?? "",
      digest,
    ])
  );
}

export async function signWrapperChange(
  seed: string,
  change: WrapperChange,
  state: WrapperState
): Promise<WrapperProof> {
  const key = await importSigningKey(seed);
  const signature = await crypto.subtle.sign(
    "Ed25519",
    key,
    await wrapperMessage(change, state)
  );
  return { ...state, signature: bytesToHex(new Uint8Array(signature)) };
}

export async function verifyWrapperChange(
  publicKey: string,
  change: WrapperChange,
  proof: WrapperProof
) {
  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(hexToBytes(publicKey)),
    "Ed25519",
    false,
    ["verify"]
  );
  return crypto.subtle.verify(
    "Ed25519",
    key,
    toArrayBuffer(hexToBytes(proof.signature)),
    await wrapperMessage(change, proof)
  );
}
