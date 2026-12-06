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

export interface WrapperChange {
  blobHash?: string | undefined;
  credentialId: string;
  deleteCredential?: boolean | undefined;
  kekSource?: string | undefined;
  prfSalt?: string | null | undefined;
  replacementCredentialVersion?: string | undefined;
  rootId?: string | undefined;
  secretId: string;
  secretType?: string | undefined;
  verifierHash?: string | null | undefined;
  wrappedDek?: string | undefined;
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
      change.secretId,
      change.secretType ?? "",
      change.blobHash ?? "",
      change.wrappedDek ?? "",
      change.prfSalt ?? "",
      change.verifierHash ?? "",
      change.kekSource ?? "",
      change.replacementCredentialVersion ?? "",
      change.deleteCredential ? "delete" : "",
    ])
  );
  return toArrayBuffer(
    encodeAad([
      change.rootId ?? change.secretId,
      String(state.expectedVersion),
      change.credentialId,
      state.credentialVersion,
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
