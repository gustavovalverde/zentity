import { z } from "zod";

import {
  bytesToHex,
  encodeAad,
  hexToBytes,
  hkdfBits,
  sha256Hex,
  toArrayBuffer,
} from "@/lib/privacy/primitives/symmetric";

export const vaultKeyCheckSchema = z.string().regex(/^[0-9a-f]{64}$/);

export const wrapperProofSchema = z.object({
  expectedVersion: z.number().int().nonnegative(),
  credentialVersion: z.string().min(1),
  mac: vaultKeyCheckSchema,
});

export type WrapperProof = z.infer<typeof wrapperProofSchema>;

export interface WrapperChange {
  credentialId: string;
  deleteCredential?: boolean | undefined;
  kekSource?: string | undefined;
  prfSalt?: string | null | undefined;
  replacementCredentialVersion?: string | undefined;
  secretId: string;
  verifierHash?: string | null | undefined;
  wrappedDek?: string | undefined;
}

export async function deriveVaultKeyCheck(dek: Uint8Array, rootId: string) {
  return bytesToHex(
    await hkdfBits(dek, {
      bits: 256,
      info: "zentity:vault:wrapper-confirmation:v1",
      salt: new TextEncoder().encode(rootId),
    })
  );
}

async function prepareMac(
  keyCheck: string,
  change: WrapperChange,
  proof: Omit<WrapperProof, "mac">
) {
  const digest = await sha256Hex(
    encodeAad([
      change.wrappedDek ?? "",
      change.prfSalt ?? "",
      change.verifierHash ?? "",
      change.kekSource ?? "",
      change.replacementCredentialVersion ?? "",
      change.deleteCredential ? "delete" : "",
    ])
  );
  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(hexToBytes(keyCheck)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  const message = toArrayBuffer(
    encodeAad([
      change.secretId,
      String(proof.expectedVersion),
      change.credentialId,
      proof.credentialVersion,
      digest,
    ])
  );
  return { key, message };
}

export async function signWrapperChange(
  keyCheck: string,
  change: WrapperChange,
  state: Omit<WrapperProof, "mac">
): Promise<WrapperProof> {
  const { key, message } = await prepareMac(keyCheck, change, state);
  const mac = await crypto.subtle.sign("HMAC", key, message);
  return { ...state, mac: bytesToHex(new Uint8Array(mac)) };
}

export async function verifyWrapperChange(
  keyCheck: string,
  change: WrapperChange,
  proof: WrapperProof
) {
  const { key, message } = await prepareMac(keyCheck, change, proof);
  return crypto.subtle.verify(
    "HMAC",
    key,
    toArrayBuffer(hexToBytes(proof.mac)),
    message
  );
}
