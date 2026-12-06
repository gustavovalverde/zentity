"use client";

import "client-only";

/**
 * Binding Secret Derivation
 *
 * Derives the secret behind identity binding proofs from the vault key, the
 * DEK of the vault root. Every credential that opens the vault (passkey,
 * password, or recovery key) unwraps the same vault key, so each one proves
 * the same base commitment. The proof also commits to the document and its
 * verification context.
 */

import {
  bytesToHex,
  hexToBytes,
  hkdfBits,
  sha256Bytes,
} from "@/lib/privacy/primitives/symmetric";

import { AuthMode } from "./proof-types";

/**
 * HKDF info strings for binding secret derivation.
 * Separate from KEK derivation to prevent cross-use attacks.
 */
const BINDING_HKDF_INFO = {
  VAULT: "zentity-binding-vault-v1",
  WALLET_BBS: "zentity-binding-wallet-bbs-v1",
} as const;

const VAULT_KEY_BYTES = 32;

/**
 * Parameters for deriving a binding secret from the vault key.
 */
interface VaultBindingParams {
  authMode: typeof AuthMode.VAULT;
  documentHash: string;
  userId: string;
  vaultKey: Uint8Array;
}

/**
 * Parameters for deriving a binding secret from BBS+ credential proof.
 * This mode provides enhanced privacy by using a derived proof hash
 * instead of a direct wallet signature.
 */
interface WalletBbsBindingParams {
  authMode: typeof AuthMode.WALLET_BBS;
  /** Hash of the BBS+ presentation proof (32 bytes) */
  bbsProofHash: Uint8Array;
  documentHash: string;
  userId: string;
}

type BindingParams = VaultBindingParams | WalletBbsBindingParams;

/**
 * Result of binding secret derivation.
 */
export interface BindingSecretResult {
  bindingSecret: Uint8Array;
  documentHashBytes: Uint8Array;
  userIdHash: Uint8Array;
}

/**
 * Derive HKDF key material from input.
 *
 * @param input - Source key material
 * @param info - Domain separation string
 * @param salt - Optional salt (the user ID)
 * @returns 32-byte derived key
 */
function deriveHkdf(
  input: Uint8Array,
  info: string,
  salt?: string
): Promise<Uint8Array> {
  return hkdfBits(input, {
    info,
    bits: 256,
    ...(salt ? { salt: new TextEncoder().encode(salt) } : {}),
  });
}

/**
 * Derive binding secret from the vault key, salted with the user ID.
 */
async function deriveFromVaultKey(
  vaultKey: Uint8Array,
  userId: string,
  documentHash: string
): Promise<BindingSecretResult> {
  if (vaultKey.length !== VAULT_KEY_BYTES) {
    throw new Error(`Vault key must be ${VAULT_KEY_BYTES} bytes.`);
  }
  const bindingSecret = await deriveHkdf(
    vaultKey,
    BINDING_HKDF_INFO.VAULT,
    userId
  );
  const userIdHash = await sha256Bytes(userId);
  const documentHashBytes = hexToBytes(documentHash);

  return { bindingSecret, userIdHash, documentHashBytes };
}

/**
 * Derive binding secret from BBS+ credential proof hash.
 *
 * This provides enhanced privacy compared to direct wallet signatures:
 * - The BBS+ proof itself reveals only selected claims (selective disclosure)
 * - The proof hash is unlinkable to the original credential
 * - Different presentations produce different proof hashes
 *
 * The bbsProofHash should be SHA-256(presentation.proof.proof) computed
 * client-side before calling this function.
 */
async function deriveFromWalletBbs(
  bbsProofHash: Uint8Array,
  userId: string,
  documentHash: string
): Promise<BindingSecretResult> {
  const bindingSecret = await deriveHkdf(
    bbsProofHash,
    BINDING_HKDF_INFO.WALLET_BBS,
    userId
  );
  const userIdHash = await sha256Bytes(userId);
  const documentHashBytes = hexToBytes(documentHash);

  return { bindingSecret, userIdHash, documentHashBytes };
}

/**
 * Derive binding secret for identity binding proof.
 *
 * @example
 * const result = await deriveBindingSecret({
 *   authMode: AuthMode.VAULT,
 *   vaultKey: vaultKey.key,
 *   userId: 'user-123',
 *   documentHash: '0x...',
 * });
 */
export async function deriveBindingSecret(
  params: BindingParams
): Promise<BindingSecretResult> {
  switch (params.authMode) {
    case AuthMode.VAULT:
      return await deriveFromVaultKey(
        params.vaultKey,
        params.userId,
        params.documentHash
      );

    case AuthMode.WALLET_BBS:
      return await deriveFromWalletBbs(
        params.bbsProofHash,
        params.userId,
        params.documentHash
      );

    default: {
      const _exhaustive: never = params;
      throw new Error(`Unknown binding params: ${_exhaustive}`);
    }
  }
}

/**
 * Convert Uint8Array to Field-compatible hex string for Noir circuit.
 * Noir expects Field values as 0x-prefixed hex strings.
 */
function bytesToFieldHex(bytes: Uint8Array): string {
  return `0x${bytesToHex(bytes)}`;
}

/**
 * Prepare binding proof inputs for the Noir circuit.
 *
 * Converts the derived secrets to the format expected by the circuit.
 */
export function prepareBindingProofInputs(result: BindingSecretResult): {
  bindingSecretField: string;
  userIdHashField: string;
  documentHashField: string;
} {
  return {
    bindingSecretField: bytesToFieldHex(result.bindingSecret),
    userIdHashField: bytesToFieldHex(result.userIdHash),
    documentHashField: bytesToFieldHex(result.documentHashBytes),
  };
}
