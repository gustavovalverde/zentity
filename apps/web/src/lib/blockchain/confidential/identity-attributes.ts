import type { ClearValue, EncryptedValue, EncryptResult } from "@zama-fhe/sdk";
import type { EncryptedHandle } from "./encrypted-values";

import { buildEncryptedHandle, buildInputProof } from "./encrypted-values";

export interface IdentityAttributesForAttestation {
  complianceLevel: number;
  isBlacklisted: boolean;
}

export interface EncryptedIdentityAttributes {
  complianceLevel: EncryptedHandle;
  inputProof: `0x${string}`;
  isBlacklisted: EncryptedHandle;
}

export interface IdentityAttributeHandles {
  complianceLevel: EncryptedHandle;
  isBlacklisted: EncryptedHandle;
}

export interface DecryptedIdentityAttributes {
  complianceLevel: number;
  isBlacklisted: boolean;
}

export function buildEncryptedIdentityAttributes(
  encryptedInput: EncryptResult
): EncryptedIdentityAttributes {
  return {
    complianceLevel: buildEncryptedHandle(
      encryptedInput.encryptedValues[0],
      "compliance level"
    ),
    isBlacklisted: buildEncryptedHandle(
      encryptedInput.encryptedValues[1],
      "blacklist status"
    ),
    inputProof: buildInputProof(encryptedInput.inputProof),
  };
}

export function resolveIdentityAttributeHandles(
  input: {
    [K in keyof IdentityAttributeHandles]: EncryptedHandle | undefined;
  }
): IdentityAttributeHandles | null {
  const { complianceLevel, isBlacklisted } = input;

  if (!(complianceLevel && isBlacklisted)) {
    return null;
  }

  return {
    complianceLevel,
    isBlacklisted,
  };
}

export function buildIdentityAttributeDecryptHandles(input: {
  attributeHandles: IdentityAttributeHandles;
  registryAddress: `0x${string}`;
}): Array<{ contractAddress: `0x${string}`; encryptedValue: EncryptedValue }> {
  const { attributeHandles, registryAddress } = input;
  return [attributeHandles.complianceLevel, attributeHandles.isBlacklisted].map(
    (encryptedValue) => ({
      encryptedValue,
      contractAddress: registryAddress,
    })
  );
}

export function deriveDecryptedIdentityAttributes(input: {
  attributeHandles: IdentityAttributeHandles;
  clearValues: Record<EncryptedValue, ClearValue>;
}): DecryptedIdentityAttributes {
  const { attributeHandles, clearValues } = input;
  return {
    complianceLevel: Number(clearValues[attributeHandles.complianceLevel] ?? 0),
    isBlacklisted: Boolean(
      clearValues[attributeHandles.isBlacklisted] ?? false
    ),
  };
}
