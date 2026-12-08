import { describe, expect, it } from "vitest";

import { AuthMode } from "@/lib/privacy/zk/proof-types";

import {
  type BindingSecretResult,
  deriveBindingSecret,
  prepareBindingProofInputs,
} from "../binding-secret";

function bytesToFieldHex(bytes: Uint8Array): string {
  return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

const DOCUMENT_HASH = "0xdeadbeef1234567890abcdef";

function deriveFromVault(vaultKey: Uint8Array, userId = "user-123") {
  return deriveBindingSecret({
    authMode: AuthMode.VAULT,
    vaultKey,
    userId,
    documentHash: DOCUMENT_HASH,
  });
}

describe("binding-secret", () => {
  it("matches an independent HKDF-SHA256 vector", async () => {
    // HKDF-SHA256(ikm = 32 × 0x2a, salt = "user-123",
    // info = "zentity-binding-vault-v1"), computed outside this codebase.
    const result = await deriveFromVault(new Uint8Array(32).fill(42));
    expect(bytesToFieldHex(result.bindingSecret)).toBe(
      "0xa96eaf43c81225e2fd42b07b9ab471c890a68d606149c4ab0c7cbc6e19bb33ee"
    );
  });

  it("derives the same secret from the same vault key", async () => {
    const vaultKey = crypto.getRandomValues(new Uint8Array(32));

    const first = await deriveFromVault(vaultKey);
    const second = await deriveFromVault(vaultKey);

    expect(first.bindingSecret).toEqual(second.bindingSecret);
    expect(first.bindingSecret).toHaveLength(32);
    expect(first.userIdHash).toHaveLength(32);
    expect(bytesToFieldHex(first.documentHashBytes)).toBe(DOCUMENT_HASH);
  });

  it("separates vault keys and users", async () => {
    const vaultKey = crypto.getRandomValues(new Uint8Array(32));
    const otherVaultKey = crypto.getRandomValues(new Uint8Array(32));

    const secrets = await Promise.all([
      deriveFromVault(vaultKey, "user-123"),
      deriveFromVault(otherVaultKey, "user-123"),
      deriveFromVault(vaultKey, "user-456"),
    ]);

    expect(
      new Set(secrets.map((s) => bytesToFieldHex(s.bindingSecret))).size
    ).toBe(3);
    expect(secrets[0]?.userIdHash).not.toEqual(secrets[2]?.userIdHash);
  });

  it("refuses anything but a 32-byte vault key, such as a signature", async () => {
    await expect(deriveFromVault(new Uint8Array(65).fill(7))).rejects.toThrow(
      "Vault key must be 32 bytes."
    );
    await expect(deriveFromVault(new Uint8Array(64).fill(9))).rejects.toThrow(
      "Vault key must be 32 bytes."
    );
  });

  describe("prepareBindingProofInputs", () => {
    it("formats binding secret result for Noir circuit", () => {
      const mockResult: BindingSecretResult = {
        bindingSecret: new Uint8Array([0x12, 0x34, 0x56, 0x78]),
        userIdHash: new Uint8Array([0xab, 0xcd, 0xef, 0x01]),
        documentHashBytes: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      };

      const inputs = prepareBindingProofInputs(mockResult);

      expect(inputs.bindingSecretField).toBe("0x12345678");
      expect(inputs.userIdHashField).toBe("0xabcdef01");
      expect(inputs.documentHashField).toBe("0xdeadbeef");
    });
  });
});
