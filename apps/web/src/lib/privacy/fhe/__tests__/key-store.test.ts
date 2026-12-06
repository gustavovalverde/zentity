import { encode } from "@msgpack/msgpack";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { sha256Hex } from "@/lib/privacy/primitives/symmetric";

const secretsMocks = vi.hoisted(() => ({
  storeSecretWithCredential: vi.fn(),
  loadSecret: vi.fn(),
}));

vi.mock("@/lib/privacy/secrets/vault", () => secretsMocks);

const makeBytes = (value: number, length: number) =>
  Uint8Array.from({ length }, () => value);

const keys = {
  clientKey: makeBytes(1, 8),
  publicKey: makeBytes(2, 8),
  serverKey: makeBytes(3, 8),
  createdAt: new Date().toISOString(),
};

describe("fhe-key-store", () => {
  let storeFheKeysWithCredential: typeof import("../key-store").storeFheKeysWithCredential;
  let getStoredFheKeys: typeof import("../key-store").getStoredFheKeys;
  let resetFheKeyStoreCache: typeof import("../key-store").resetFheKeyStoreCache;

  beforeEach(async () => {
    vi.resetModules();
    const storeModule = await import("../key-store");
    storeFheKeysWithCredential = storeModule.storeFheKeysWithCredential;
    getStoredFheKeys = storeModule.getStoredFheKeys;
    resetFheKeyStoreCache = storeModule.resetFheKeyStoreCache;

    resetFheKeyStoreCache();
    vi.clearAllMocks();
    secretsMocks.storeSecretWithCredential.mockResolvedValue({
      secretId: "secret-123",
      envelopeFormat: "msgpack",
    });
  });

  it("stores the fingerprint with the FHE keys and caches the keys", async () => {
    const publicKeyFingerprint = await sha256Hex(keys.publicKey);
    await storeFheKeysWithCredential({
      keys,
      publicKeyFingerprint,
      credential: {
        type: "passkey",
        context: {
          userId: "test-user",
          credentialId: "cred-123",
          prfOutput: crypto.getRandomValues(new Uint8Array(32)),
          prfSalt: crypto.getRandomValues(new Uint8Array(32)),
        },
      },
    });

    await expect(getStoredFheKeys()).resolves.toEqual(keys);
    expect(secretsMocks.storeSecretWithCredential).toHaveBeenCalledWith(
      expect.objectContaining({ metadata: { publicKeyFingerprint } })
    );
    expect(secretsMocks.loadSecret).not.toHaveBeenCalled();
  });

  it("requires a matching public key fingerprint after reloading", async () => {
    const plaintext = encode(keys);
    secretsMocks.loadSecret.mockResolvedValue({
      secretId: "secret-123",
      plaintext,
      metadata: {},
    });
    await expect(getStoredFheKeys()).rejects.toThrow("fingerprint mismatch");

    secretsMocks.loadSecret.mockResolvedValue({
      secretId: "secret-123",
      plaintext,
      metadata: { publicKeyFingerprint: await sha256Hex(keys.publicKey) },
    });
    await expect(getStoredFheKeys()).resolves.toEqual(keys);
  });
});
