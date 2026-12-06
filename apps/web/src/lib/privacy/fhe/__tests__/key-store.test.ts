import { beforeEach, describe, expect, it, vi } from "vitest";

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

// Hoist all mocks first
const secretsMocks = vi.hoisted(() => ({
  storeSecretWithCredential: vi.fn(),
  loadSecret: vi.fn(),
  EnrollmentCredential: {},
}));

const trpcMocks = vi.hoisted(() => ({
  credentialBindings: {
    register: { mutate: vi.fn() },
  },
  secrets: {
    updateSecretMetadata: { mutate: vi.fn() },
  },
}));

// Apply mocks before any imports
vi.mock("@/lib/privacy/secrets/vault", () => secretsMocks);
vi.mock("@/lib/trpc/client", () => ({ trpc: trpcMocks }));
vi.mock("@/lib/privacy/secrets/catalog", () => ({
  SECRET_TYPES: { FHE_KEYS: "fhe_keys" },
}));

const makeBytes = (value: number, length: number) =>
  Uint8Array.from({ length }, () => value);

describe("fhe-key-store", () => {
  let storeFheKeysWithCredential: typeof import("../key-store").storeFheKeysWithCredential;
  let getStoredFheKeys: typeof import("../key-store").getStoredFheKeys;
  let persistFheKeyId: typeof import("../key-store").persistFheKeyId;
  let resetFheKeyStoreCache: typeof import("../key-store").resetFheKeyStoreCache;

  beforeEach(async () => {
    vi.resetModules();
    const storeModule = await import("../key-store");
    storeFheKeysWithCredential = storeModule.storeFheKeysWithCredential;
    getStoredFheKeys = storeModule.getStoredFheKeys;
    persistFheKeyId = storeModule.persistFheKeyId;
    resetFheKeyStoreCache = storeModule.resetFheKeyStoreCache;

    resetFheKeyStoreCache();
    vi.clearAllMocks();
    secretsMocks.storeSecretWithCredential.mockResolvedValue({
      secretId: "secret-123",
      envelopeFormat: "msgpack",
    });
  });

  it("stores FHE keys with credential and returns cached copy", async () => {
    const payload = {
      clientKey: makeBytes(1, 8),
      publicKey: makeBytes(2, 8),
      serverKey: makeBytes(3, 8),
      createdAt: new Date().toISOString(),
    };

    await storeFheKeysWithCredential({
      keys: payload,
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

    const stored = await getStoredFheKeys();

    expect(stored?.clientKey).toEqual(payload.clientKey);
    expect(stored?.publicKey).toEqual(payload.publicKey);
    expect(stored?.serverKey).toEqual(payload.serverKey);
    expect(secretsMocks.storeSecretWithCredential).toHaveBeenCalled();
    expect(secretsMocks.loadSecret).not.toHaveBeenCalled();
  });

  it("persists keyId metadata and updates cached keys", async () => {
    const payload = {
      clientKey: makeBytes(4, 4),
      publicKey: makeBytes(5, 4),
      serverKey: makeBytes(6, 4),
      createdAt: new Date().toISOString(),
    };

    await storeFheKeysWithCredential({
      keys: payload,
      credential: {
        type: "opaque",
        context: {
          userId: "test-user",
          exportKey: crypto.getRandomValues(new Uint8Array(64)),
        },
      },
    });
    await persistFheKeyId("secret-123", "key-123");

    expect(trpcMocks.secrets.updateSecretMetadata.mutate).toHaveBeenCalledWith({
      secretType: "fhe_keys",
      secretId: "secret-123",
      metadata: {
        keyId: "key-123",
        publicKeyFingerprint: expect.stringMatching(SHA256_HEX_RE),
      },
    });

    const stored = await getStoredFheKeys();
    expect(stored?.keyId).toBe("key-123");
    expect(stored?.publicKeyFingerprint).toMatch(SHA256_HEX_RE);
  });
});
