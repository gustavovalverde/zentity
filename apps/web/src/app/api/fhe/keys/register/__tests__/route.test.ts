import { createHash } from "node:crypto";

import { decode, encode } from "@msgpack/msgpack";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/auth/resource-auth", () => ({
  requireBrowserSession: vi.fn(),
}));

const fheMocks = vi.hoisted(() => ({
  registerFheKey: vi.fn(),
  retireFheKey: vi.fn(),
}));

vi.mock("@/lib/privacy/fhe/backend", () => fheMocks);

const dbMocks = vi.hoisted(() => ({
  getVaultEnrollment: vi.fn(),
  recordVaultFheRegistration: vi.fn(),
}));

vi.mock("@/lib/db/queries/privacy", () => dbMocks);

import { requireBrowserSession } from "@/lib/auth/resource-auth";
import { computeFheBundleFingerprint } from "@/lib/privacy/fhe/bundle-fingerprint";

import { POST } from "../route";

const authenticate = () =>
  vi.mocked(requireBrowserSession).mockResolvedValue({
    ok: true,
    session: { user: { id: "user-1" } },
  } as never);

const makeRequest = (payload: unknown) =>
  new Request("http://localhost/api/fhe/keys/register", {
    method: "POST",
    body: encode(payload),
  });

describe("fhe keys/register route", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(requireBrowserSession).mockResolvedValue({
      ok: false,
      response: new Response(
        JSON.stringify({ error: "Authentication required" }),
        { status: 401, headers: { "content-type": "application/json" } }
      ),
    } as never);
    dbMocks.getVaultEnrollment.mockResolvedValue(null);
  });

  it("rejects invalid msgpack", async () => {
    authenticate();
    const req = new Request("http://localhost/api/fhe/keys/register", {
      method: "POST",
      body: new Uint8Array([0xc1]),
    });

    const response = await POST(req);
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({
      error: "Invalid msgpack payload.",
    });
  });

  it("requires non-empty key bytes", async () => {
    authenticate();
    const req = makeRequest({
      secretId: "root-1",
      serverKey: new Uint8Array([]),
      publicKey: new Uint8Array([1]),
    });

    const response = await POST(req);
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({
      error: "serverKey and publicKey must be non-empty byte arrays.",
    });
  });

  it.each([
    ["nil", null],
    ["a non-object", 42],
  ])(
    "rejects a %s payload with 400 instead of throwing",
    async (_label, payload) => {
      authenticate();

      const response = await POST(makeRequest(payload));

      expect(response.status).toBe(400);
      expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
    }
  );

  it("requires authentication before decoding the body", async () => {
    const req = new Request("http://localhost/api/fhe/keys/register", {
      method: "POST",
      body: new Uint8Array([0xc1]),
    });

    const response = await POST(req);

    expect(response.status).toBe(401);
  });

  it("requires authentication", async () => {
    const req = makeRequest({
      secretId: "root-1",
      serverKey: new Uint8Array([1]),
      publicKey: new Uint8Array([2]),
    });

    const response = await POST(req);
    expect(response.status).toBe(401);
    await expect(response.json()).resolves.toEqual({
      error: "Authentication required",
    });
    expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
  });

  it("rejects public key bytes that differ from the fingerprint declared by the vault", async () => {
    authenticate();
    dbMocks.getVaultEnrollment.mockResolvedValue({
      secretId: "root-1",
      hasUnlockingWrapper: true,
      keyId: null,
      registrationId: "registration-1",
      bundleFingerprint: "a".repeat(64),
    });
    fheMocks.registerFheKey.mockResolvedValue({ keyId: "service-key" });
    dbMocks.recordVaultFheRegistration.mockResolvedValue("service-key");
    const response = await POST(
      makeRequest({
        secretId: "root-1",
        serverKey: new Uint8Array([9]),
        publicKey: new Uint8Array([8]),
      })
    );

    expect(response.status).toBe(409);
    expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
  });

  it("rejects an evaluation key that differs from the saved bundle", async () => {
    authenticate();
    const publicKey = new Uint8Array([8]);
    const serverKey = new Uint8Array([9]);
    const registrationId = "9ac5b9c9-a73c-4501-ba1a-6994e83a2039";
    dbMocks.getVaultEnrollment.mockResolvedValue({
      secretId: "root-1",
      hasUnlockingWrapper: true,
      keyId: null,
      registrationId,
      bundleFingerprint: createHash("sha256")
        .update(createHash("sha256").update(publicKey).digest())
        .update(createHash("sha256").update(serverKey).digest())
        .digest("hex"),
    });
    fheMocks.registerFheKey.mockResolvedValue({ keyId: registrationId });
    dbMocks.recordVaultFheRegistration.mockResolvedValue(registrationId);
    const response = await POST(
      makeRequest({
        secretId: "root-1",
        publicKey,
        serverKey: new Uint8Array([7]),
      })
    );

    expect(response.status).toBe(409);
    expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
  });

  it("uses the same service registration ID for concurrent attempts on one root", async () => {
    authenticate();
    const publicKey = new Uint8Array([8]);
    const registrationId = "9ac5b9c9-a73c-4501-ba1a-6994e83a2039";
    dbMocks.getVaultEnrollment.mockResolvedValue({
      secretId: "root-1",
      hasUnlockingWrapper: true,
      keyId: null,
      registrationId,
      bundleFingerprint: await computeFheBundleFingerprint({
        publicKey,
        serverKey: new Uint8Array([9]),
      }),
    });
    fheMocks.registerFheKey.mockResolvedValue({ keyId: registrationId });
    dbMocks.recordVaultFheRegistration.mockResolvedValue(registrationId);
    const request = () =>
      makeRequest({
        secretId: "root-1",
        serverKey: new Uint8Array([9]),
        publicKey,
      });
    const results = await Promise.all([POST(request()), POST(request())]);

    expect(results.map(({ status }) => status)).toEqual([200, 200]);
    expect(
      fheMocks.registerFheKey.mock.calls.map(([args]) => args.keyId)
    ).toEqual([registrationId, registrationId]);
  });

  it("reuses existing key id for authenticated users", async () => {
    vi.mocked(requireBrowserSession).mockResolvedValue({
      ok: true,
      session: { user: { id: "user-1" } },
    } as never);
    dbMocks.getVaultEnrollment.mockResolvedValue({
      secretId: "root-1",
      hasUnlockingWrapper: true,
      keyId: "existing-key",
      registrationId: "existing-key",
      bundleFingerprint: await computeFheBundleFingerprint({
        publicKey: new Uint8Array([2]),
        serverKey: new Uint8Array([1]),
      }),
    });

    const response = await POST(
      makeRequest({
        secretId: "root-1",
        serverKey: new Uint8Array([1]),
        publicKey: new Uint8Array([2]),
      })
    );

    expect(response.status).toBe(200);
    const payload = decode(new Uint8Array(await response.arrayBuffer())) as {
      keyId: string;
    };
    expect(payload).toEqual({ keyId: "existing-key" });
    expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
  });

  it("requires a saved vault before registering keys", async () => {
    authenticate();
    const response = await POST(
      makeRequest({
        secretId: "root-1",
        serverKey: new Uint8Array([9]),
        publicKey: new Uint8Array([8]),
      })
    );

    expect(response.status).toBe(409);
    expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
  });

  it("requires a supported wrapper on the current vault", async () => {
    authenticate();
    dbMocks.getVaultEnrollment.mockResolvedValue({
      secretId: "root-1",
      hasUnlockingWrapper: false,
      keyId: "previous-key",
    });

    const response = await POST(
      makeRequest({
        secretId: "root-1",
        serverKey: new Uint8Array([9]),
        publicKey: new Uint8Array([8]),
      })
    );

    expect(response.status).toBe(409);
    expect(fheMocks.registerFheKey).not.toHaveBeenCalled();
  });

  it("records registration even when legacy metadata has a key ID", async () => {
    vi.mocked(requireBrowserSession).mockResolvedValue({
      ok: true,
      session: { user: { id: "user-2" } },
    } as never);
    dbMocks.getVaultEnrollment.mockResolvedValue({
      secretId: "root-1",
      hasUnlockingWrapper: true,
      keyId: null,
      registrationId: "new-key",
      bundleFingerprint: await computeFheBundleFingerprint({
        publicKey: new Uint8Array([8]),
        serverKey: new Uint8Array([9]),
      }),
      metadata: { keyId: "legacy-key" },
    });
    dbMocks.recordVaultFheRegistration.mockResolvedValue("new-key");
    fheMocks.registerFheKey.mockResolvedValue({ keyId: "new-key" });

    const response = await POST(
      makeRequest({
        secretId: "root-1",
        serverKey: new Uint8Array([9]),
        publicKey: new Uint8Array([8]),
      })
    );

    expect(response.status).toBe(200);
    const payload = decode(new Uint8Array(await response.arrayBuffer())) as {
      keyId: string;
    };
    expect(payload).toEqual({ keyId: "new-key" });
    expect(dbMocks.recordVaultFheRegistration).toHaveBeenCalledWith({
      userId: "user-2",
      secretId: "root-1",
      keyId: "new-key",
    });
  });
});
