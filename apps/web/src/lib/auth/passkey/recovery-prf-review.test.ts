import { expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  fetch: vi.fn(),
  create: vi.fn(),
  evaluate: vi.fn(),
}));
vi.mock("@/lib/auth/auth-client", () => ({
  authClient: { $fetch: mocks.fetch },
}));
vi.mock("@simplewebauthn/browser", () => ({ startRegistration: mocks.create }));
vi.mock("./prf", async (orig) => ({
  ...(await orig<typeof import("./prf")>()),
  evaluatePrf: mocks.evaluate,
}));

import { registerPasskeyWithPrf } from "./client";

it("can connect a recovery passkey that returns its PRF result on assertion", async () => {
  const credentialId = "fixture";
  mocks.fetch
    .mockResolvedValueOnce({ data: { challenge: "fixture" } })
    .mockResolvedValueOnce({ data: { id: "registered" } });
  mocks.create.mockResolvedValue({
    id: credentialId,
    clientExtensionResults: { prf: { enabled: true } },
  });
  mocks.evaluate.mockResolvedValue({
    prfOutputs: new Map([[credentialId, new Uint8Array(32)]]),
  });
  const prfSalt = new Uint8Array(32);
  const prepareVaultWrapper = vi.fn().mockResolvedValue({});
  const result = await registerPasskeyWithPrf({
    name: "testing",
    prfSalt,
    prepareVaultWrapper,
  });
  expect(result.ok).toBe(true);
  expect(mocks.evaluate).toHaveBeenCalledExactlyOnceWith({
    credentialIdToSalt: { [credentialId]: prfSalt },
  });
  expect(prepareVaultWrapper).toHaveBeenCalledExactlyOnceWith(
    credentialId,
    new Uint8Array(32)
  );
});
