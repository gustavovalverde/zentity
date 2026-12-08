import { beforeEach, describe, expect, it, vi } from "vitest";

const { evaluatePrf, signIn, fetchAuth, authenticate } = vi.hoisted(() => ({
  evaluatePrf: vi.fn(),
  signIn: vi.fn(),
  fetchAuth: vi.fn(),
  authenticate: vi.fn(),
}));

vi.mock("@/lib/auth/auth-client", () => ({
  authClient: {
    signIn: { passkey: signIn },
    $fetch: fetchAuth,
    $store: { notify: vi.fn() },
  },
}));

vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication: authenticate,
}));

vi.mock("../prf", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../prf")>()),
  evaluatePrf,
}));

import { signInWithPasskey } from "../client";

describe("passkey sign-in with saved PRF salts", () => {
  const credentialIdToSalt = {
    first: new Uint8Array(32).fill(1),
    selected: new Uint8Array(32).fill(2),
  };
  const output = new Uint8Array(32).fill(3);

  beforeEach(() => {
    vi.clearAllMocks();
    signIn.mockResolvedValue({
      data: { user: { id: "user-1" } },
      webauthn: { response: { id: "selected" }, clientExtensionResults: {} },
    });
    fetchAuth
      .mockResolvedValueOnce({
        data: {
          challenge: "challenge",
          allowCredentials: [
            { id: "selected", type: "public-key" },
            { id: "unconnected", type: "public-key" },
          ],
        },
      })
      .mockResolvedValueOnce({ data: { user: { id: "user-1" } } });
    authenticate.mockResolvedValue({
      id: "selected",
      clientExtensionResults: {},
    });
    evaluatePrf.mockResolvedValue({
      prfOutputs: new Map([["selected", output]]),
    });
  });

  it("prompts again with the selected passkey's saved salt when sign-in returns no PRF output", async () => {
    await expect(
      signInWithPasskey({ credentialIdToSalt })
    ).resolves.toMatchObject({
      ok: true,
      credentialId: "selected",
      prfOutput: output,
    });
    expect(evaluatePrf).toHaveBeenCalledExactlyOnceWith({
      credentialIdToSalt: { selected: credentialIdToSalt.selected },
    });
  });

  it("offers only credential IDs that are connected to the vault", async () => {
    await signInWithPasskey({ credentialIdToSalt });
    expect(authenticate).toHaveBeenCalledWith({
      optionsJSON: expect.objectContaining({
        allowCredentials: [{ id: "selected", type: "public-key" }],
      }),
    });
  });

  it("preserves single-prompt confirmation when the fallback is disabled", async () => {
    await expect(
      signInWithPasskey({ credentialIdToSalt, allowPrfFallback: false })
    ).resolves.toMatchObject({ ok: true, prfOutput: null });
    expect(evaluatePrf).not.toHaveBeenCalled();
  });
});
