// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { checkPrfSupport } from "@/lib/auth/passkey/prf";

import { FheEnrollmentDialog } from "./fhe-enrollment-dialog";

vi.mock("next/navigation", () => ({ useRouter: () => ({}) }));
const mocks = vi.hoisted(() => ({
  access: vi.fn(),
  enroll: vi.fn(),
}));
vi.mock("@/lib/auth/auth-client", () => ({
  authClient: {
    getSession: async () => ({ data: { user: { id: "user" } } }),
    opaque: {
      verifyPassword: async () => ({ data: { exportKey: new Uint8Array(64) } }),
    },
  },
}));
vi.mock("@/lib/auth/passkey/prf", () => ({
  checkPrfSupport: vi.fn().mockResolvedValue({ supported: true }),
}));
vi.mock("@/lib/privacy/fhe/background-keygen", () => ({
  startBackgroundKeygen: vi.fn(),
}));
vi.mock("@/lib/privacy/fhe/keygen-client", () => ({
  prewarmTfheWorker: vi.fn(),
}));
vi.mock("@/lib/privacy/fhe/enrollment", () => ({
  completeSavedFheEnrollment: async () => false,
  enrollFheKeys: mocks.enroll,
  VaultEnrollmentConflictError: class extends Error {},
}));
vi.mock("@/lib/privacy/zk/binding-context", () => ({}));
vi.mock("@/lib/trpc/client", () => ({
  trpc: { secrets: { access: { query: mocks.access } } },
}));

afterEach(cleanup);

const connectedPasskey = {
  connected: true,
  createdAt: "2026-01-01",
  credentialId: "passkey",
  id: "passkey",
  name: "Passkey",
};

it("offers every connected way to unlock an interrupted recovery-key enrollment", async () => {
  const vaultAccess = {
    secretId: "root",
    passkeys: [connectedPasskey],
    password: { connected: true },
    recoveryKey: { confirmsRecovery: true, createdAt: "2026-01-01" },
    unlockingCount: 3,
    wrapperVersion: 0,
  };
  render(
    <FheEnrollmentDialog
      hasPasskeys
      hasPassword
      inline
      vaultAccess={vaultAccess}
    />
  );

  expect(
    await screen.findByRole("button", { name: "Use a passkey" })
  ).toBeDefined();
  expect(
    screen.getByRole("button", { name: "Use your password" })
  ).toBeDefined();
  expect(
    screen.getByRole("button", { name: "Use your recovery key" })
  ).toBeDefined();
  expect(
    screen
      .getByRole("link", { name: "Reset encrypted data" })
      .getAttribute("href")
  ).toBe("/recovery/vault?intent=reset");
});

it("offers reset instead of creating a password when PRF is unavailable for a saved vault", async () => {
  vi.mocked(checkPrfSupport).mockResolvedValueOnce({ supported: false });
  render(
    <FheEnrollmentDialog
      hasPasskeys
      hasPassword={false}
      inline
      vaultAccess={{
        secretId: "root",
        passkeys: [connectedPasskey],
        password: null,
        recoveryKey: null,
        unlockingCount: 1,
        wrapperVersion: 0,
      }}
    />
  );

  const reset = await screen.findByRole("link", {
    name: "Reset encrypted data",
  });
  expect(reset.getAttribute("href")).toBe("/recovery/vault?intent=reset");
  expect(
    screen.queryByRole("button", { name: "Create Password & Continue" })
  ).toBeNull();
});

it("offers only the password that opens a saved vault", async () => {
  render(
    <FheEnrollmentDialog
      hasPasskeys
      hasPassword
      inline
      vaultAccess={{
        secretId: "root",
        passkeys: [{ ...connectedPasskey, connected: false }],
        password: { connected: true },
        recoveryKey: null,
        unlockingCount: 1,
        wrapperVersion: 0,
      }}
    />
  );

  expect(
    await screen.findByRole("button", { name: "Continue with Password" })
  ).toBeDefined();
  expect(
    screen.queryByRole("button", { name: "Continue with Passkey" })
  ).toBeNull();
});

it("shows current vault options and reset after registration fails", async () => {
  mocks.enroll.mockRejectedValueOnce(new Error("Registration failed"));
  mocks.access.mockResolvedValueOnce({
    secretId: "saved",
    passkeys: [{ ...connectedPasskey, connected: false }],
    password: { connected: true },
    recoveryKey: null,
    unlockingCount: 1,
    wrapperVersion: 0,
  });

  render(
    <FheEnrollmentDialog hasPasskeys hasPassword inline vaultAccess={null} />
  );
  fireEvent.change(screen.getByPlaceholderText("Enter your password"), {
    target: { value: "password" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Continue with Password" })
  );

  expect(await screen.findByText("Registration failed")).toBeTruthy();
  expect(
    await screen.findByRole("link", { name: "Reset encrypted data" })
  ).toBeTruthy();
  expect(
    screen.queryByRole("button", { name: "Continue with Passkey" })
  ).toBeNull();
});
