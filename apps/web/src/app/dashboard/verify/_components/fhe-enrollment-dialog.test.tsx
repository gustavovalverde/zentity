// @vitest-environment jsdom

import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { FheEnrollmentDialog } from "./fhe-enrollment-dialog";

vi.mock("next/navigation", () => ({ useRouter: () => ({}) }));
vi.mock("@/lib/auth/auth-client", () => ({ authClient: {} }));
vi.mock("@/lib/auth/passkey/prf", () => ({
  checkPrfSupport: () => Promise.resolve({ supported: true }),
}));
vi.mock("@/lib/privacy/fhe/background-keygen", () => ({
  startBackgroundKeygen: vi.fn(),
}));
vi.mock("@/lib/privacy/fhe/keygen-client", () => ({
  prewarmTfheWorker: vi.fn(),
}));
vi.mock("@/lib/privacy/fhe/enrollment", () => ({}));
vi.mock("@/lib/privacy/zk/binding-context", () => ({}));
vi.mock("@/lib/trpc/client", () => ({ trpc: {} }));

afterEach(cleanup);

it("offers every connected way to unlock an interrupted recovery-key enrollment", async () => {
  const vaultAccess = {
    secretId: "root",
    passkeys: [
      {
        connected: true,
        createdAt: "2026-01-01",
        credentialId: "passkey",
        id: "passkey",
        name: "Passkey",
      },
    ],
    password: { connected: true },
    recoveryKey: { confirmsRecovery: true, createdAt: "2026-01-01" },
    unlockingCount: 3,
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
});
