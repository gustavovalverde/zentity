// @vitest-environment jsdom

import type { RequestSuccess } from "@zkpassport/sdk";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ZkPassportFlow } from "./zkpassport-flow";

const mocks = vi.hoisted(() => ({
  createSession: vi.fn(async () => ({
    proofScope: "test",
    proofBinding: "test",
    verificationSessionId: "test",
  })),
  status: vi.fn(),
  submitResult: vi.fn(async () => ({ disclosed: {} })),
  setBindingAuthOpen: vi.fn(),
  clearAllRequests: vi.fn(),
  onRequestReceived: vi.fn<(callback: () => void) => void>(),
  onSuccess: vi.fn<(callback: (response: RequestSuccess) => boolean) => void>(),
}));

vi.mock("next/navigation", () => ({ useRouter: () => ({}) }));
vi.mock("@/env", () => ({
  env: { NEXT_PUBLIC_APP_ENV: "test", NEXT_PUBLIC_APP_URL: "http://localhost" },
}));
vi.mock("@/lib/auth/auth-client", () => ({
  useSession: () => ({ data: { user: { id: "user" } } }),
}));
vi.mock("@/lib/identity/verification/profile-vault", () => ({
  buildProfileSecretDataFromPassportDisclosure: () => ({}),
  storeProfileSecretWithMaterial: vi.fn(),
}));
vi.mock("@/lib/identity/verification/state", () => ({
  useVerificationBindingAuth: () => ({
    setBindingAuthOpen: mocks.setBindingAuthOpen,
  }),
}));
vi.mock("@/lib/privacy/credentials/cache", () => ({
  getCachedBindingMaterial: () => ({}),
}));
vi.mock("@/lib/privacy/zk/binding-context", () => ({}));
vi.mock("../binding-auth-dialog", () => ({ BindingAuthDialog: () => null }));
vi.mock("./qr-display", () => ({ QrDisplay: () => null }));

vi.mock("@/lib/trpc/client", () => {
  const queryKey = ["passportChip", "status"];
  const hooks = {
    passportChip: {
      status: {
        queryFilter: () => ({ queryKey }),
        queryKey: () => queryKey,
        queryOptions: (_input: undefined, options: object) => ({
          ...options,
          queryKey,
          queryFn: mocks.status,
        }),
      },
      submitResult: {
        mutationOptions: (options: object) => ({
          ...options,
          mutationFn: mocks.submitResult,
        }),
      },
    },
  };
  return {
    trpc: { passportChip: { createSession: { mutate: mocks.createSession } } },
    useTRPC: () => hooks,
  };
});

vi.mock("@zkpassport/sdk", () => ({
  NullifierType: { NON_SALTED: "non_salted" },
  VerificationMethod: { ICAO_CHIP: "icao_chip" },
  ZKPassport: class {
    clearAllRequests = mocks.clearAllRequests;

    request() {
      const builder = {
        gte: () => builder,
        disclose: () => builder,
        bind: () => builder,
        sanctions: () => builder,
        facematch: () => builder,
        done: () => ({
          url: "https://example.com",
          requestId: "request",
          onRequestReceived: mocks.onRequestReceived,
          onGeneratingProof: vi.fn(),
          onProofGenerated: vi.fn(),
          onSuccess: mocks.onSuccess,
          onReject: vi.fn(),
          onError: vi.fn(),
        }),
      };
      return Promise.resolve(builder);
    }
  },
}));

const scanResult = { proofs: [{}], result: {} } as RequestSuccess;
const pendingStatus = {
  profileSecretStored: true,
  fheComplete: false,
  fheError: null,
};
const completeStatus = { ...pendingStatus, fheComplete: true };

function advanceTime(ms: number) {
  return act(() => vi.advanceTimersByTimeAsync(ms));
}

function renderFlow(client: QueryClient) {
  return render(
    <StrictMode>
      <QueryClientProvider client={client}>
        <ZkPassportFlow />
      </QueryClientProvider>
    </StrictMode>
  );
}

async function finishScan() {
  const onSuccess = mocks.onSuccess.mock.lastCall?.[0];
  act(() => {
    onSuccess?.(scanResult);
  });
  await advanceTime(10);
}

describe("ZKPassport flow", () => {
  let client: QueryClient;

  beforeEach(() => {
    vi.useFakeTimers();
    mocks.status.mockImplementation(async () => ({ ...pendingStatus }));
    client = new QueryClient({
      defaultOptions: { queries: { gcTime: Number.POSITIVE_INFINITY } },
    });
  });

  afterEach(() => {
    cleanup();
    client.clear();
  });

  it("offers Check Status after 20 identical pending responses and can finish", async () => {
    renderFlow(client);
    await act(() => vi.dynamicImportSettled());
    await finishScan();
    await advanceTime(3 * 60 * 1000);

    expect(mocks.status).toHaveBeenCalledTimes(20);
    const checkStatus = screen.getByRole("button", { name: "Check Status" });
    mocks.status.mockResolvedValue(completeStatus);
    fireEvent.click(checkStatus);
    await advanceTime(10);

    expect(screen.getByText("Verification Complete")).toBeTruthy();
    expect(mocks.status).toHaveBeenCalledTimes(21);
    expect(mocks.createSession).toHaveBeenCalledTimes(1);
  });

  it("starts one scan on retry and keeps its completed state", async () => {
    mocks.status.mockResolvedValue({
      ...pendingStatus,
      fheError: "unavailable",
    });
    renderFlow(client);
    await act(() => vi.dynamicImportSettled());
    const previousScan = mocks.onRequestReceived.mock.lastCall?.[0];
    await finishScan();

    fireEvent.click(screen.getByRole("button", { name: "Try Again" }));
    await act(() => vi.dynamicImportSettled());
    expect(mocks.createSession).toHaveBeenCalledTimes(2);
    mocks.status.mockResolvedValue(completeStatus);
    await finishScan();
    expect(screen.getByText("Verification Complete")).toBeTruthy();

    act(() => previousScan?.());
    await advanceTime(5 * 60 * 1000);
    expect(screen.getByText("Verification Complete")).toBeTruthy();
    expect(mocks.submitResult).toHaveBeenCalledTimes(2);
  });

  it("cancels the request and its timer when unmounted", async () => {
    const { unmount } = renderFlow(client);
    await act(() => vi.dynamicImportSettled());
    const onSuccess = mocks.onSuccess.mock.lastCall?.[0];
    expect(onSuccess).toBeTypeOf("function");
    expect(vi.getTimerCount()).toBe(1);

    unmount();

    expect(mocks.clearAllRequests).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
    expect(onSuccess?.(scanResult)).toBe(false);
    expect(mocks.submitResult).not.toHaveBeenCalled();
  });
});
