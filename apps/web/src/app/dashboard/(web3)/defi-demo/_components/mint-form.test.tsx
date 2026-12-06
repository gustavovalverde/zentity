// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";

import { MintForm } from "./mint-form";

const state = vi.hoisted(() => ({
  latest: null as string | null,
  selectors: [] as unknown[],
}));

vi.mock("@/lib/async-handler", () => ({
  asyncHandler: (handler: (event: Event) => Promise<void>) => (event: Event) =>
    handler(event).catch(() => undefined),
  reportRejection: () => undefined,
}));

vi.mock("@/lib/trpc/client", () => {
  const view = (id: string) => ({
    id,
    networkId: "net",
    status: id === "first" ? "succeeded" : "pending",
  });
  const statusKey = ["latest-mint"];
  const trpc = {
    compliantToken: {
      info: {
        queryOptions: () => ({
          queryKey: ["info"],
          queryFn: () => Promise.resolve({ remainingTokens: 10 }),
        }),
        queryFilter: () => ({ queryKey: ["info"] }),
      },
      history: { queryFilter: () => ({ queryKey: ["history"] }) },
      mint: {
        mutationOptions: (options: object) => ({
          ...options,
          mutationFn: () => {
            if (!state.latest) {
              state.latest = "first";
              return Promise.resolve(view("first"));
            }
            state.latest = "second";
            return Promise.reject(new Error("response lost"));
          },
        }),
      },
      mintStatus: {
        queryKey: () => statusKey,
        queryOptions: (selector: unknown, options: object) => ({
          ...options,
          queryKey: statusKey,
          queryFn: () => {
            state.selectors.push(selector);
            return Promise.resolve(state.latest ? view(state.latest) : null);
          },
        }),
      },
    },
  };
  return { useTRPC: () => trpc };
});

it("recovers the latest reservation when the next mint's HTTP response is lost", async () => {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <MintForm networkId="net" walletAddress="0x1" />
    </QueryClientProvider>
  );

  const submit = () => {
    fireEvent.change(screen.getByLabelText("Amount"), {
      target: { value: "1" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Mint" }));
  };
  submit();
  await screen.findByText("Tokens minted successfully!");
  submit();
  await screen.findByText("Mint queued. Waiting for confirmation.");
  expect(state.selectors).toEqual(expect.arrayContaining([undefined]));
  expect(state.selectors.every((selector) => selector === undefined)).toBe(
    true
  );
  await waitFor(() => expect(screen.queryByText("response lost")).toBeNull());
});
