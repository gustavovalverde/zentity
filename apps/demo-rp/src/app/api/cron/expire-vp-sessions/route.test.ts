// @vitest-environment node

import { beforeEach, expect, it, vi } from "vitest";
import { GET } from "./route";

const mocks = vi.hoisted(() => ({
  env: { CRON_SECRET: undefined as string | undefined },
  eraseExpiredVpKeys: vi.fn(),
}));
vi.mock("@/lib/env", () => ({ env: mocks.env }));
vi.mock("@/lib/oid4vp", () => ({
  eraseExpiredVpKeys: mocks.eraseExpiredVpKeys,
}));

const url = "https://rp.example/api/cron/expire-vp-sessions";

beforeEach(() => {
  mocks.env.CRON_SECRET = "test-only-expiry-scheduler-secret";
});

it("cleans up abandoned sessions for the scheduler", async () => {
  const request = new Request(url, {
    headers: { authorization: `Bearer ${mocks.env.CRON_SECRET}` },
  });
  expect((await GET(request)).status).toBe(204);
  expect(mocks.eraseExpiredVpKeys).toHaveBeenCalledOnce();
});

it("requires a configured secret and matching bearer token", async () => {
  expect((await GET(new Request(url))).status).toBe(401);
  mocks.env.CRON_SECRET = undefined;
  expect(
    (
      await GET(
        new Request(url, { headers: { authorization: "Bearer undefined" } })
      )
    ).status
  ).toBe(401);
  expect(mocks.eraseExpiredVpKeys).not.toHaveBeenCalled();
});
