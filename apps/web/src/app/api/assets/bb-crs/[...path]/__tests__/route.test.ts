import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { NextRequest } from "next/server";
import { afterAll, expect, it, vi } from "vitest";

const { crsDir } = vi.hoisted(() => ({ crsDir: { value: "" } }));

vi.mock("@/env", () => ({
  env: {
    get BB_CRS_PATH() {
      return crsDir.value;
    },
  },
}));

crsDir.value = mkdtempSync(join(tmpdir(), "zentity-crs-"));
const { GET } = await import("../route");

afterAll(() => rmSync(crsDir.value, { recursive: true, force: true }));

it.each([
  ["g1_compressed.dat", "bn254_g1_compressed.dat"],
  ["g2.dat", "bn254_g2.dat"],
  ["grumpkin_g1_v2.dat", "grumpkin_g1_v2.flat.dat"],
])("serves the requested range for %s", async (filename, localFile) => {
  writeFileSync(join(crsDir.value, localFile), new Uint8Array([0, 1, 2, 3]));
  const response = await GET(
    new NextRequest(`http://localhost/api/assets/bb-crs/${filename}`, {
      headers: { range: "bytes=1-2" },
    }),
    { params: Promise.resolve({ path: [filename] }) }
  );
  expect(response.status).toBe(206);
  expect(response.headers.get("content-range")).toBe("bytes 1-2/4");
  expect(new Uint8Array(await response.arrayBuffer())).toEqual(
    new Uint8Array([1, 2])
  );
});

it.each([["unknown.dat"], ["nested", "g2.dat"]])(
  "rejects paths outside the single-file allowlist (%s)",
  async (...path) => {
    const response = await GET(new NextRequest("http://localhost"), {
      params: Promise.resolve({ path }),
    });
    expect(response.status).toBe(404);
  }
);
