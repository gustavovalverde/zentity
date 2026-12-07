import { createHash } from "node:crypto";

import { expect, it } from "vitest";

import { computeFheBundleFingerprint } from "../bundle-fingerprint";

it("hashes the ordered public and evaluation key digests", async () => {
  const bundle = {
    publicKey: new Uint8Array([10, 20]),
    serverKey: new Uint8Array([30, 40]),
  };
  const expected = createHash("sha256")
    .update(createHash("sha256").update(bundle.publicKey).digest())
    .update(createHash("sha256").update(bundle.serverKey).digest())
    .digest("hex");
  await expect(computeFheBundleFingerprint(bundle)).resolves.toBe(expected);
  await expect(
    computeFheBundleFingerprint({
      ...bundle,
      serverKey: new Uint8Array([30, 41]),
    })
  ).resolves.not.toBe(expected);
});
