import { expect, it } from "vitest";

import { BN254_FR_MODULUS } from "@/lib/privacy/zk/proof-types";

import { credentialBindingCommitmentSchema } from "../credential-bindings";

it("rejects zero and values outside the binding circuit field", () => {
  expect(credentialBindingCommitmentSchema.safeParse("0x00").success).toBe(
    false
  );
  expect(
    credentialBindingCommitmentSchema.safeParse(
      `0x${BN254_FR_MODULUS.toString(16)}`
    ).success
  ).toBe(false);
  expect(credentialBindingCommitmentSchema.safeParse("0x1").success).toBe(true);
});
