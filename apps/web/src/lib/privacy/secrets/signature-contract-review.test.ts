import { getTableColumns } from "drizzle-orm";
import { expect, it } from "vitest";

import { encryptedSecrets, secretWrappers } from "@/lib/db/schema/privacy";

import {
  deriveVaultSigningSeed,
  secretWriteColumns,
  signWrapperChange,
  wrapperWriteColumns,
} from "./wrapper-proof";

const base = {
  userId: "owner-a",
  rootId: "root-a",
  secretId: "secret-a",
  secretType: "fhe_keys",
  credentialId: "credential-a",
  blobHash: "blob-a",
  blobRef: "ref-a",
  blobSize: 1,
  kekSource: "prf",
  verifierHash: "verifier-a",
  prfSalt: "salt-a",
  vaultSigningPublicKey: "key-a",
  replacementRegistrationDigest: "next-a",
  deleteCredential: false,
  wrappedDek: "wrapper-a",
  credentialBindingCommitment: "0x1",
  bundleFingerprint: "bundle-a",
  metadata: { envelopeFormat: "msgpack" },
};
const state = { expectedVersion: 3, credentialVersion: "credential-v1" };
const dek = crypto.getRandomValues(new Uint8Array(32));
const seed = await deriveVaultSigningSeed(dek, base.rootId);
const original = await signWrapperChange(seed, base, state);
for (const [field, value] of Object.entries({
  userId: "owner-b",
  rootId: "root-b",
  secretId: "secret-b",
  secretType: "profile",
  credentialId: "credential-b",
  blobHash: "blob-b",
  wrappedDek: "wrapper-b",
  blobRef: "ref-b",
  blobSize: 2,
  kekSource: "opaque",
  verifierHash: "verifier-b",
  prfSalt: "salt-b",
  vaultSigningPublicKey: "key-b",
  replacementRegistrationDigest: "next-b",
  deleteCredential: true,
  credentialBindingCommitment: "0x2",
  bundleFingerprint: "bundle-b",
  metadata: { envelopeFormat: "json" },
})) {
  it(`binds ${field}`, async () => {
    const changed = await signWrapperChange(
      seed,
      { ...base, [field]: value },
      state
    );
    expect(changed.signature !== original.signature).toBe(true);
  });
}
for (const [field, value] of Object.entries({
  expectedVersion: 4,
  credentialVersion: "credential-v2",
})) {
  it(`binds ${field}`, async () => {
    const changed = await signWrapperChange(seed, base, {
      ...state,
      [field]: value,
    });
    expect(changed.signature !== original.signature).toBe(true);
  });
}

it("covers the persisted vault columns and the fields derived by the server", () => {
  expect(Object.keys(getTableColumns(encryptedSecrets)).sort()).toEqual(
    [
      ...Object.keys(secretWriteColumns(base)),
      "createdAt",
      "updatedAt",
      "wrapperVersion",
      "fheRegistrationId",
      "registeredFheKeyId",
    ].sort()
  );
  expect(Object.keys(getTableColumns(secretWrappers)).sort()).toEqual(
    [
      ...Object.keys(wrapperWriteColumns(base, state)),
      "id",
      "createdAt",
      "updatedAt",
      "passkeyId",
      "passwordAccountId",
    ].sort()
  );
});

it("canonicalizes nested JSON metadata without changing array order", async () => {
  const sign = (metadata: Record<string, unknown>) =>
    signWrapperChange(seed, { ...base, metadata }, state);
  const proof = await sign({ z: [{ z: 2, a: 1 }, "end"], a: true });
  await expect(sign({ a: true, z: [{ a: 1, z: 2 }, "end"] })).resolves.toEqual(
    proof
  );
  await expect(
    sign({ a: true, z: ["end", { a: 1, z: 2 }] })
  ).resolves.not.toEqual(proof);
});
