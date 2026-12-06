import type { TRPCError } from "@trpc/server";
import type { Session } from "@/lib/auth/auth-config";
import type { EnrollmentCredential } from "@/lib/privacy/secrets/catalog";

import crypto from "node:crypto";

import { TRPCClientError } from "@trpc/client";
import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { replaceSessionAuthenticationContext } from "@/lib/auth/auth-context";
import { db } from "@/lib/db/connection";
import {
  accounts,
  authenticationContexts,
  passkeys,
} from "@/lib/db/schema/auth";
import { identityBundles } from "@/lib/db/schema/identity";
import { encryptedSecrets } from "@/lib/db/schema/privacy";
import { generateRecoveryKey } from "@/lib/privacy/credentials/recovery-key";
import {
  computeSecretBlobRef,
  readSecretBlob,
} from "@/lib/privacy/secrets/storage.server";
import { receiveSecretBlob } from "@/lib/privacy/secrets/uploads.server";
import { secretsRouter } from "@/lib/trpc/routers/secrets";
import {
  createTestSession,
  createTestUser,
  resetDatabase,
} from "@/test-utils/db-test-utils";

async function resetCurrentVault(
  caller: ReturnType<typeof secretsRouter.createCaller>
) {
  const { secret } = await caller.getSecretBundle({ secretType: "fhe_keys" });
  return caller.resetVault(
    secret
      ? { rootId: secret.id, expectedVersion: secret.wrapperVersion }
      : { rootId: null, expectedVersion: null }
  );
}

const state = vi.hoisted(() => ({
  userId: "",
  sessionId: "",
  signInPasskey: vi.fn(),
  beforeUpload: vi.fn<() => Promise<void>>(),
}));

function caller() {
  return secretsRouter.createCaller({
    authContext: null,
    authenticatedWith: "session_cookie",
    flowId: null,
    flowIdSource: "none",
    req: new Request("http://localhost/api/trpc"),
    requestId: "test-request-id",
    session: {
      user: { id: state.userId, email: "user@example.com" },
      session: { id: state.sessionId },
    } as unknown as Session,
  });
}

vi.mock("@/lib/trpc/client", () => ({
  trpc: {
    secrets: {
      access: { query: () => caller().access() },
      getSecretBundle: {
        query: (
          input: Parameters<ReturnType<typeof caller>["getSecretBundle"]>[0]
        ) => caller().getSecretBundle(input),
      },
      storeSecret: {
        // A refusal reaches the browser with `data.reason` (see
        // recovery-factor-refusal.integration.test.ts).
        mutate: (
          input: Parameters<ReturnType<typeof caller>["storeSecret"]>[0]
        ) =>
          caller()
            .storeSecret(input)
            .catch((error: TRPCError) => {
              if (error.code === "CONFLICT") {
                throw TRPCClientError.from({
                  error: {
                    code: -32_009,
                    data: { code: error.code },
                    message: error.message,
                  },
                });
              }
              throw Object.assign(error, {
                data: { reason: error.cause?.message },
              });
            }),
      },
      addWrapper: {
        mutate: (
          input: Parameters<ReturnType<typeof caller>["addWrapper"]>[0]
        ) => caller().addWrapper(input),
      },
      removeCredential: {
        mutate: (
          input: Parameters<ReturnType<typeof caller>["removeCredential"]>[0]
        ) => caller().removeCredential(input),
      },
      resetVault: { mutate: () => resetCurrentVault(caller()) },
    },
  },
}));

vi.mock("@/lib/privacy/zk/prove", () => ({
  deriveVaultBindingCommitment: async () => "0x01",
}));

vi.mock("@/lib/auth/auth-client", () => ({
  authClient: {
    getSession: () => Promise.resolve({ data: { user: { id: state.userId } } }),
    signIn: { passkey: state.signInPasskey },
  },
}));

vi.mock("@/lib/privacy/secrets/storage", () => ({
  uploadSecretBlob: async ({
    secretId,
    payload,
  }: {
    secretId: string;
    payload: Uint8Array<ArrayBuffer>;
  }) => {
    await state.beforeUpload();
    const upload = await receiveSecretBlob({
      secretId,
      userId: state.userId,
      body: new Blob([payload]).stream(),
    });
    if (!upload) {
      throw new Error("Vault upload failed.");
    }
    return upload;
  },
  downloadSecretBlob: async (secretId: string) => {
    const blob = await readSecretBlob({
      blobRef: computeSecretBlobRef(secretId),
    });
    if (!blob) {
      throw new Error("Encrypted secret blob is missing.");
    }
    return new Response(blob).bytes();
  },
}));

const {
  addVaultCredential,
  loadSecretWithCredential,
  removeVaultCredential,
  storeSecretWithCredential,
  unlockVaultKey,
  verifyVaultCredential,
} = await import("@/lib/privacy/secrets/vault");
const { storeProfileSecret } = await import("@/lib/privacy/secrets/profile");

const PROFILE = new TextEncoder().encode(
  JSON.stringify({ firstName: "Ada", updatedAt: "2026-01-01T00:00:00Z" })
);

async function passkeyMaterial() {
  const credentialId = crypto.randomUUID();
  await db
    .insert(passkeys)
    .values({
      id: crypto.randomUUID(),
      credentialID: credentialId,
      userId: state.userId,
      publicKey: "test-key",
      deviceType: "singleDevice",
    })
    .run();
  return {
    type: "passkey" as const,
    credentialId,
    prfOutput: new Uint8Array(crypto.randomBytes(32)),
    prfSalt: new Uint8Array(crypto.randomBytes(32)),
  };
}

const TEST_PASSWORD_RECORD = "vault-recovery-test-record";
const TEST_PASSWORD_VERSION = crypto
  .createHash("sha256")
  .update(TEST_PASSWORD_RECORD)
  .digest("hex");

async function createPasswordRecord() {
  await db
    .insert(accounts)
    .values({
      id: state.userId,
      accountId: state.userId,
      providerId: "opaque",
      userId: state.userId,
      registrationRecord: TEST_PASSWORD_RECORD,
      createdAt: new Date(),
      updatedAt: new Date(),
    })
    .onConflictDoNothing()
    .run();
}

function opaqueMaterial() {
  return {
    credentialVersion: TEST_PASSWORD_VERSION,
    type: "opaque" as const,
    exportKey: new Uint8Array(crypto.randomBytes(64)),
  };
}

async function createVault(credential: EnrollmentCredential) {
  await storeSecretWithCredential({
    secretType: "fhe_keys",
    bundleFingerprint: "a".repeat(64),
    plaintext: new Uint8Array(crypto.randomBytes(64)),
    credential,
    envelopeFormat: "msgpack",
  });
  await storeSecretWithCredential({
    secretType: "profile",
    plaintext: PROFILE,
    credential,
    envelopeFormat: "json",
  });
}

async function unlockOrThrow(material: Parameters<typeof unlockVaultKey>[0]) {
  const vaultKey = await unlockVaultKey(material);
  if (!vaultKey) {
    throw new Error("Expected a vault");
  }
  return vaultKey;
}

describe("vault recovery", () => {
  beforeEach(async () => {
    await resetDatabase();
    state.userId = await createTestUser();
    state.sessionId = (await createTestSession(state.userId)).sessionId;
    const context = await replaceSessionAuthenticationContext({
      userId: state.userId,
      sessionId: state.sessionId,
      sourceKind: "better_auth",
      loginMethod: "passkey",
    });
    await db
      .update(authenticationContexts)
      .set({ amr: ["passkey", "mfa"] })
      .where(eq(authenticationContexts.id, context.id))
      .run();
  });

  it("opens every secret, including ones stored later, with a recovery key", async () => {
    const lostPasskey = await passkeyMaterial();
    await storeSecretWithCredential({
      secretType: "fhe_keys",
      bundleFingerprint: "a".repeat(64),
      plaintext: new Uint8Array(crypto.randomBytes(64)),
      credential: {
        type: "passkey",
        context: { userId: state.userId, ...lostPasskey },
      },
      envelopeFormat: "msgpack",
    });

    const recoveryKey = generateRecoveryKey();
    await addVaultCredential(await unlockOrThrow(lostPasskey), {
      type: "recovery_key",
      recoveryKey: recoveryKey.key,
    });

    await storeSecretWithCredential({
      secretType: "profile",
      plaintext: PROFILE,
      credential: {
        type: "passkey",
        context: { userId: state.userId, ...lostPasskey },
      },
      envelopeFormat: "json",
    });

    const profile = await loadSecretWithCredential({
      secretType: "profile",
      credential: { type: "recovery_key", recoveryKey: recoveryKey.key },
    });
    expect(profile?.plaintext).toEqual(PROFILE);

    const access = await caller().access();
    expect(access?.recoveryKey).not.toBeNull();
    expect(access?.unlockingCount).toBe(2);
  });

  it("rejects a recovery key that belongs to someone else", async () => {
    const passkey = await passkeyMaterial();
    await createVault({
      type: "passkey",
      context: { userId: state.userId, ...passkey },
    });
    await addVaultCredential(await unlockOrThrow(passkey), {
      type: "recovery_key",
      recoveryKey: generateRecoveryKey().key,
    });

    await expect(
      unlockVaultKey({
        type: "recovery_key",
        recoveryKey: generateRecoveryKey().key,
      })
    ).rejects.toThrow("This recovery key doesn't match your account.");
  });

  it("moves the vault to a new passkey and retires the lost one", async () => {
    const lostPasskey = await passkeyMaterial();
    await createVault({
      type: "passkey",
      context: { userId: state.userId, ...lostPasskey },
    });
    const recoveryKey = generateRecoveryKey();
    await addVaultCredential(await unlockOrThrow(lostPasskey), {
      type: "recovery_key",
      recoveryKey: recoveryKey.key,
    });

    const newPasskey = await passkeyMaterial();
    const vaultKey = await unlockOrThrow({
      type: "recovery_key",
      recoveryKey: recoveryKey.key,
    });
    await addVaultCredential(vaultKey, newPasskey);
    await removeVaultCredential(lostPasskey.credentialId, vaultKey);

    await expect(verifyVaultCredential(newPasskey)).resolves.toEqual([
      "fhe_keys",
      "profile",
    ]);
    await expect(unlockVaultKey(lostPasskey)).rejects.toThrow(
      "This passkey can't open your encrypted data."
    );
  });

  it("connects a new password wrapper through the recovery key", async () => {
    await createPasswordRecord();
    const oldPassword = opaqueMaterial();
    await createVault({
      type: "opaque",
      context: { userId: state.userId, ...oldPassword },
    });
    const recoveryKey = generateRecoveryKey();
    const opened = await unlockOrThrow(oldPassword);
    await addVaultCredential(opened, {
      type: "recovery_key",
      recoveryKey: recoveryKey.key,
    });
    await removeVaultCredential("opaque", opened);
    const savedVault = await caller().getSecretBundle({
      secretType: "fhe_keys",
    });
    expect(savedVault.secret?.bindingCommitment).toBe("0x01");

    const newPassword = opaqueMaterial();
    await expect(unlockVaultKey(newPassword)).rejects.toThrow(
      "This password can't open your encrypted data."
    );

    const vaultKey = await unlockOrThrow({
      type: "recovery_key",
      recoveryKey: recoveryKey.key,
    });
    await addVaultCredential(vaultKey, newPassword);

    await expect(verifyVaultCredential(newPassword)).resolves.toEqual([
      "fhe_keys",
      "profile",
    ]);
  });

  it("reports that the password cannot open a passkey vault and resets it", async () => {
    const lostPasskey = await passkeyMaterial();
    await createVault({
      type: "passkey",
      context: { userId: state.userId, ...lostPasskey },
    });
    await createPasswordRecord();
    await db
      .insert(identityBundles)
      .values({
        userId: state.userId,
        fheKeyId: "key-1",
        fheStatus: "complete",
      })
      .run();

    const access = await caller().access();
    expect(access?.password).toEqual({ connected: false });
    expect(access?.unlockingCount).toBe(1);

    await expect(unlockVaultKey(opaqueMaterial())).rejects.toThrow(
      "This password can't open your encrypted data."
    );

    await passkeyMaterial(); // A second sign-in passkey has no vault wrapper.
    await expect(
      removeVaultCredential(
        lostPasskey.credentialId,
        await unlockOrThrow(lostPasskey)
      )
    ).rejects.toThrow("Add another way to open your encrypted data");

    await resetCurrentVault(caller());

    const remaining = await db
      .select({ id: encryptedSecrets.id })
      .from(encryptedSecrets)
      .where(eq(encryptedSecrets.userId, state.userId))
      .all();
    expect(remaining).toEqual([]);
    const bundle = await db
      .select({ fheKeyId: identityBundles.fheKeyId })
      .from(identityBundles)
      .where(eq(identityBundles.userId, state.userId))
      .get();
    expect(bundle?.fheKeyId).toBeNull();
    await expect(caller().access()).resolves.toBeNull();
  });

  it("refuses non-vault wrappers for secrets other than the root", async () => {
    await createPasswordRecord();
    const password = opaqueMaterial();
    await createVault({
      type: "opaque",
      context: { userId: state.userId, ...password },
    });
    const profile = await caller().getSecretBundle({ secretType: "profile" });
    expect(profile.wrappers.map((w) => w.credentialId)).toEqual(["vault"]);

    const secretId = crypto.randomUUID();
    await expect(
      caller().storeSecret({
        secretId,
        secretType: "profile",
        blobRef: crypto.createHash("sha256").update(secretId).digest("hex"),
        blobHash: "0".repeat(64),
        blobSize: 1,
        wrappedDek: JSON.stringify({
          alg: "AES-GCM",
          iv: "a",
          ciphertext: "b",
        }),
        credentialId: "opaque",
        kekSource: "opaque",
      })
    ).rejects.toMatchObject({
      code: "BAD_REQUEST",
      message: "Vault secrets must be wrapped under the vault key.",
    });
  });

  it("reloads the root and rewraps a profile when the vault changes before upload", async () => {
    await createPasswordRecord();
    const password = opaqueMaterial();
    const credential = {
      type: "opaque" as const,
      context: { userId: state.userId, ...password },
    };
    const root = {
      secretType: "fhe_keys" as const,
      credentialBindingCommitment: "0x01",
      bundleFingerprint: "a".repeat(64),
      plaintext: new Uint8Array(64),
      credential,
      envelopeFormat: "msgpack" as const,
    };
    await storeSecretWithCredential(root);
    state.beforeUpload.mockImplementationOnce(async () => {
      await resetCurrentVault(caller());
      await storeSecretWithCredential(root);
    });

    await storeProfileSecret({
      extractedData: { extractedFirstName: "Ada" },
      credential,
    });

    const profile = await loadSecretWithCredential({
      secretType: "profile",
      credential: password,
      userId: state.userId,
      expectedEnvelopeFormat: "json",
    });
    expect(profile).not.toBeNull();
    expect(
      JSON.parse(new TextDecoder().decode(profile?.plaintext))
    ).toMatchObject({ firstName: "Ada" });
  });
});
