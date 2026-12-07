import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";
import { chmod } from "node:fs/promises";

import { encode } from "@msgpack/msgpack";
import { eq } from "drizzle-orm";
import { after } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { POST as registerKeys } from "@/app/api/fhe/keys/register/route";
import { env } from "@/env";
import { getAccountAssurance } from "@/lib/assurance/posture";
import { runAuthWriteTransaction } from "@/lib/auth/auth-config";
import { db } from "@/lib/db/connection";
import { deleteExpiredAnonymousUsers, eraseUser } from "@/lib/db/queries/auth";
import { recordVaultFheRegistration } from "@/lib/db/queries/privacy";
import { accounts, users } from "@/lib/db/schema/auth";
import { identityBundles } from "@/lib/db/schema/identity";
import {
  encryptedAttributes,
  encryptedSecrets,
  fheKeyRetirements,
  pendingSecretUploads,
  retiredSecretBlobs,
} from "@/lib/db/schema/privacy";
import { computeInitialStep } from "@/lib/identity/verification/steps";
import {
  encryptBatchFhe,
  registerFheKey,
  retireFheKey,
} from "@/lib/privacy/fhe/backend";
import { computeFheBundleFingerprint } from "@/lib/privacy/fhe/bundle-fingerprint";
import { scheduleFheEncryption } from "@/lib/privacy/fhe/encryption";
import { sweepFheKeyRetirements } from "@/lib/privacy/fhe/key-retirements";
import {
  computeSecretBlobRef,
  secretBlobExists,
} from "@/lib/privacy/secrets/storage.server";
import {
  receiveSecretBlob,
  sweepUnclaimedSecretUploads,
} from "@/lib/privacy/secrets/uploads.server";
import {
  signWrapperChange,
  vaultSigningPublicKey,
} from "@/lib/privacy/secrets/wrapper-proof";
import { recordProofVerification } from "@/lib/privacy/zk/verification-evidence";
import { verifyZkPassportProofs } from "@/lib/privacy/zk/zkpassport-verifier";
import { identityRouter } from "@/lib/trpc/routers/identity";
import { passportChipRouter } from "@/lib/trpc/routers/passport-chip";
import { secretsRouter } from "@/lib/trpc/routers/secrets";
import {
  createTestSession,
  createTestUser,
  resetDatabase,
} from "@/test-utils/db-test-utils";

import { GET, POST } from "../route";

vi.mock("@/lib/auth/resource-auth", () => ({
  requireBrowserSession: (headers: Headers) => ({
    ok: true,
    session: { user: { id: headers.get("x-test-user") } },
  }),
}));

vi.mock("@/lib/email/transport", () => ({ sendEmail: vi.fn() }));
vi.mock("@/lib/privacy/fhe/backend", { spy: true });
vi.mock("@/lib/privacy/zk/zkpassport-verifier", () => ({
  verifyZkPassportProofs: vi.fn(),
}));
vi.mock("next/server", { spy: true });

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

const APP = "http://localhost:3000";
const FIXTURE_SIGNING_SEED = "7e".repeat(32);
const CIPHERTEXT = new Uint8Array([1, 2, 3]);

function upload(userId: string, secretId: string, secretType = "fhe_keys") {
  return POST(
    new Request(`${APP}/api/secrets/blob`, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Secret-Id": secretId,
        "X-Secret-Type": secretType,
        "X-Test-User": userId,
      },
      body: CIPHERTEXT,
    })
  );
}

async function newUpload(
  userId: string,
  secretType = "fhe_keys",
  bundleFingerprint = "a".repeat(64)
) {
  const secretId = crypto.randomUUID();
  const response = await upload(userId, secretId, secretType);
  if (response.status !== 201) {
    throw new Error(`Upload failed with HTTP ${response.status}.`);
  }
  const blob: { blobRef: string; blobHash: string; blobSize: number } =
    await response.json();

  const input = {
    ...blob,
    secretId,
    secretType: "fhe_keys" as const,
    credentialBindingCommitment: secretType === "fhe_keys" ? "0x01" : undefined,
    bundleFingerprint:
      secretType === "fhe_keys" ? bundleFingerprint : undefined,
    credentialId: "opaque",
    kekSource: "opaque" as const,
    wrappedDek: JSON.stringify({ alg: "A256GCM", iv: "aa", ciphertext: "bb" }),
  };
  const record = `opaque-test-${userId}`;
  const version = `opaque-version-${userId}`;
  if (secretType === "fhe_keys") {
    const now = new Date();
    await db
      .insert(accounts)
      .values({
        id: record,
        accountId: userId,
        userId,
        providerId: "opaque",
        registrationRecord: record,
        registrationVersion: version,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoNothing()
      .run();
  }
  const publicKey =
    secretType === "fhe_keys"
      ? await vaultSigningPublicKey(FIXTURE_SIGNING_SEED)
      : undefined;
  return {
    ...input,
    vaultSigningPublicKey: publicKey,
    proof:
      secretType === "fhe_keys"
        ? await signWrapperChange(
            FIXTURE_SIGNING_SEED,
            { ...input, userId, vaultSigningPublicKey: publicKey },
            {
              expectedVersion: 0,
              credentialVersion: version,
            }
          )
        : undefined,
  };
}

async function prepareProfile(
  userId: string,
  rootId: string,
  expectedVersion = 0
) {
  const input = {
    ...(await newUpload(userId, "profile")),
    secretType: "profile" as const,
    credentialId: "vault",
    kekSource: "vault" as const,
    vaultRootId: rootId,
  };
  return {
    ...input,
    proof: await signWrapperChange(
      FIXTURE_SIGNING_SEED,
      { ...input, rootId, userId },
      {
        expectedVersion,
        credentialVersion: rootId,
      }
    ),
  };
}

async function callerContext(userId: string) {
  return {
    authContext: null,
    authenticatedWith: "session_cookie",
    flowId: null,
    flowIdSource: "none",
    req: new Request(`${APP}/api/trpc`),
    requestId: "test-request-id",
    session: {
      user: { id: userId, email: `${userId}@example.com` },
      session: { id: (await createTestSession(userId)).sessionId },
    } as unknown as Session,
  } as const;
}

async function caller(userId: string) {
  return secretsRouter.createCaller(await callerContext(userId));
}

async function storeSecretRecord(userId: string): Promise<string> {
  const id = crypto.randomUUID();
  await db.insert(encryptedSecrets).values({
    id,
    userId,
    secretType: "fhe_keys",
    blobRef: computeSecretBlobRef(id),
    blobHash: "a".repeat(64),
    blobSize: 3,
  });
  return id;
}

describe("secret blob uploads", () => {
  let userId: string;

  beforeEach(async () => {
    await resetDatabase();
    userId = await createTestUser();
  });

  it("requires a root signature for a profile wrapper", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    await expect(
      owner.storeSecret({
        ...(await newUpload(userId, "profile")),
        secretType: "profile",
        vaultRootId: root.secretId,
        credentialId: "vault",
        kekSource: "vault",
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    await expect(
      owner.getSecretBundle({ secretType: "profile" })
    ).resolves.toMatchObject({ secret: null });
  });

  it("refuses a delayed profile replacement after another profile was saved", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    const early = await prepareProfile(userId, root.secretId);
    const current = await prepareProfile(userId, root.secretId);
    await owner.storeSecret(current);
    await expect(owner.storeSecret(early)).rejects.toMatchObject({
      code: "CONFLICT",
    });
    await expect(
      owner.getSecretBundle({ secretType: "profile" })
    ).resolves.toMatchObject({
      secret: { id: current.secretId },
    });
  });

  it("stores only the public verification key used by wrapper signatures", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    const row = await db
      .select()
      .from(encryptedSecrets)
      .where(eq(encryptedSecrets.id, root.secretId))
      .get();
    expect(row).not.toHaveProperty("vaultKeyCheck");
    expect(row).toHaveProperty("vaultSigningPublicKey");
    expect(root.proof).toHaveProperty("signature");
  });

  it("refuses a reset confirmed for another root or version", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    await expect(
      owner.resetVault({ rootId: root.secretId, expectedVersion: 1 })
    ).rejects.toMatchObject({ code: "CONFLICT" });
    await expect(
      owner.resetVault({ rootId: crypto.randomUUID(), expectedVersion: 0 })
    ).rejects.toMatchObject({ code: "CONFLICT" });
    await expect(
      owner.getSecretBundle({ secretType: "fhe_keys" })
    ).resolves.toMatchObject({ secret: { id: root.secretId } });
  });

  it("refuses to reserve an upload after its owner has been erased", async () => {
    await db.delete(users).where(eq(users.id, userId)).run();
    const id = crypto.randomUUID();
    expect((await upload(userId, id)).status).toBe(409);
    expect(await secretBlobExists(computeSecretBlobRef(id))).toBe(false);
  });

  it("cancels the reservation for a stream already open when erasure commits", async () => {
    const started = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<void>();
    const secretId = crypto.randomUUID();
    const body = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          started.resolve();
          await finish.promise;
          controller.enqueue(CIPHERTEXT);
          controller.close();
        },
      },
      { highWaterMark: 0 }
    );
    const uploadResult = receiveSecretBlob({ secretId, userId, body });
    await started.promise;
    try {
      await eraseUser(userId, runAuthWriteTransaction);
      expect(await db.select().from(pendingSecretUploads).all()).toEqual([]);
    } finally {
      finish.resolve();
    }
    await expect(uploadResult).resolves.toBeNull();
    await expect(
      secretBlobExists(computeSecretBlobRef(secretId))
    ).resolves.toBe(false);
  });

  it("schedules failed retirements behind later runnable jobs", async () => {
    const keyIds = Array.from(
      { length: 11 },
      (_, i) => `key-${String(i).padStart(2, "0")}`
    );
    await db
      .insert(fheKeyRetirements)
      .values(keyIds.map((keyId) => ({ keyId })))
      .run();
    vi.mocked(retireFheKey).mockImplementation((keyId) =>
      keyId === keyIds[10]
        ? Promise.resolve()
        : Promise.reject(new Error("Service unavailable"))
    );
    try {
      await sweepFheKeyRetirements();
      expect(retireFheKey).not.toHaveBeenCalledWith(keyIds[10]);
      await sweepFheKeyRetirements();
      expect(retireFheKey).toHaveBeenCalledWith(keyIds[10]);
    } finally {
      vi.mocked(retireFheKey).mockReset();
    }
  });

  it("deletes the losing upload after CONFLICT and keeps the winning blob", async () => {
    const first = await caller(userId);
    const second = await caller(userId);
    const uploads = await Promise.all([newUpload(userId), newUpload(userId)]);
    for (const upload of uploads) {
      await expect(secretBlobExists(upload.blobRef)).resolves.toBe(true);
    }

    const results = await Promise.allSettled([
      first.storeSecret(uploads[0]),
      second.storeSecret(uploads[1]),
    ]);
    const winnerIndex = results.findIndex(
      (result) => result.status === "fulfilled"
    );
    expect(winnerIndex).toBeGreaterThanOrEqual(0);
    const winner = winnerIndex === 0 ? uploads[0] : uploads[1];
    const loserIndex = winnerIndex === 0 ? 1 : 0;
    const loser = uploads[loserIndex];
    expect(results[loserIndex]).toMatchObject({
      status: "rejected",
      reason: { code: "CONFLICT" },
    });
    await expect(
      second.getSecretBundle({ secretType: "fhe_keys" })
    ).resolves.toMatchObject({
      secret: { id: winner.secretId },
    });
    await expect(secretBlobExists(loser.blobRef)).resolves.toBe(false);

    // Replaying the winning claim also conflicts and must leave its blob in place.
    await expect(second.storeSecret(winner)).rejects.toMatchObject({
      code: "CONFLICT",
    });
    const response = await GET(
      new Request(`${APP}/api/secrets/blob?secretId=${winner.secretId}`, {
        headers: { "X-Test-User": userId },
      })
    );
    expect(response.status).toBe(200);
    await expect(response.bytes()).resolves.toEqual(CIPHERTEXT);

    await resetCurrentVault(first);
    await expect(secretBlobExists(winner.blobRef)).resolves.toBe(false);
  });

  it("sweeps only expired uploads without a secret reference", async () => {
    const first = await caller(userId);
    const claimed = await newUpload(userId);
    const otherUserId = await createTestUser();
    const expired = await newUpload(otherUserId);
    const recent = await newUpload(otherUserId);
    await first.storeSecret(claimed);

    const old = Date.now() - 2 * 60 * 60 * 1000;
    await db
      .update(pendingSecretUploads)
      .set({ uploadedAt: old })
      .where(eq(pendingSecretUploads.secretId, expired.secretId));
    // Exercise the defense at deletion time even if a stale upload record exists.
    await db.insert(pendingSecretUploads).values({
      secretId: claimed.secretId,
      userId,
      uploadedAt: old,
      uploadId: crypto.randomUUID(),
    });

    await sweepUnclaimedSecretUploads();

    await expect(secretBlobExists(expired.blobRef)).resolves.toBe(false);
    await expect(secretBlobExists(claimed.blobRef)).resolves.toBe(true);
    await expect(secretBlobExists(recent.blobRef)).resolves.toBe(true);
    const other = await caller(otherUserId);
    await expect(other.storeSecret(expired)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(other.storeSecret(recent)).resolves.toMatchObject({
      secret: { id: recent.secretId },
    });
  });

  it("clears pending uploads only for the vault owner on reset", async () => {
    const owner = await caller(userId);
    await owner.storeSecret(await newUpload(userId));
    const pending = await newUpload(userId);
    const other = await newUpload(await createTestUser());

    await resetCurrentVault(owner);

    const remaining = await db.select().from(pendingSecretUploads).all();
    expect(remaining.map(({ secretId }) => secretId)).toEqual([other.secretId]);
    await expect(secretBlobExists(pending.blobRef)).resolves.toBe(false);
    await expect(secretBlobExists(other.blobRef)).resolves.toBe(true);
    await expect(owner.storeSecret(pending)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
  });

  it.each(["reset", "account deletion", "expired sign-up"])(
    "retries retired blob cleanup after %s when storage becomes writable",
    async (operation) => {
      const owner = await caller(userId);
      const root = await newUpload(userId);
      await owner.storeSecret(root);
      const pending = await newUpload(userId);

      await chmod(env.SECRET_BLOB_DIR, 0o500);
      try {
        if (operation === "expired sign-up") {
          await db
            .update(users)
            .set({ isAnonymous: true, createdAt: new Date(0) })
            .where(eq(users.id, userId));
          await expect(
            deleteExpiredAnonymousUsers(60_000, runAuthWriteTransaction)
          ).resolves.toBe(1);
        } else if (operation === "account deletion") {
          await eraseUser(userId, runAuthWriteTransaction);
        } else {
          await resetCurrentVault(owner);
          await expect(owner.storeSecret(pending)).rejects.toMatchObject({
            code: "BAD_REQUEST",
          });
        }

        for (const blob of [root, pending]) {
          await expect(secretBlobExists(blob.blobRef)).resolves.toBe(true);
        }
        expect(await db.select().from(pendingSecretUploads).all()).toEqual([]);
        const queued = await db.select().from(retiredSecretBlobs).all();
        expect(queued.map(({ secretId }) => secretId)).toEqual(
          expect.arrayContaining([root.secretId, pending.secretId])
        );
      } finally {
        await chmod(env.SECRET_BLOB_DIR, 0o700);
      }

      await sweepUnclaimedSecretUploads();
      await expect(secretBlobExists(root.blobRef)).resolves.toBe(true);
      await db.update(retiredSecretBlobs).set({ nextAttemptAt: 0 }).run();
      await sweepUnclaimedSecretUploads();

      for (const blob of [root, pending]) {
        await expect(secretBlobExists(blob.blobRef)).resolves.toBe(false);
      }
      await expect(db.select().from(retiredSecretBlobs).all()).resolves.toEqual(
        []
      );
    }
  );

  it("retires an in-flight FHE registration after the vault resets", async () => {
    const owner = await caller(userId);
    const root = await newUpload(
      userId,
      "fhe_keys",
      await computeFheBundleFingerprint({
        publicKey: CIPHERTEXT,
        serverKey: CIPHERTEXT,
      })
    );
    await owner.storeSecret(root);

    const started = Promise.withResolvers<string>();
    const finish = Promise.withResolvers<void>();
    vi.mocked(registerFheKey).mockImplementationOnce(async ({ keyId }) => {
      started.resolve(keyId);
      await finish.promise;
      return { keyId };
    });
    const registration = registerKeys(
      new Request(`${APP}/api/fhe/keys/register`, {
        method: "POST",
        headers: { "X-Test-User": userId },
        body: encode({
          secretId: root.secretId,
          publicKey: CIPHERTEXT,
          serverKey: CIPHERTEXT,
        }),
      })
    );
    const keyId = await Promise.race([
      started.promise,
      registration.then(({ status }) => {
        throw new Error(`Registration ended early with ${status}.`);
      }),
    ]);
    try {
      await resetCurrentVault(owner);
    } finally {
      finish.resolve();
    }
    await expect(registration).resolves.toMatchObject({ status: 409 });

    vi.mocked(retireFheKey).mockRejectedValueOnce(
      new Error("Service unavailable")
    );
    await sweepFheKeyRetirements();
    await expect(
      db.select().from(fheKeyRetirements).get()
    ).resolves.toMatchObject({ keyId });

    vi.mocked(retireFheKey).mockResolvedValueOnce(undefined);
    await db.update(fheKeyRetirements).set({ nextAttemptAt: 0 }).run();
    await sweepFheKeyRetirements();
    expect(retireFheKey).toHaveBeenLastCalledWith(keyId);
    await expect(db.select().from(fheKeyRetirements).all()).resolves.toEqual(
      []
    );
  });

  it("clears FHE enrollment and encrypted attributes on reset", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    await db.insert(identityBundles).values({
      userId,
      fheKeyId: "old-key",
      fheStatus: "complete",
      fheError: "previous-error",
    });
    await db.insert(encryptedAttributes).values({
      userId,
      source: "web2_tfhe",
      attributeType: "dob_days",
      keyId: "old-key",
      ciphertext: Buffer.from([1]),
    });

    await resetCurrentVault(owner);

    await expect(
      db
        .select()
        .from(identityBundles)
        .where(eq(identityBundles.userId, userId))
        .get()
    ).resolves.toMatchObject({
      fheKeyId: null,
      fheStatus: null,
      fheError: null,
    });
    await expect(db.select().from(encryptedAttributes).all()).resolves.toEqual(
      []
    );
  });

  it("refuses a profile wrapped under a previous root", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    await resetCurrentVault(owner);
    await owner.storeSecret(await newUpload(userId));

    const profile = {
      ...(await newUpload(userId, "profile")),
      secretType: "profile" as const,
      credentialId: "vault",
      kekSource: "vault" as const,
    };
    await expect(
      owner.storeSecret({ ...profile, vaultRootId: root.secretId })
    ).rejects.toMatchObject({ code: "CONFLICT" });
    await expect(
      owner.getSecretBundle({ secretType: "profile" })
    ).resolves.toMatchObject({ secret: null });
    await expect(secretBlobExists(profile.blobRef)).resolves.toBe(false);
  });

  it("restores chip assurance after replacing and re-enrolling the vault", async () => {
    const ctx = await callerContext(userId);
    const owner = secretsRouter.createCaller(ctx);
    const identity = identityRouter.createCaller(ctx);
    const chip = passportChipRouter.createCaller(ctx);
    const jobs: (() => unknown)[] = [];
    vi.mocked(after).mockImplementation((task) => {
      if (typeof task === "function") {
        jobs.push(task);
      }
    });
    vi.mocked(encryptBatchFhe).mockResolvedValue({
      dobDaysCiphertext: CIPHERTEXT,
      livenessScoreCiphertext: CIPHERTEXT,
      complianceLevelCiphertext: CIPHERTEXT,
    });
    vi.mocked(verifyZkPassportProofs).mockResolvedValue({
      verified: true,
      chipNullifier: crypto.randomUUID(),
      chipNullifierType: undefined,
      queryResultErrors: undefined,
      verificationTimeMs: 1,
      evidence: recordProofVerification(
        { library: "@aztec-foundation/bb.js", version: "6.0.0" },
        []
      ),
    });

    const enroll = async (secretId: string) => {
      const { secret } = await owner.getSecretBundle({
        secretType: "fhe_keys",
      });
      const fheKeyId = secret?.fheRegistrationId;
      if (!fheKeyId) {
        throw new Error("Missing FHE registration ID.");
      }
      await recordVaultFheRegistration({ userId, secretId, keyId: fheKeyId });
      await identity.setFheStatus({
        secretId,
        fheKeyId,
        fheStatus: "complete",
      });
      return fheKeyId;
    };
    const submit = async () => {
      const session = await chip.createSession();
      return chip.submitResult({
        verificationSessionId: session.verificationSessionId,
        requestId: crypto.randomUUID(),
        proofs: [],
        result: {
          bind: { custom_data: session.proofBinding },
          birthdate: { disclose: { result: "1990-05-15" } },
          nationality: { disclose: { result: "USA" } },
        },
      });
    };
    const storeProfile = async (vaultRootId: string) =>
      owner.storeSecret(await prepareProfile(userId, vaultRootId));

    const root = await newUpload(userId);
    await owner.storeSecret(root);
    await enroll(root.secretId);
    const initial = await submit();
    await jobs.shift()?.();
    await storeProfile(root.secretId);
    expect((await getAccountAssurance(userId)).tier).toBe(3);

    await resetCurrentVault(owner);
    const replacement = await newUpload(userId);
    await owner.storeSecret(replacement);
    const replaced = await getAccountAssurance(userId);
    expect(replaced.tier).toBe(0);
    expect(
      computeInitialStep(replaced, {
        hasEnrollment: false,
        zkPassportEnabled: true,
      })?.step
    ).toBe("enrollment");

    const newKeyId = await enroll(replacement.secretId);
    const reenrolled = await getAccountAssurance(userId);
    expect(reenrolled.tier).toBe(1);
    expect(reenrolled.details.chipVerified).toBe(true);
    expect(
      computeInitialStep(reenrolled, {
        hasEnrollment: true,
        zkPassportEnabled: true,
      })?.step
    ).toBe("method");
    await expect(chip.status()).resolves.toMatchObject({ fheComplete: false });

    const retry = await submit();
    expect(retry.verificationId).toBe(initial.verificationId);
    expect(jobs).toHaveLength(1);
    await storeProfile(replacement.secretId);
    await jobs.shift()?.();

    expect(encryptBatchFhe).toHaveBeenLastCalledWith(
      expect.objectContaining({
        keyId: newKeyId,
        dobDays: expect.any(Number),
        livenessScore: 1,
        complianceLevel: expect.any(Number),
      })
    );
    await expect(chip.status()).resolves.toEqual({
      fheComplete: true,
      fheError: null,
      profileSecretStored: true,
    });
    expect((await getAccountAssurance(userId)).tier).toBe(3);
  });

  it("drops FHE results that arrive after the root is replaced", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    await db.insert(identityBundles).values({
      userId,
      fheKeyId: "old-key",
      fheStatus: "complete",
    });

    let job: Promise<unknown> | undefined;
    vi.mocked(after).mockImplementationOnce((task) => {
      if (typeof task === "function") {
        job = Promise.resolve(task());
      }
    });
    vi.mocked(encryptBatchFhe).mockImplementationOnce(async () => {
      await resetCurrentVault(owner);
      await owner.storeSecret(await newUpload(userId));
      return { dobDaysCiphertext: new Uint8Array([1]) };
    });

    scheduleFheEncryption({ userId, dobDays: 33_000 });
    await job;

    expect(encryptBatchFhe).toHaveBeenCalledOnce();
    await expect(
      db
        .select()
        .from(identityBundles)
        .where(eq(identityBundles.userId, userId))
        .get()
    ).resolves.toMatchObject({
      fheKeyId: null,
      fheStatus: null,
      fheError: null,
    });
    await expect(db.select().from(encryptedAttributes).all()).resolves.toEqual(
      []
    );
  });

  it("removes uploaded ciphertext when an incomplete sign-up expires", async () => {
    const owner = await caller(userId);
    const root = await newUpload(userId);
    await owner.storeSecret(root);
    const pending = await newUpload(userId);
    await db
      .update(users)
      .set({ isAnonymous: true, createdAt: new Date(0) })
      .where(eq(users.id, userId));

    await expect(
      deleteExpiredAnonymousUsers(60_000, runAuthWriteTransaction)
    ).resolves.toBe(1);

    await expect(db.select().from(pendingSecretUploads).all()).resolves.toEqual(
      []
    );
    await expect(secretBlobExists(root.blobRef)).resolves.toBe(false);
    await expect(secretBlobExists(pending.blobRef)).resolves.toBe(false);
  });

  it("rejects a claim or conflict cleanup for another user's upload", async () => {
    const owner = await createTestUser();
    const pending = await newUpload(owner);
    const other = await caller(userId);

    await expect(other.storeSecret(pending)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await other.storeSecret(await newUpload(userId));
    await expect(other.storeSecret(pending)).rejects.toMatchObject({
      code: "CONFLICT",
    });
    expect((await upload(userId, pending.secretId)).status).toBe(409);
    await expect(secretBlobExists(pending.blobRef)).resolves.toBe(true);
    await expect(
      (await caller(owner)).storeSecret(pending)
    ).resolves.toMatchObject({
      secret: { id: pending.secretId },
    });
  });

  it("never overwrites the blob of a stored secret", async () => {
    const own = await storeSecretRecord(userId);
    const someoneElses = await storeSecretRecord(await createTestUser());

    for (const secretId of [own, someoneElses]) {
      expect((await upload(userId, secretId)).status).toBe(409);
    }
  });
});
