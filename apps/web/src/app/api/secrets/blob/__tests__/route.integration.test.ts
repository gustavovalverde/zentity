import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { db } from "@/lib/db/connection";
import { deleteExpiredAnonymousUsers } from "@/lib/db/queries/auth";
import { users } from "@/lib/db/schema/auth";
import {
  encryptedSecrets,
  pendingSecretUploads,
} from "@/lib/db/schema/privacy";
import {
  computeSecretBlobRef,
  secretBlobExists,
} from "@/lib/privacy/secrets/storage.server";
import { sweepUnclaimedSecretUploads } from "@/lib/privacy/secrets/uploads.server";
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

const APP = "http://localhost:3000";
const CIPHERTEXT = new Uint8Array([1, 2, 3]);

function upload(userId: string, secretId: string) {
  return POST(
    new Request(`${APP}/api/secrets/blob`, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Secret-Id": secretId,
        "X-Secret-Type": "fhe_keys",
        "X-Test-User": userId,
      },
      body: CIPHERTEXT,
    })
  );
}

async function newUpload(userId: string) {
  const secretId = crypto.randomUUID();
  const response = await upload(userId, secretId);
  if (response.status !== 201) {
    throw new Error(`Upload failed with HTTP ${response.status}.`);
  }
  const blob: { blobRef: string; blobHash: string; blobSize: number } =
    await response.json();

  return {
    ...blob,
    secretId,
    secretType: "fhe_keys" as const,
    credentialId: "opaque",
    kekSource: "opaque" as const,
    wrappedDek: JSON.stringify({ alg: "A256GCM", iv: "aa", ciphertext: "bb" }),
  };
}

async function caller(userId: string) {
  return secretsRouter.createCaller({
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
  });
}

async function storeLegacySecret(userId: string): Promise<string> {
  const id = crypto.randomUUID();
  await db.insert(encryptedSecrets).values({
    id,
    userId,
    secretType: "fhe_keys",
    encryptedBlob: "",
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

    await first.resetVault();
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

    await owner.resetVault();

    const remaining = await db.select().from(pendingSecretUploads).all();
    expect(remaining.map(({ secretId }) => secretId)).toEqual([other.secretId]);
    await expect(secretBlobExists(pending.blobRef)).resolves.toBe(false);
    await expect(secretBlobExists(other.blobRef)).resolves.toBe(true);
    await expect(owner.storeSecret(pending)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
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

    await expect(deleteExpiredAnonymousUsers(60_000)).resolves.toBe(1);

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
    const own = await storeLegacySecret(userId);
    const someoneElses = await storeLegacySecret(await createTestUser());

    for (const secretId of [own, someoneElses]) {
      expect((await upload(userId, secretId)).status).toBe(409);
    }
  });
});
