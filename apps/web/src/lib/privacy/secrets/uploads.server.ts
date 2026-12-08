import "server-only";

import type { FileHandle } from "node:fs/promises";

import { randomUUID } from "node:crypto";

import { and, eq, lt, lte, or } from "drizzle-orm";

import { db } from "@/lib/db/connection";
import { users } from "@/lib/db/schema/auth";
import {
  encryptedSecrets,
  pendingSecretUploads,
  retiredSecretBlobs,
} from "@/lib/db/schema/privacy";
import { logError } from "@/lib/logging/error-logger";

import {
  computeSecretBlobRef,
  deleteSecretBlob,
  openSecretBlobForWrite,
  secretBlobExists,
  writeSecretBlob,
} from "./storage.server";

const UPLOAD_GRACE_MS = 60 * 60 * 1000;
const SWEEP_BATCH_SIZE = 32;

type Transaction = Parameters<Parameters<typeof db.transaction>[0]>[0];
type UploadOwner = Pick<
  typeof pendingSecretUploads.$inferSelect,
  "secretId" | "userId"
>;

// The local libSQL driver waits synchronously for its write lock. Queue
// vault writes in-process so competing requests do not block its holder.
const BLOB_TRANSACTION_QUEUE = Symbol.for("zentity.secrets.blobTransaction");

export function runSecretBlobTransaction<T>(
  operation: (tx: Transaction) => Promise<T>,
  afterCommit?: () => Promise<void>
): Promise<T> {
  const scope = globalThis as Record<symbol, Promise<void> | undefined>;
  const previous = scope[BLOB_TRANSACTION_QUEUE] ?? Promise.resolve();
  const result = previous.then(async () => {
    const value = await db.transaction(operation);
    await afterCommit?.();
    return value;
  });
  scope[BLOB_TRANSACTION_QUEUE] = result.then(
    () => undefined,
    () => undefined
  );
  return result;
}

async function isBlobReferenced(tx: Transaction, secretId: string) {
  return Boolean(
    await tx
      .select({ id: encryptedSecrets.id })
      .from(encryptedSecrets)
      .where(
        or(
          eq(encryptedSecrets.id, secretId),
          eq(encryptedSecrets.blobRef, computeSecretBlobRef(secretId))
        )
      )
      .limit(1)
      .get()
  );
}

export async function receiveSecretBlob({
  secretId,
  userId,
  body,
}: UploadOwner & { body: ReadableStream<Uint8Array> }) {
  const uploadId = randomUUID();
  const reserved = await runSecretBlobTransaction(async (tx) => {
    const [owner, retired] = await Promise.all([
      tx.select({ id: users.id }).from(users).where(eq(users.id, userId)).get(),
      tx
        .select({ id: retiredSecretBlobs.secretId })
        .from(retiredSecretBlobs)
        .where(eq(retiredSecretBlobs.secretId, secretId))
        .get(),
    ]);
    if (!owner || retired || (await isBlobReferenced(tx, secretId))) {
      return undefined;
    }
    return tx
      .insert(pendingSecretUploads)
      .values({ secretId, userId, uploadId, uploadedAt: Date.now() })
      .onConflictDoNothing()
      .returning({ secretId: pendingSecretUploads.secretId })
      .get();
  });
  if (!reserved) {
    return null;
  }

  const blobRef = computeSecretBlobRef(secretId);
  const reservation = and(
    eq(pendingSecretUploads.secretId, secretId),
    eq(pendingSecretUploads.uploadId, uploadId)
  );
  let file: FileHandle | undefined;
  try {
    // Open under the write lock so a swept upload cannot recreate its file.
    // Stream outside the transaction. Only a completed upload can be claimed.
    await runSecretBlobTransaction(async (tx) => {
      const current = await tx
        .select({ secretId: pendingSecretUploads.secretId })
        .from(pendingSecretUploads)
        .where(reservation)
        .get();
      if (current) {
        file = await openSecretBlobForWrite(blobRef);
      }
    });
    if (!file) {
      return null;
    }
    const metadata = await writeSecretBlob(file, body);
    const ready = await runSecretBlobTransaction((tx) =>
      tx
        .update(pendingSecretUploads)
        .set({ ...metadata, uploadedAt: Date.now() })
        .where(reservation)
        .returning({ secretId: pendingSecretUploads.secretId })
        .get()
    );
    return ready ? { blobRef, ...metadata } : null;
  } catch (error) {
    await runSecretBlobTransaction((tx) =>
      discardPendingSecretUpload(tx, { secretId, userId, uploadId })
    )
      .then(() => deleteRetiredSecretBlob(secretId))
      .catch((cleanupError) =>
        logError(cleanupError, { path: "secrets.upload.cleanup" })
      );
    throw error;
  } finally {
    await file?.close();
  }
}

export async function claimSecretUpload(
  tx: Transaction,
  upload: UploadOwner & { blobHash: string; blobSize: number }
): Promise<boolean> {
  const pending = await tx
    .delete(pendingSecretUploads)
    .where(
      and(
        eq(pendingSecretUploads.secretId, upload.secretId),
        eq(pendingSecretUploads.userId, upload.userId),
        eq(pendingSecretUploads.blobHash, upload.blobHash),
        eq(pendingSecretUploads.blobSize, upload.blobSize)
      )
    )
    .returning({ secretId: pendingSecretUploads.secretId })
    .get();
  // An interrupted sweep can unlink the file before its transaction commits.
  return Boolean(
    pending && (await secretBlobExists(computeSecretBlobRef(upload.secretId)))
  );
}

export async function discardPendingSecretUpload(
  tx: Transaction,
  upload: UploadOwner & { uploadId?: string; uploadedBefore?: number }
): Promise<void> {
  const pending = await tx
    .delete(pendingSecretUploads)
    .where(
      and(
        eq(pendingSecretUploads.secretId, upload.secretId),
        eq(pendingSecretUploads.userId, upload.userId),
        upload.uploadId
          ? eq(pendingSecretUploads.uploadId, upload.uploadId)
          : undefined,
        upload.uploadedBefore === undefined
          ? undefined
          : lt(pendingSecretUploads.uploadedAt, upload.uploadedBefore)
      )
    )
    .returning({ secretId: pendingSecretUploads.secretId })
    .get();
  if (pending) {
    await tx
      .insert(retiredSecretBlobs)
      .values(pending)
      .onConflictDoNothing()
      .run();
  }
}

export function nextCleanupAttempt(attempts: number) {
  return (
    Date.now() + Math.min(60 * 60 * 1000, 60_000 * 2 ** Math.min(attempts, 6))
  );
}

export async function deleteRetiredSecretBlob(secretId: string): Promise<void> {
  try {
    await runSecretBlobTransaction(async (tx) => {
      const job = await tx
        .select()
        .from(retiredSecretBlobs)
        .where(
          and(
            eq(retiredSecretBlobs.secretId, secretId),
            lte(retiredSecretBlobs.nextAttemptAt, Date.now())
          )
        )
        .get();
      if (!job) {
        return;
      }
      if (!(await isBlobReferenced(tx, secretId))) {
        try {
          await deleteSecretBlob(computeSecretBlobRef(secretId));
        } catch (error) {
          await tx
            .update(retiredSecretBlobs)
            .set({
              attempts: job.attempts + 1,
              nextAttemptAt: nextCleanupAttempt(job.attempts),
            })
            .where(eq(retiredSecretBlobs.secretId, secretId))
            .run();
          logError(error, { path: "secrets.upload.unlink" });
          return;
        }
      }
      await tx
        .delete(retiredSecretBlobs)
        .where(eq(retiredSecretBlobs.secretId, secretId))
        .run();
    });
  } catch (error) {
    logError(error, { path: "secrets.retired.unlink" });
  }
}

export async function sweepUnclaimedSecretUploads(): Promise<void> {
  const uploadedBefore = Date.now() - UPLOAD_GRACE_MS;
  const uploads = await db
    .select({
      secretId: pendingSecretUploads.secretId,
      userId: pendingSecretUploads.userId,
      uploadId: pendingSecretUploads.uploadId,
    })
    .from(pendingSecretUploads)
    .where(lt(pendingSecretUploads.uploadedAt, uploadedBefore))
    .orderBy(pendingSecretUploads.uploadedAt)
    .limit(SWEEP_BATCH_SIZE)
    .all();
  await runSecretBlobTransaction(async (tx) => {
    for (const upload of uploads) {
      await discardPendingSecretUpload(tx, { ...upload, uploadedBefore });
    }
  });
  const jobs = await db
    .select({ secretId: retiredSecretBlobs.secretId })
    .from(retiredSecretBlobs)
    .where(lte(retiredSecretBlobs.nextAttemptAt, Date.now()))
    .orderBy(retiredSecretBlobs.nextAttemptAt)
    .limit(SWEEP_BATCH_SIZE)
    .all();
  for (const { secretId } of jobs) {
    await deleteRetiredSecretBlob(secretId);
  }
}
