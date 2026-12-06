import type { Session } from "@/lib/auth/auth-config";

import { eq, sql } from "drizzle-orm";
import { expect, it, vi } from "vitest";

import { db } from "@/lib/db/connection";
import {
  createVerification,
  getAccountIdentity,
  getIdentityVerificationSessionById,
  reconcileIdentityBundle,
  upsertIdentityBundle,
} from "@/lib/db/queries/identity";
import { identityValidityEvents } from "@/lib/db/schema/identity";
import { recordProofVerification } from "@/lib/privacy/zk/verification-evidence";
import { passportChipRouter } from "@/lib/trpc/routers/passport-chip";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

const { signAttestationClaim, verifyZkPassportProofs } = vi.hoisted(() => ({
  signAttestationClaim: vi.fn(),
  verifyZkPassportProofs: vi.fn(),
}));
vi.mock("@/lib/privacy/zk/zkpassport-verifier", () => ({
  verifyZkPassportProofs,
}));
vi.mock("@/lib/privacy/zk/attestation-claims", () => ({
  signAttestationClaim,
}));
vi.mock("@/lib/privacy/fhe/encryption", () => ({
  scheduleFheEncryption: vi.fn(),
}));

it("returns a conflict for a second NFC renewal while the first holds the SQLite write lock", async () => {
  await resetDatabase();
  expect(await db.get(sql`PRAGMA journal_mode`)).toEqual({
    journal_mode: "wal",
  });
  const userId = await createTestUser();
  const chipNullifier = "test-nfc-contention-nullifier";
  const originalId = crypto.randomUUID();
  await upsertIdentityBundle({ userId, fheKeyId: "test-key" });
  await createVerification({
    id: originalId,
    userId,
    chipNullifier,
    method: "nfc_chip",
    status: "verified",
    verifiedAt: "2000-01-01T00:00:00.000Z",
  });
  await reconcileIdentityBundle(userId);

  const caller = passportChipRouter.createCaller({
    req: new Request("http://localhost/api/trpc"),
    session: {
      user: { id: userId },
      session: { id: "test-session" },
    } as Session,
    requestId: "test-request",
    flowId: null,
    flowIdSource: "none",
  });
  const session = await caller.createSession();
  const evidence = recordProofVerification(
    { library: "@aztec-foundation/bb.js", version: "6.0.0" },
    []
  );
  verifyZkPassportProofs.mockResolvedValue({
    verified: true,
    chipNullifier,
    evidence,
  });

  const writeStarted = Promise.withResolvers<void>();
  const releaseWrite = Promise.withResolvers<void>();
  signAttestationClaim.mockImplementationOnce(async () => {
    writeStarted.resolve();
    await releaseWrite.promise;
    return "test-signature";
  });
  const input = {
    verificationSessionId: session.verificationSessionId,
    requestId: "first-request",
    proofs: [{ proof: "test-proof" }],
    result: { bind: { custom_data: session.proofBinding } },
  };
  const winner = caller.submitResult(input);
  try {
    await Promise.race([writeStarted.promise, winner]);
    await expect(
      caller.submitResult({ ...input, requestId: "second-request" })
    ).rejects.toMatchObject({
      code: "CONFLICT",
    });
  } finally {
    releaseWrite.resolve();
    await winner;
  }

  const { verificationId } = await winner;
  expect(verificationId).not.toBe(originalId);
  expect((await getAccountIdentity(userId)).effectiveVerification?.id).toBe(
    verificationId
  );
  expect(
    await getIdentityVerificationSessionById(session.verificationSessionId)
  ).toMatchObject({
    requestId: input.requestId,
    verificationId,
    verificationEvidence: evidence,
  });
  const events = await db
    .select()
    .from(identityValidityEvents)
    .where(eq(identityValidityEvents.userId, userId));
  expect(events).toHaveLength(1);
  expect(events[0]).toMatchObject({ verificationId, eventKind: "superseded" });
}, 15_000);
