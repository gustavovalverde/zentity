import type { Session } from "@/lib/auth/auth-config";

import { eq, sql } from "drizzle-orm";
import { after } from "next/server";
import { beforeEach, expect, it, vi } from "vitest";

import { getAccountAssurance } from "@/lib/assurance/posture";
import { db } from "@/lib/db/connection";
import {
  createVerification,
  getAccountIdentity,
  getIdentityBundleByUserId,
  getIdentityVerificationSessionById,
  reconcileIdentityBundle,
  upsertIdentityBundle,
} from "@/lib/db/queries/identity";
import {
  getEncryptedAttributeTypesByUserId,
  upsertEncryptedAttribute,
} from "@/lib/db/queries/privacy";
import { accounts } from "@/lib/db/schema/auth";
import { identityValidityEvents } from "@/lib/db/schema/identity";
import { encryptBatchFhe } from "@/lib/privacy/fhe/backend";
import { scheduleFheEncryption } from "@/lib/privacy/fhe/encryption";
import { receiveSecretBlob } from "@/lib/privacy/secrets/uploads.server";
import {
  signWrapperChange,
  vaultSigningPublicKey,
} from "@/lib/privacy/secrets/wrapper-proof";
import { signAttestationClaim } from "@/lib/privacy/zk/attestation-claims";
import { recordProofVerification } from "@/lib/privacy/zk/verification-evidence";
import { verifyZkPassportProofs } from "@/lib/privacy/zk/zkpassport-verifier";
import {
  createTestSession,
  createTestUser,
  resetDatabase,
} from "@/test-utils/db-test-utils";

import { passportChipRouter } from "../passport-chip";
import { secretsRouter } from "../secrets";

vi.mock("@/lib/privacy/zk/attestation-claims", () => ({
  signAttestationClaim: vi.fn(),
}));
vi.mock("next/server", { spy: true });
vi.mock("@/lib/privacy/fhe/backend", { spy: true });
vi.mock("@/lib/privacy/zk/zkpassport-verifier", () => ({
  verifyZkPassportProofs: vi.fn(),
}));

const ciphertext = new Uint8Array([5, 6]);
const keyId = "current-key";
const attributes = [
  ["dob_days", "dobDays"],
  ["liveness_score", "livenessScore"],
  ["compliance_level", "complianceLevel"],
] as const;

async function createFixture() {
  const userId = await createTestUser();
  const { sessionId } = await createTestSession(userId);
  const ctx = {
    req: new Request("http://localhost/api/trpc"),
    session: {
      user: { id: userId },
      session: { id: sessionId },
    } as Session,
    authenticatedWith: "session_cookie",
    flowId: null,
    flowIdSource: "none",
    requestId: "passport-chip-test",
  } as const;
  const caller = passportChipRouter.createCaller(ctx);
  const secrets = secretsRouter.createCaller(ctx);
  const jobs: (() => unknown)[] = [];
  vi.mocked(after).mockImplementation((task) => {
    if (typeof task === "function") {
      jobs.push(task);
    }
  });
  const chipNullifier = crypto.randomUUID();
  vi.mocked(verifyZkPassportProofs).mockResolvedValue({
    verified: true,
    chipNullifier,
    chipNullifierType: undefined,
    queryResultErrors: undefined,
    verificationTimeMs: 1,
    evidence: recordProofVerification(
      { library: "@aztec-foundation/bb.js", version: "6.0.0" },
      []
    ),
  });
  await upsertIdentityBundle({ userId, fheKeyId: keyId });

  async function submit() {
    const { verificationSessionId, proofBinding } =
      await caller.createSession();
    return caller.submitResult({
      verificationSessionId,
      requestId: crypto.randomUUID(),
      proofs: [],
      result: {
        bind: { custom_data: proofBinding },
        birthdate: { disclose: { result: "1990-05-15" } },
        nationality: { disclose: { result: "USA" } },
      },
    });
  }

  async function storeProfile() {
    const store = async (
      binding:
        | {
            secretType: "fhe_keys";
            credentialId: "opaque";
            kekSource: "opaque";
          }
        | {
            secretType: "profile";
            credentialId: "vault";
            kekSource: "vault";
            vaultRootId: string;
          }
    ) => {
      const secretId = crypto.randomUUID();
      const upload = await receiveSecretBlob({
        userId,
        secretId,
        body: new Blob([ciphertext]).stream(),
      });
      if (!upload) {
        throw new Error("Vault upload failed");
      }
      const input = {
        ...upload,
        ...binding,
        secretId,
        credentialBindingCommitment:
          binding.secretType === "fhe_keys" ? "0x01" : undefined,
        bundleFingerprint:
          binding.secretType === "fhe_keys" ? "a".repeat(64) : undefined,
        wrappedDek: JSON.stringify({
          alg: "A256GCM",
          iv: "aa",
          ciphertext: "bb",
        }),
      };
      if (binding.secretType === "fhe_keys") {
        const registrationRecord = "passport-chip-test-record";
        const registrationVersion = crypto.randomUUID();
        const now = new Date();
        await db
          .insert(accounts)
          .values({
            id: crypto.randomUUID(),
            accountId: userId,
            userId,
            providerId: "opaque",
            registrationRecord,
            registrationVersion,
            createdAt: now,
            updatedAt: now,
          })
          .run();
        const seed = "ab".repeat(32);
        const write = {
          ...input,
          vaultSigningPublicKey: await vaultSigningPublicKey(seed),
        };
        await secrets.storeSecret({
          ...write,
          proof: await signWrapperChange(
            seed,
            { ...write, userId },
            {
              expectedVersion: 0,
              credentialVersion: registrationVersion,
            }
          ),
        });
      } else {
        await secrets.storeSecret({
          ...input,
          proof: await signWrapperChange(
            "ab".repeat(32),
            { ...input, userId, rootId: binding.vaultRootId },
            {
              expectedVersion: 0,
              credentialVersion: binding.vaultRootId,
            }
          ),
        });
      }
      return secretId;
    };
    const vaultRootId = await store({
      secretType: "fhe_keys",
      credentialId: "opaque",
      kekSource: "opaque",
    });
    await store({
      secretType: "profile",
      credentialId: "vault",
      kekSource: "vault",
      vaultRootId,
    });
  }

  async function runJob() {
    if (jobs.length !== 1) {
      throw new Error(`Expected one FHE job, found ${jobs.length}`);
    }
    await jobs.shift()?.();
  }

  return { caller, userId, submit, storeProfile, jobs, runJob };
}

function takeEncryptionRequests() {
  const mock = vi.mocked(encryptBatchFhe);
  const requests = mock.mock.calls.map(([payload]) => ({
    keyId: payload.keyId,
    fields: attributes
      .map(([, field]) => field)
      .filter((field) => payload[field] !== undefined),
  }));
  mock.mockClear();
  return requests;
}

beforeEach(async () => {
  await resetDatabase();
  vi.mocked(signAttestationClaim).mockResolvedValue("test-signature");
  vi.mocked(after).mockImplementation(() => undefined);
  vi.mocked(encryptBatchFhe).mockResolvedValue({
    dobDaysCiphertext: ciphertext,
    livenessScoreCiphertext: ciphertext,
    complianceLevelCiphertext: ciphertext,
  });
});

it("recovers NFC encryption after OCR already encrypted DOB and liveness", async () => {
  const { caller, userId, submit, storeProfile, runJob } =
    await createFixture();
  await createVerification({
    id: crypto.randomUUID(),
    userId,
    method: "ocr",
    status: "verified",
    verifiedAt: new Date().toISOString(),
    livenessScore: 0.97,
  });
  await reconcileIdentityBundle(userId);
  scheduleFheEncryption({
    userId,
    dobDays: 33_000,
    reason: "document_processed",
  });
  await runJob();
  expect(takeEncryptionRequests()).toEqual([
    { keyId, fields: ["dobDays", "livenessScore"] },
  ]);

  vi.mocked(encryptBatchFhe).mockRejectedValueOnce(
    new Error("temporary FHE outage")
  );
  const initial = await submit();
  await storeProfile();
  await runJob();
  expect(takeEncryptionRequests()).toEqual([
    { keyId, fields: ["complianceLevel"] },
  ]);
  await expect(caller.status()).resolves.toEqual({
    fheComplete: false,
    fheError: "fhe_service_unavailable",
    profileSecretStored: true,
  });
  await expect(getAccountAssurance(userId)).resolves.toMatchObject({ tier: 1 });

  await expect(submit()).resolves.toMatchObject({
    verificationId: initial.verificationId,
  });
  await expect(caller.status()).resolves.toMatchObject({
    fheComplete: false,
    fheError: null,
  });
  await runJob();
  expect(takeEncryptionRequests()).toEqual([
    { keyId, fields: ["complianceLevel"] },
  ]);
  await expect(caller.status()).resolves.toEqual({
    fheComplete: true,
    fheError: null,
    profileSecretStored: true,
  });
  await expect(getIdentityBundleByUserId(userId)).resolves.toMatchObject({
    fheStatus: "complete",
  });
  await expect(getAccountAssurance(userId)).resolves.toMatchObject({ tier: 3 });
});

it.each([
  { present: [] },
  { present: ["dob_days"] },
  { present: ["liveness_score"] },
  { present: ["dob_days", "liveness_score"] },
  { present: ["compliance_level"] },
  { present: ["dob_days", "compliance_level"] },
  { present: ["liveness_score", "compliance_level"] },
  { present: ["dob_days", "liveness_score", "compliance_level"] },
])(
  "finalizes an NFC retry with a saved profile and current ciphertexts $present",
  async ({ present }) => {
    const { caller, userId, submit, storeProfile, runJob, jobs } =
      await createFixture();
    await upsertIdentityBundle({ userId, fheKeyId: "old-key" });
    const { verificationId } = await submit();
    await runJob();
    vi.mocked(encryptBatchFhe).mockClear();
    await upsertIdentityBundle({ userId, fheKeyId: keyId });
    await storeProfile();

    for (const attributeType of present) {
      await upsertEncryptedAttribute({
        id: crypto.randomUUID(),
        userId,
        keyId,
        attributeType,
        ciphertext: Buffer.from(ciphertext),
        source: "web2_tfhe",
      });
    }

    const complete = present.length === attributes.length;
    await expect(caller.status()).resolves.toEqual({
      fheComplete: complete,
      fheError: null,
      profileSecretStored: true,
    });

    vi.mocked(verifyZkPassportProofs).mockResolvedValueOnce({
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
    await expect(submit()).rejects.toMatchObject({ code: "CONFLICT" });
    expect(jobs).toHaveLength(0);

    if (complete) {
      await expect(submit()).rejects.toMatchObject({ code: "CONFLICT" });
      expect(jobs).toHaveLength(0);
    } else {
      const results = await Promise.all([submit(), submit()]);
      expect(results.map((result) => result.verificationId)).toEqual([
        verificationId,
        verificationId,
      ]);
      await runJob();
      const fields = attributes
        .filter(([type]) => !present.includes(type))
        .map(([, field]) => field);
      expect(takeEncryptionRequests()).toEqual([{ keyId, fields }]);
    }

    await expect(
      getEncryptedAttributeTypesByUserId(userId, { keyId })
    ).resolves.toEqual(
      expect.arrayContaining(attributes.map(([attributeType]) => attributeType))
    );
    await expect(
      getEncryptedAttributeTypesByUserId(userId, { keyId: "old-key" })
    ).resolves.toEqual([]);
    await expect(caller.status()).resolves.toMatchObject({
      fheComplete: true,
      fheError: null,
    });
    await expect(getAccountAssurance(userId)).resolves.toMatchObject({
      tier: 3,
    });
  }
);

it("accepts one renewal when two submissions use the same NFC session", async () => {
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
  vi.mocked(verifyZkPassportProofs).mockResolvedValue({
    verified: true,
    chipNullifier,
    evidence,
    chipNullifierType: undefined,
    queryResultErrors: undefined,
    verificationTimeMs: 1,
  });

  const writeStarted = Promise.withResolvers<void>();
  const releaseWrite = Promise.withResolvers<void>();
  vi.mocked(signAttestationClaim).mockImplementationOnce(async () => {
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
  let duplicate: ReturnType<typeof caller.submitResult>;
  try {
    await Promise.race([writeStarted.promise, winner]);
    duplicate = caller.submitResult({ ...input, requestId: "second-request" });
  } finally {
    releaseWrite.resolve();
  }
  await expect(duplicate).rejects.toMatchObject({ code: "CONFLICT" });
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
