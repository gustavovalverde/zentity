import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  createSessionAuthenticationContext,
  replaceSessionAuthenticationContext,
} from "@/lib/auth/auth-context";
import { db } from "@/lib/db/connection";
import {
  getVaultBindingCommitment,
  recordVaultFheRegistration,
  updateEncryptedSecretMetadata,
} from "@/lib/db/queries/privacy";
import { sessions } from "@/lib/db/schema/auth";
import { encryptedSecrets } from "@/lib/db/schema/privacy";
import { deriveRecoveryKeyVerifier } from "@/lib/privacy/credentials/derivation";
import { poseidon2Hash } from "@/lib/privacy/primitives/barretenberg";
import { sha256Hex } from "@/lib/privacy/primitives/symmetric";
import { receiveSecretBlob } from "@/lib/privacy/secrets/uploads.server";
import {
  deriveVaultKeyCheck,
  signWrapperChange,
  type WrapperChange,
} from "@/lib/privacy/secrets/wrapper-proof";
import {
  deriveBindingSecret,
  prepareBindingProofInputs,
} from "@/lib/privacy/zk/binding-secret";
import {
  HASH_TO_FIELD_INFO,
  hashToFieldHexFromHex,
} from "@/lib/privacy/zk/hash-to-field";
import { AuthMode } from "@/lib/privacy/zk/proof-types";
import { credentialBindingsRouter } from "@/lib/trpc/routers/credential-bindings";
import { identityRouter } from "@/lib/trpc/routers/identity";
import { secretsRouter } from "@/lib/trpc/routers/secrets";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

vi.mock("@/lib/email/transport", () => ({ sendEmail: vi.fn() }));

const APP = "http://localhost:3000";
const WRAPPED_DEK = JSON.stringify({
  alg: "A256GCM",
  iv: "aa",
  ciphertext: "bb",
});
const RECOVERY_KEY = "recovery_key";
const ORIGINAL_KEY = new Uint8Array(32).fill(1);
const REPLACEMENT_KEY = new Uint8Array(32).fill(2);

async function rootProof<T extends WrapperChange>(
  input: T,
  expectedVersion = 0
) {
  const vaultKeyCheck = await deriveVaultKeyCheck(ORIGINAL_KEY, input.secretId);
  return {
    ...input,
    vaultKeyCheck,
    proof: await signWrapperChange(vaultKeyCheck, input, {
      expectedVersion,
      credentialVersion: RECOVERY_KEY,
    }),
  };
}

/** A wallet (Sign-In with Ethereum) session, the only sign-in a wallet-only account has. */
async function walletSession(userId: string, ageMs = 0): Promise<string> {
  const sessionId = crypto.randomUUID();
  const now = new Date(Date.now() - ageMs);
  await db
    .insert(sessions)
    .values({
      id: sessionId,
      token: crypto.randomUUID(),
      userId,
      expiresAt: new Date(Date.now() + 3_600_000),
      createdAt: now,
      updatedAt: now,
    })
    .run();
  await createSessionAuthenticationContext({
    userId,
    loginMethod: "eip712",
    sourceKind: "better_auth",
    sessionId,
  });
  return sessionId;
}

function context(userId: string, sessionId: string) {
  return {
    authContext: null,
    authenticatedWith: "session_cookie" as const,
    flowId: null,
    flowIdSource: "none" as const,
    req: new Request(`${APP}/api/trpc`),
    requestId: "test-request-id",
    session: {
      user: { id: userId, email: `${userId}@example.com` },
      session: { id: sessionId },
    } as unknown as Session,
  };
}

/** The base commitment an identity binding proof made from this vault key carries. */
async function baseCommitment(
  vaultKey: Uint8Array,
  userId: string
): Promise<string> {
  const inputs = prepareBindingProofInputs(
    await deriveBindingSecret({
      authMode: AuthMode.VAULT,
      vaultKey,
      userId,
      documentHash: "0x00",
    })
  );
  const [secret, userIdHash] = await Promise.all([
    hashToFieldHexFromHex(
      inputs.bindingSecretField,
      HASH_TO_FIELD_INFO.IDENTITY_BINDING_SECRET
    ),
    hashToFieldHexFromHex(
      inputs.userIdHashField,
      HASH_TO_FIELD_INFO.IDENTITY_USER_ID_HASH
    ),
  ]);
  const commitment = await poseidon2Hash([BigInt(secret), BigInt(userIdHash)]);
  return `0x${commitment.toString(16)}`;
}

/** Whether `zk` would accept an identity binding proof carrying this commitment. */
async function bindingAccepts(
  userId: string,
  commitment: string
): Promise<boolean> {
  const active = await getVaultBindingCommitment(userId);
  return active !== null && BigInt(active) === BigInt(commitment);
}

/** Enrolls a vault whose root only the recovery key opens. */
async function enrollWithRecoveryKey(
  userId: string,
  sessionId: string,
  commitment: string
): Promise<string> {
  const secretId = crypto.randomUUID();
  const verifier = await deriveRecoveryKeyVerifier(ORIGINAL_KEY, userId);
  const upload = await receiveSecretBlob({
    secretId,
    userId,
    body: new Blob(["encrypted"]).stream(),
  });
  if (!upload) {
    throw new Error("Vault upload failed.");
  }
  await secretsRouter.createCaller(context(userId, sessionId)).storeSecret(
    await rootProof({
      secretId,
      secretType: "fhe_keys",
      ...upload,
      wrappedDek: WRAPPED_DEK,
      credentialId: RECOVERY_KEY,
      kekSource: "recovery_key",
      verifierHash: await sha256Hex(verifier),
      credentialBindingCommitment: commitment,
      bundleFingerprint: "a".repeat(64),
    })
  );
  return secretId;
}

describe("vault root identity binding", () => {
  let userId: string;
  let sessionId: string;
  let commitment: string;
  const vaultKey = crypto.getRandomValues(new Uint8Array(32));

  beforeEach(async () => {
    await resetDatabase();
    userId = await createTestUser();
    sessionId = await walletSession(userId);
    commitment = await baseCommitment(vaultKey, userId);
  });

  it("rejects a stale recovery-key vault write and commits its binding with a fresh retry", async () => {
    const agedSession = await walletSession(userId, 6 * 60 * 1000);
    const caller = secretsRouter.createCaller(context(userId, agedSession));
    const secretId = crypto.randomUUID();
    const upload = await receiveSecretBlob({
      secretId,
      userId,
      body: new Blob(["encrypted"]).stream(),
    });
    if (!upload) {
      throw new Error("Vault upload failed.");
    }
    const input = await rootProof({
      ...upload,
      secretId,
      secretType: "fhe_keys" as const,
      wrappedDek: WRAPPED_DEK,
      credentialId: RECOVERY_KEY,
      kekSource: "recovery_key" as const,
      verifierHash: await sha256Hex(
        await deriveRecoveryKeyVerifier(ORIGINAL_KEY, userId)
      ),
      credentialBindingCommitment: commitment,
      bundleFingerprint: "a".repeat(64),
    });

    await expect(caller.storeSecret(input)).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    await expect(
      caller.getSecretBundle({ secretType: "fhe_keys" })
    ).resolves.toEqual({
      secret: null,
      wrappers: [],
    });
    expect(await bindingAccepts(userId, commitment)).toBe(false);

    await replaceSessionAuthenticationContext({
      userId,
      sessionId: agedSession,
      loginMethod: "eip712",
      sourceKind: "better_auth",
    });

    await expect(caller.storeSecret(input)).resolves.toMatchObject({
      secret: { id: secretId },
      wrapper: { credentialId: RECOVERY_KEY },
    });
    expect(await bindingAccepts(userId, commitment)).toBe(true);
  });

  it("rejects attempts to replace the saved commitment through credential registration", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const other = await baseCommitment(
      crypto.getRandomValues(new Uint8Array(32)),
      userId
    );
    const verifier = await deriveRecoveryKeyVerifier(ORIGINAL_KEY, userId);
    const caller = credentialBindingsRouter.createCaller(
      context(userId, sessionId)
    );
    const register = Reflect.get(caller, "register") as (
      input: unknown
    ) => Promise<unknown>;
    await expect(
      register({
        secretId,
        credentialId: RECOVERY_KEY,
        credentialKind: "recovery_key",
        credentialBindingCommitment: other,
        recoveryKeyVerifier: Buffer.from(verifier).toString("base64url"),
      })
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    expect(await bindingAccepts(userId, commitment)).toBe(true);
    expect(await bindingAccepts(userId, other)).toBe(false);
  });

  it("refuses a recovery wrapper mutation attempted without a vault key", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const caller = secretsRouter.createCaller(context(userId, sessionId));
    await expect(
      caller.addWrapper({
        secretId,
        credentialId: RECOVERY_KEY,
        kekSource: "recovery_key",
        wrappedDek: WRAPPED_DEK,
        verifierHash: "e".repeat(64),
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  it("refuses an older prepared rotation after the current vault has changed", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const caller = secretsRouter.createCaller(context(userId, sessionId));
    const earlier = {
      secretId,
      credentialId: RECOVERY_KEY,
      kekSource: "recovery_key" as const,
      wrappedDek: WRAPPED_DEK,
      verifierHash: "e".repeat(64),
    };
    await caller.addWrapper(
      await rootProof({ ...earlier, verifierHash: "f".repeat(64) })
    );
    await expect(
      caller.addWrapper(await rootProof(earlier))
    ).rejects.toMatchObject({ code: "CONFLICT" });
  });

  it("preserves the root binding when the recovery key is replaced", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const verifier = await deriveRecoveryKeyVerifier(REPLACEMENT_KEY, userId);
    const caller = secretsRouter.createCaller(context(userId, sessionId));
    await caller.addWrapper(
      await rootProof({
        secretId,
        credentialId: RECOVERY_KEY,
        wrappedDek: WRAPPED_DEK,
        kekSource: "recovery_key",
        verifierHash: await sha256Hex(verifier),
      })
    );
    const updated = await caller.getSecretBundle({ secretType: "fhe_keys" });
    expect(updated.secret?.bindingCommitment).toBe(commitment);
    expect(await bindingAccepts(userId, commitment)).toBe(true);
  });

  it("preserves the winning vault and binding when another enrollment tries to create a root", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);

    const otherSession = await walletSession(userId);
    await expect(
      enrollWithRecoveryKey(userId, otherSession, commitment)
    ).rejects.toMatchObject({
      code: "CONFLICT",
    });

    await expect(
      secretsRouter
        .createCaller(context(userId, otherSession))
        .getSecretBundle({
          secretType: "fhe_keys",
        })
    ).resolves.toMatchObject({
      secret: { id: secretId },
      wrappers: [{ credentialId: RECOVERY_KEY }],
    });
    expect(await bindingAccepts(userId, commitment)).toBe(true);
  });

  it("requires a binding on the saved vault before completing FHE enrollment", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const secrets = secretsRouter.createCaller(context(userId, sessionId));
    const { secret } = await secrets.getSecretBundle({
      secretType: "fhe_keys",
    });
    const keyId = secret?.fheRegistrationId;
    if (!keyId) {
      throw new Error("Missing FHE registration ID.");
    }
    await recordVaultFheRegistration({ userId, secretId, keyId });
    await db
      .update(encryptedSecrets)
      .set({ bindingCommitment: null })
      .where(eq(encryptedSecrets.id, secretId))
      .run();
    const caller = identityRouter.createCaller(context(userId, sessionId));
    const input = {
      secretId,
      fheKeyId: keyId,
      fheStatus: "complete" as const,
    };
    await expect(caller.setFheStatus(input)).rejects.toMatchObject({
      code: "CONFLICT",
    });

    await expect(
      caller.setFheStatus({ ...input, fheStatus: "pending" })
    ).rejects.toMatchObject({
      code: "CONFLICT",
    });

    await db
      .update(encryptedSecrets)
      .set({ bindingCommitment: commitment })
      .where(eq(encryptedSecrets.id, secretId))
      .run();
    await expect(
      caller.setFheStatus({ ...input, secretId: "previous-root" })
    ).rejects.toMatchObject({
      code: "CONFLICT",
    });
    await expect(caller.setFheStatus(input)).resolves.toEqual({
      success: true,
    });
  });

  it("reserves the public key fingerprint at the vault write", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const caller = secretsRouter.createCaller(context(userId, sessionId));
    await expect(
      caller.updateSecretMetadata({
        secretType: "fhe_keys",
        secretId,
        metadata: { bundleFingerprint: "b".repeat(64) },
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  it("requires a server-recorded FHE key registration even with a legacy metadata ID", async () => {
    const secretId = await enrollWithRecoveryKey(userId, sessionId, commitment);
    const ctx = context(userId, sessionId);
    const secrets = secretsRouter.createCaller(ctx);
    const bindings = credentialBindingsRouter.createCaller(ctx);
    const identity = identityRouter.createCaller(ctx);
    const keyId = "legacy-key";

    await expect(
      secrets.updateSecretMetadata({
        secretId,
        secretType: "fhe_keys",
        metadata: { keyId },
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });

    await updateEncryptedSecretMetadata({
      userId,
      secretId,
      secretType: "fhe_keys",
      metadata: { keyId },
    });
    await expect(bindings.enrollmentStatus()).resolves.toMatchObject({
      keyId: null,
    });
    const input = { secretId, fheKeyId: keyId, fheStatus: "complete" as const };
    await expect(identity.setFheStatus(input)).rejects.toMatchObject({
      code: "CONFLICT",
    });

    const { secret } = await secrets.getSecretBundle({
      secretType: "fhe_keys",
    });
    const registrationId = secret?.fheRegistrationId;
    if (!registrationId) {
      throw new Error("Missing FHE registration ID.");
    }
    await expect(
      recordVaultFheRegistration({ userId, secretId, keyId: "different-key" })
    ).resolves.toBeNull();
    await expect(
      recordVaultFheRegistration({ userId, secretId, keyId: registrationId })
    ).resolves.toBe(registrationId);
    await expect(
      identity.setFheStatus({ ...input, fheKeyId: registrationId })
    ).resolves.toEqual({ success: true });
  });
});
