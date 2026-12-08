import type { LoginMethod } from "@zentity/sdk/protocol";
import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import { after } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  getAccountAssurance,
  getSecurityPosture,
  getSecurityPostureForSession,
  getUnauthenticatedSecurityPosture,
} from "@/lib/assurance/posture";
import { createAuthenticationContext } from "@/lib/auth/auth-context";
import { POLICY_VERSION } from "@/lib/blockchain/attestation/policy";
import { db } from "@/lib/db/connection";
import {
  createVerification,
  reconcileIdentityBundle,
  upsertIdentityBundle,
} from "@/lib/db/queries/identity";
import {
  createProofSession,
  getEncryptedAttributeTypesByUserId,
  insertProofArtifact,
  insertSignedClaim,
  upsertEncryptedAttribute,
} from "@/lib/db/queries/privacy";
import { passkeys, sessions } from "@/lib/db/schema/auth";
import { blockchainAttestations } from "@/lib/db/schema/identity";
import { materializeVerificationChecks } from "@/lib/identity/verification/materialize";
import { encryptBatchFhe } from "@/lib/privacy/fhe/backend";
import { scheduleFheEncryption } from "@/lib/privacy/fhe/encryption";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

vi.mock("@/lib/privacy/fhe/backend", { spy: true });
vi.mock("next/server", { spy: true });

async function createVerifiedDocument(docId: string, userId: string) {
  await createVerification({
    id: docId,
    userId,
    method: "ocr",
    documentHash: crypto.randomBytes(32).toString("hex"),
    nameCommitment: crypto.randomBytes(32).toString("hex"),
    status: "verified",
    verifiedAt: new Date().toISOString(),
    confidenceScore: 0.95,
    livenessScore: 0.98,
  });
  await reconcileIdentityBundle(userId);
}

async function createBundleWithKeys(userId: string) {
  const fheKeyId = crypto.randomUUID();
  await upsertIdentityBundle({
    userId,
    fheKeyId,
    fheStatus: "complete",
  });
  return fheKeyId;
}

async function setupProofSession(
  userId: string,
  verificationId: string,
  policyVersion = POLICY_VERSION
) {
  const sessionId = crypto.randomUUID();
  const now = Date.now();
  await createProofSession({
    id: sessionId,
    userId,
    verificationId,
    msgSender: userId,
    audience: "http://localhost:3000",
    policyVersion,
    createdAt: now,
    expiresAt: now + 60_000,
  });
  return sessionId;
}

async function createPasskeyCredential(userId: string) {
  await db
    .insert(passkeys)
    .values({
      id: crypto.randomUUID(),
      name: "Test passkey",
      publicKey: "test-public-key",
      userId,
      credentialID: crypto.randomUUID(),
      counter: 0,
      deviceType: "singleDevice",
      backedUp: true,
      transports: JSON.stringify(["internal"]),
    })
    .run();
}

async function createSessionWithAuthContext(
  userId: string,
  loginMethod: LoginMethod
): Promise<Session> {
  const now = new Date();
  const sessionId = crypto.randomUUID();
  const token = crypto.randomBytes(32).toString("hex");
  const auth = await createAuthenticationContext({
    userId,
    loginMethod,
    authenticatedAt: now,
    sourceKind: "better_auth",
    sourceSessionId: sessionId,
    referenceType: "session",
    referenceId: sessionId,
  });

  await db
    .insert(sessions)
    .values({
      id: sessionId,
      userId,
      token,
      authContextId: auth.id,
      expiresAt: new Date(Date.now() + 86_400_000),
      createdAt: now,
      updatedAt: now,
    })
    .run();

  return {
    user: {
      id: userId,
    },
    session: {
      id: sessionId,
      authContextId: auth.id,
      userId,
      expiresAt: new Date(Date.now() + 86_400_000),
      createdAt: now,
      updatedAt: now,
      token,
    },
  } as unknown as Session;
}

async function seedFullyVerifiedIdentity(userId: string) {
  const keyId = await createBundleWithKeys(userId);

  const docId = crypto.randomUUID();
  await createVerifiedDocument(docId, userId);

  for (const claimType of [
    "ocr_result",
    "liveness_score",
    "face_match_score",
  ]) {
    await insertSignedClaim({
      id: crypto.randomUUID(),
      userId,
      verificationId: docId,
      claimType,
      claimPayload: JSON.stringify({ data: "test" }),
      signature: crypto.randomBytes(64).toString("hex"),
      issuedAt: new Date().toISOString(),
    });
  }

  const proofSessionId = await setupProofSession(userId, docId);
  for (const proofType of [
    "age_verification",
    "doc_validity",
    "nationality_membership",
    "face_match",
    "identity_binding",
  ]) {
    await insertProofArtifact({
      id: crypto.randomUUID(),
      userId,
      verificationId: docId,
      proofSessionId,
      proofSystem: "noir_ultrahonk",
      proofType,
      proofHash: crypto.randomBytes(32).toString("hex"),
      proofPayload: crypto.randomBytes(256).toString("hex"),
      policyVersion: POLICY_VERSION,
      verified: true,
    });
  }

  await upsertEncryptedAttribute({
    id: crypto.randomUUID(),
    userId,
    source: "fhe-service",
    keyId,
    attributeType: "birth_year_offset",
    ciphertext: crypto.randomBytes(256),
  });
  await upsertEncryptedAttribute({
    id: crypto.randomUUID(),
    userId,
    source: "fhe-service",
    keyId,
    attributeType: "liveness_score",
    ciphertext: crypto.randomBytes(256),
  });

  await materializeVerificationChecks(userId, docId);

  return { docId };
}

describe("assurance data layer", () => {
  beforeEach(async () => {
    await resetDatabase();
  });

  it("returns an unauthenticated posture for anonymous users", () => {
    const posture = getUnauthenticatedSecurityPosture();

    expect(posture.assurance.tier).toBe(0);
    expect(posture.auth).toBeNull();
    expect(posture.capabilities).toEqual({
      hasPasskeys: false,
      hasOpaqueAccount: false,
      hasWalletAuth: false,
    });
  });

  it("treats bootstrap sessions without auth context as unauthenticated", async () => {
    const userId = await createTestUser();
    const now = new Date();
    const sessionId = crypto.randomUUID();
    const token = crypto.randomBytes(32).toString("hex");

    await db
      .insert(sessions)
      .values({
        id: sessionId,
        userId,
        token,
        authContextId: null,
        expiresAt: new Date(Date.now() + 86_400_000),
        createdAt: now,
        updatedAt: now,
      })
      .run();

    const posture = await getSecurityPostureForSession(userId, {
      user: { id: userId },
      session: {
        id: sessionId,
        userId,
        token,
        authContextId: null,
        expiresAt: new Date(Date.now() + 86_400_000),
        createdAt: now,
        updatedAt: now,
      },
    } as unknown as Session);

    expect(posture.auth).toBeNull();
    expect(posture.assurance.details.isAuthenticated).toBe(false);
  });

  it("returns tier 0 for a user without secured keys", async () => {
    const userId = await createTestUser();

    const assurance = await getAccountAssurance(userId);

    expect(assurance.tier).toBe(0);
    expect(assurance.details.isAuthenticated).toBe(true);
    expect(assurance.details.hasSecuredKeys).toBe(false);
  });

  it("resolves auth provenance from the bound authentication context", async () => {
    const userId = await createTestUser();
    await createBundleWithKeys(userId);
    await createPasskeyCredential(userId);
    const session = await createSessionWithAuthContext(userId, "passkey");

    const posture = await getSecurityPostureForSession(userId, session);

    expect(posture.assurance.tier).toBe(1);
    expect(posture.auth).toMatchObject({
      loginMethod: "passkey",
      authStrength: "strong",
      sourceKind: "better_auth",
    });
    expect(posture.capabilities.hasPasskeys).toBe(true);
  });

  it("does not infer passkey auth from passkey enrollment alone", async () => {
    const userId = await createTestUser();
    await createBundleWithKeys(userId);
    await createPasskeyCredential(userId);

    const posture = await getSecurityPosture({
      userId,
      presentedAuth: null,
    });

    expect(posture.assurance.tier).toBe(0);
    expect(posture.auth).toBeNull();
    expect(posture.capabilities.hasPasskeys).toBe(true);
  });

  it("computes tier 2 for a fully verified user", async () => {
    const userId = await createTestUser();
    await seedFullyVerifiedIdentity(userId);

    const assurance = await getAccountAssurance(userId);

    expect(assurance.tier).toBe(2);
    expect(assurance.details.documentVerified).toBe(true);
    expect(assurance.details.livenessVerified).toBe(true);
    expect(assurance.details.faceMatchVerified).toBe(true);
    expect(assurance.details.zkProofsComplete).toBe(true);
    expect(assurance.details.fheComplete).toBe(true);
    expect(assurance.details.hasIncompleteProofs).toBe(false);
  });

  it("restores OCR assurance only after encryption under the re-enrolled key", async () => {
    const userId = await createTestUser();
    await seedFullyVerifiedIdentity(userId);
    const keyId = await createBundleWithKeys(userId);
    expect(await getAccountAssurance(userId)).toMatchObject({
      tier: 1,
      details: { fheComplete: false, zkProofsComplete: true },
    });

    let job: Promise<unknown> | undefined;
    vi.mocked(after).mockImplementationOnce((task) => {
      if (typeof task === "function") {
        job = Promise.resolve(task());
      }
    });
    const ciphertext = new Uint8Array([1, 2, 3]);
    vi.mocked(encryptBatchFhe).mockResolvedValueOnce({
      dobDaysCiphertext: ciphertext,
      livenessScoreCiphertext: ciphertext,
    });

    scheduleFheEncryption({
      userId,
      dobDays: 33_000,
      reason: "document_processed",
    });
    await job;

    expect(encryptBatchFhe).toHaveBeenCalledWith(
      expect.objectContaining({ keyId, dobDays: 33_000, livenessScore: 0.98 })
    );
    await expect(
      getEncryptedAttributeTypesByUserId(userId, { keyId })
    ).resolves.toEqual(["dob_days", "liveness_score"]);
    expect(await getAccountAssurance(userId)).toMatchObject({
      tier: 2,
      details: { fheComplete: true },
    });
  });

  it("tracks on-chain attestation independently from authentication state", async () => {
    const userId = await createTestUser();
    const { docId } = await seedFullyVerifiedIdentity(userId);

    await db
      .insert(blockchainAttestations)
      .values({
        userId,
        walletAddress: "0x1234567890abcdef1234567890abcdef12345678",
        networkId: "sepolia",
        chainId: 11_155_111,
        status: "confirmed",
        permitHash: "0xfingerprint",
        registryAddress: "0x0000000000000000000000000000000000000001",
        issuedCommitment: "0xcommitment",
        issuedVerificationId: docId,
        permitDeadline: 1_800_000_000,
        permitNonce: "0",
        consentReceipt: "0xconsent",
        consentScope: "0x0c",
        confirmingBlockHash: "0xblock",
        chainAttestationId: "1",
        txHash: `0x${"a".repeat(64)}`,
        blockNumber: 12_345,
      })
      .run();

    const assurance = await getAccountAssurance(userId);
    expect(assurance.details.onChainAttested).toBe(true);
  });

  it("does not combine OCR proofs from different sessions", async () => {
    const userId = await createTestUser();
    const keyId = await createBundleWithKeys(userId);

    const docId = crypto.randomUUID();
    await createVerifiedDocument(docId, userId);

    for (const claimType of [
      "ocr_result",
      "liveness_score",
      "face_match_score",
    ]) {
      await insertSignedClaim({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        claimType,
        claimPayload: JSON.stringify({ data: "test" }),
        signature: crypto.randomBytes(64).toString("hex"),
        issuedAt: new Date().toISOString(),
      });
    }

    const firstSessionId = await setupProofSession(userId, docId);
    for (const proofType of [
      "age_verification",
      "doc_validity",
      "face_match",
    ]) {
      await insertProofArtifact({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        proofSessionId: firstSessionId,
        proofSystem: "noir_ultrahonk",
        proofType,
        proofHash: crypto.randomBytes(32).toString("hex"),
        proofPayload: crypto.randomBytes(256).toString("hex"),
        policyVersion: POLICY_VERSION,
        verified: true,
      });
    }

    const secondSessionId = await setupProofSession(userId, docId);
    for (const proofType of ["nationality_membership", "identity_binding"]) {
      await insertProofArtifact({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        proofSessionId: secondSessionId,
        proofSystem: "noir_ultrahonk",
        proofType,
        proofHash: crypto.randomBytes(32).toString("hex"),
        proofPayload: crypto.randomBytes(256).toString("hex"),
        policyVersion: POLICY_VERSION,
        verified: true,
      });
    }

    await upsertEncryptedAttribute({
      id: crypto.randomUUID(),
      userId,
      source: "fhe-service",
      keyId,
      attributeType: "birth_year_offset",
      ciphertext: crypto.randomBytes(256),
    });
    await upsertEncryptedAttribute({
      id: crypto.randomUUID(),
      userId,
      source: "fhe-service",
      keyId,
      attributeType: "liveness_score",
      ciphertext: crypto.randomBytes(256),
    });

    await materializeVerificationChecks(userId, docId);

    const assurance = await getAccountAssurance(userId);

    expect(assurance.tier).toBe(1);
    expect(assurance.details.zkProofsComplete).toBe(false);
    expect(assurance.details.hasIncompleteProofs).toBe(true);
  });

  it("ignores stale OCR proof sessions when deriving verification state", async () => {
    const userId = await createTestUser();
    const keyId = await createBundleWithKeys(userId);

    const docId = crypto.randomUUID();
    await createVerifiedDocument(docId, userId);

    for (const claimType of [
      "ocr_result",
      "liveness_score",
      "face_match_score",
    ]) {
      await insertSignedClaim({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        claimType,
        claimPayload: JSON.stringify({ data: "test" }),
        signature: crypto.randomBytes(64).toString("hex"),
        issuedAt: new Date().toISOString(),
      });
    }

    const stalePolicyVersion = `${POLICY_VERSION}-stale`;
    const staleSessionId = await setupProofSession(
      userId,
      docId,
      stalePolicyVersion
    );
    for (const proofType of [
      "age_verification",
      "doc_validity",
      "nationality_membership",
      "face_match",
      "identity_binding",
    ]) {
      await insertProofArtifact({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        proofSessionId: staleSessionId,
        proofSystem: "noir_ultrahonk",
        proofType,
        proofHash: crypto.randomBytes(32).toString("hex"),
        proofPayload: crypto.randomBytes(256).toString("hex"),
        policyVersion: stalePolicyVersion,
        verified: true,
      });
    }

    await upsertEncryptedAttribute({
      id: crypto.randomUUID(),
      userId,
      source: "fhe-service",
      keyId,
      attributeType: "birth_year_offset",
      ciphertext: crypto.randomBytes(256),
    });
    await upsertEncryptedAttribute({
      id: crypto.randomUUID(),
      userId,
      source: "fhe-service",
      keyId,
      attributeType: "liveness_score",
      ciphertext: crypto.randomBytes(256),
    });

    await materializeVerificationChecks(userId, docId);

    const assurance = await getAccountAssurance(userId);

    expect(assurance.tier).toBe(1);
    expect(assurance.details.zkProofsComplete).toBe(false);
    expect(assurance.details.hasIncompleteProofs).toBe(true);
  });

  it("keeps FHE-pending users out of the re-verify state once proofs exist", async () => {
    const userId = await createTestUser();
    await createBundleWithKeys(userId);

    const docId = crypto.randomUUID();
    await createVerifiedDocument(docId, userId);

    for (const claimType of [
      "ocr_result",
      "liveness_score",
      "face_match_score",
    ]) {
      await insertSignedClaim({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        claimType,
        claimPayload: JSON.stringify({ data: "test" }),
        signature: crypto.randomBytes(64).toString("hex"),
        issuedAt: new Date().toISOString(),
      });
    }

    const proofSessionId = await setupProofSession(userId, docId);
    for (const proofType of [
      "age_verification",
      "doc_validity",
      "nationality_membership",
      "face_match",
      "identity_binding",
    ]) {
      await insertProofArtifact({
        id: crypto.randomUUID(),
        userId,
        verificationId: docId,
        proofSessionId,
        proofSystem: "noir_ultrahonk",
        proofType,
        proofHash: crypto.randomBytes(32).toString("hex"),
        proofPayload: crypto.randomBytes(256).toString("hex"),
        policyVersion: POLICY_VERSION,
        verified: true,
      });
    }

    await materializeVerificationChecks(userId, docId);

    const assurance = await getAccountAssurance(userId);

    expect(assurance.tier).toBe(1);
    expect(assurance.details.zkProofsComplete).toBe(true);
    expect(assurance.details.fheComplete).toBe(false);
    expect(assurance.details.hasIncompleteProofs).toBe(false);
  });
});
