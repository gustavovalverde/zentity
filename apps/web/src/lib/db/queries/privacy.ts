import type {
  EncryptedSecretRecord,
  NewEncryptedAttribute,
  NewProofArtifact,
  NewProofSession,
  ProofSessionRecord,
  SecretWrapperRecord,
  SignedClaimRecord,
} from "../schema/privacy";

import crypto from "node:crypto";

import { constantTimeEqual } from "better-auth/crypto";
import {
  and,
  desc,
  eq,
  inArray,
  isNotNull,
  or,
  type SQL,
  type SQLWrapper,
  sql,
} from "drizzle-orm";

import { getCiphertextHmacKey } from "@/lib/privacy/primitives/derived-keys";
import { encodeAad } from "@/lib/privacy/primitives/symmetric";
import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
  VAULT_ROOT_SECRET_TYPE,
} from "@/lib/privacy/secrets/catalog";

import { type DbExecutor, db } from "../connection";
import { accounts, isoTimestampNow, passkeys } from "../schema/auth";
import {
  encryptedAttributes,
  encryptedSecrets,
  fheKeyRetirements,
  pendingSecretUploads,
  proofArtifacts,
  proofSessions,
  secretWrappers,
  signedClaims,
} from "../schema/privacy";

function computeCiphertextHash(
  ciphertext: Buffer,
  userId: string,
  attributeType: string
): string {
  const context = encodeAad([userId, attributeType]);
  return crypto
    .createHmac("sha256", getCiphertextHmacKey())
    .update(context)
    .update(ciphertext)
    .digest("hex");
}

function ensureCiphertextIntegrity(params: {
  ciphertext: Buffer;
  ciphertextHash: string | null;
  userId: string;
  attributeType: string;
}): string {
  const computed = computeCiphertextHash(
    params.ciphertext,
    params.userId,
    params.attributeType
  );
  const stored = params.ciphertextHash ?? "";

  if (!stored) {
    return computed;
  }

  if (!constantTimeEqual(stored, computed)) {
    throw new Error(
      `Encrypted attribute integrity check failed for ${params.attributeType}:${params.userId}`
    );
  }

  return stored;
}

export async function getEncryptedSecretByUserAndType(
  userId: string,
  secretType: string,
  executor: DbExecutor = db
): Promise<EncryptedSecretRecord | null> {
  const row = await executor
    .select()
    .from(encryptedSecrets)
    .where(
      and(
        eq(encryptedSecrets.userId, userId),
        eq(encryptedSecrets.secretType, secretType)
      )
    )
    .limit(1)
    .get();

  return row ?? null;
}

export async function getEncryptedSecretById(
  userId: string,
  secretId: string
): Promise<EncryptedSecretRecord | null> {
  const row = await db
    .select()
    .from(encryptedSecrets)
    .where(
      and(
        eq(encryptedSecrets.userId, userId),
        eq(encryptedSecrets.id, secretId)
      )
    )
    .limit(1)
    .get();

  return row ?? null;
}

export async function getSecretWrappersBySecretId(
  secretId: string,
  executor: DbExecutor = db
): Promise<SecretWrapperRecord[]> {
  return await executor
    .select()
    .from(secretWrappers)
    .where(eq(secretWrappers.secretId, secretId))
    .all();
}

export async function updateEncryptedSecretMetadata(data: {
  userId: string;
  secretType: string;
  secretId?: string;
  metadata: Record<string, unknown> | null;
}): Promise<EncryptedSecretRecord | null> {
  const row = await db
    .update(encryptedSecrets)
    .set({
      metadata: data.metadata,
    })
    .where(
      and(
        eq(encryptedSecrets.userId, data.userId),
        eq(encryptedSecrets.secretType, data.secretType),
        data.secretId ? eq(encryptedSecrets.id, data.secretId) : undefined
      )
    )
    .returning()
    .get();

  return row ?? null;
}

export async function upsertSecretWrapper(
  data: {
    secretId: string;
    userId: string;
    credentialId: string;
    credentialVersion?: string | undefined;
    passkeyId?: string | null | undefined;
    passwordAccountId?: string | null | undefined;
    wrappedDek: string;
    prfSalt?: string | null | undefined;
    kekSource?: string | undefined;
    verifierHash?: string | null | undefined;
  },
  executor: DbExecutor = db
): Promise<SecretWrapperRecord> {
  const kekSource = data.kekSource ?? "prf";
  const verifierHash = data.verifierHash ?? null;

  const row = await executor
    .insert(secretWrappers)
    .values({
      secretId: data.secretId,
      userId: data.userId,
      credentialId: data.credentialId,
      credentialVersion: data.credentialVersion,
      passkeyId: data.passkeyId,
      passwordAccountId: data.passwordAccountId,
      wrappedDek: data.wrappedDek,
      prfSalt: data.prfSalt ?? null,
      kekSource,
      verifierHash,
    })
    .onConflictDoUpdate({
      target: [secretWrappers.secretId, secretWrappers.credentialId],
      set: {
        credentialVersion: data.credentialVersion ?? null,
        passkeyId: data.passkeyId ?? null,
        passwordAccountId: data.passwordAccountId ?? null,
        wrappedDek: data.wrappedDek,
        prfSalt: data.prfSalt ?? null,
        kekSource,
        verifierHash,
      },
    })
    .returning()
    .get();
  if (!row) {
    throw new Error("Failed to upsert secret wrapper");
  }
  return row;
}

export async function retireStoredSecretBlobs(
  tx: DbExecutor,
  filter: SQL
): Promise<string[]> {
  const retired = await tx
    .insert(pendingSecretUploads)
    .select(
      tx
        .select({
          secretId: encryptedSecrets.id,
          userId: encryptedSecrets.userId,
          uploadId: encryptedSecrets.id,
          uploadedAt: sql<number>`${Date.now()}`.as("uploaded_at"),
          blobHash: sql`null`.as("blob_hash"),
          blobSize: sql`null`.as("blob_size"),
          retired: sql<boolean>`1`.as("retired"),
        })
        .from(encryptedSecrets)
        .where(filter)
    )
    .onConflictDoUpdate({
      target: pendingSecretUploads.secretId,
      set: { retired: true },
    })
    .returning({ id: pendingSecretUploads.secretId });
  return retired.map(({ id }) => id);
}

/**
 * Retire vault blobs and delete their secret records before the transaction commits.
 */
export function deleteVaultSecrets(
  userIds: readonly string[] | SQLWrapper,
  executor: Pick<typeof db, "transaction"> = db
): Promise<{ blobIds: string[]; hadSecrets: boolean }> {
  return executor.transaction(async (tx) => {
    await tx
      .delete(secretWrappers)
      .where(inArray(secretWrappers.userId, userIds))
      .run();
    const uploads = await tx
      .update(pendingSecretUploads)
      .set({ retired: true })
      .where(inArray(pendingSecretUploads.userId, userIds))
      .returning({ id: pendingSecretUploads.secretId });
    const filter = inArray(encryptedSecrets.userId, userIds);
    await tx
      .insert(fheKeyRetirements)
      .select(
        tx
          .select({
            keyId: sql<string>`${encryptedSecrets.fheRegistrationId}`.as(
              "key_id"
            ),
            createdAt: sql<string>`${isoTimestampNow}`.as("created_at"),
          })
          .from(encryptedSecrets)
          .where(and(filter, isNotNull(encryptedSecrets.fheRegistrationId)))
      )
      .onConflictDoNothing()
      .run();
    const secretIds = await retireStoredSecretBlobs(tx, filter);
    await tx.delete(encryptedSecrets).where(filter).run();
    return {
      blobIds: [...new Set([...secretIds, ...uploads.map(({ id }) => id)])],
      hadSecrets: secretIds.length > 0,
    };
  });
}

export async function createProofSession(
  data: NewProofSession,
  executor: DbExecutor = db
): Promise<void> {
  await executor.insert(proofSessions).values(data).run();
}

export async function getProofSessionById(
  id: string
): Promise<ProofSessionRecord | null> {
  const row = await db
    .select()
    .from(proofSessions)
    .where(eq(proofSessions.id, id))
    .limit(1)
    .get();
  return row ?? null;
}

export async function closeProofSession(
  id: string,
  executor: DbExecutor = db
): Promise<void> {
  await executor
    .update(proofSessions)
    .set({
      closedAt: Date.now(),
    })
    .where(eq(proofSessions.id, id))
    .run();
}

export async function getProofTypesByUserAndVerification(
  userId: string,
  verificationId: string
): Promise<string[]> {
  const rows = await db
    .select({ proofType: proofArtifacts.proofType })
    .from(proofArtifacts)
    .where(
      and(
        eq(proofArtifacts.userId, userId),
        eq(proofArtifacts.verificationId, verificationId),
        eq(proofArtifacts.verified, true)
      )
    )
    .groupBy(proofArtifacts.proofType)
    .orderBy(proofArtifacts.proofType)
    .all();

  return rows.map((row) => row.proofType);
}

export async function getProofTypesByUserVerificationAndSession(
  userId: string,
  verificationId: string,
  proofSessionId: string,
  executor: DbExecutor = db
): Promise<string[]> {
  const rows = await executor
    .select({ proofType: proofArtifacts.proofType })
    .from(proofArtifacts)
    .where(
      and(
        eq(proofArtifacts.userId, userId),
        eq(proofArtifacts.verificationId, verificationId),
        eq(proofArtifacts.proofSessionId, proofSessionId),
        eq(proofArtifacts.verified, true)
      )
    )
    .groupBy(proofArtifacts.proofType)
    .orderBy(proofArtifacts.proofType)
    .all();

  return rows.map((row) => row.proofType);
}

export async function getEncryptedAttributeTypesByUserId(
  userId: string,
  options?: { keyId: string },
  executor: DbExecutor = db
): Promise<string[]> {
  const rows = await executor
    .select({ attributeType: encryptedAttributes.attributeType })
    .from(encryptedAttributes)
    .where(
      and(
        eq(encryptedAttributes.userId, userId),
        options ? eq(encryptedAttributes.keyId, options.keyId) : undefined
      )
    )
    .groupBy(encryptedAttributes.attributeType)
    .orderBy(encryptedAttributes.attributeType)
    .all();

  return rows.map((row) => row.attributeType);
}

export async function getLatestEncryptedAttributeByUserAndType(
  userId: string,
  attributeType: string
): Promise<{
  ciphertext: Buffer;
  ciphertextHash: string;
  keyId: string | null;
  encryptionTimeMs: number | null;
  createdAt: string;
} | null> {
  const row = await db
    .select({
      ciphertext: encryptedAttributes.ciphertext,
      ciphertextHash: encryptedAttributes.ciphertextHash,
      keyId: encryptedAttributes.keyId,
      encryptionTimeMs: encryptedAttributes.encryptionTimeMs,
      createdAt: encryptedAttributes.createdAt,
    })
    .from(encryptedAttributes)
    .where(
      and(
        eq(encryptedAttributes.userId, userId),
        eq(encryptedAttributes.attributeType, attributeType)
      )
    )
    .orderBy(desc(encryptedAttributes.createdAt))
    .limit(1)
    .get();

  if (!row) {
    return null;
  }

  const ciphertextHash = ensureCiphertextIntegrity({
    ciphertext: row.ciphertext,
    ciphertextHash: row.ciphertextHash,
    userId,
    attributeType,
  });

  return {
    ciphertext: row.ciphertext,
    ciphertextHash,
    keyId: row.keyId,
    encryptionTimeMs: row.encryptionTimeMs,
    createdAt: row.createdAt,
  };
}

export async function getSignedClaimTypesByUserAndVerification(
  userId: string,
  verificationId: string
): Promise<string[]> {
  const rows = await db
    .select({ claimType: signedClaims.claimType })
    .from(signedClaims)
    .where(
      and(
        eq(signedClaims.userId, userId),
        eq(signedClaims.verificationId, verificationId)
      )
    )
    .groupBy(signedClaims.claimType)
    .orderBy(signedClaims.claimType)
    .all();

  return rows.map((row) => row.claimType);
}

export async function getProofHashesByUserVerificationAndSession(
  userId: string,
  verificationId: string,
  proofSessionId: string,
  executor: DbExecutor = db
): Promise<string[]> {
  const rows = await executor
    .select({ proofHash: proofArtifacts.proofHash })
    .from(proofArtifacts)
    .where(
      and(
        eq(proofArtifacts.userId, userId),
        eq(proofArtifacts.verificationId, verificationId),
        eq(proofArtifacts.proofSessionId, proofSessionId),
        eq(proofArtifacts.verified, true)
      )
    )
    .orderBy(proofArtifacts.proofHash)
    .all();

  return rows.map((row) => row.proofHash);
}

export async function insertProofArtifact(
  data: NewProofArtifact,
  executor: DbExecutor = db
): Promise<void> {
  await executor.insert(proofArtifacts).values(data).run();
}

export async function upsertEncryptedAttribute(
  data: Omit<NewEncryptedAttribute, "createdAt" | "ciphertextHash">,
  executor: DbExecutor = db
): Promise<void> {
  const ciphertextHash = computeCiphertextHash(
    data.ciphertext,
    data.userId,
    data.attributeType
  );
  const values = {
    source: data.source,
    ciphertext: data.ciphertext,
    ciphertextHash,
    keyId: data.keyId ?? null,
    encryptionTimeMs: data.encryptionTimeMs ?? null,
  };
  await executor
    .insert(encryptedAttributes)
    .values({
      id: data.id,
      userId: data.userId,
      attributeType: data.attributeType,
      ...values,
    })
    .onConflictDoUpdate({
      target: [encryptedAttributes.userId, encryptedAttributes.attributeType],
      set: { ...values, createdAt: isoTimestampNow },
    })
    .run();
}

export async function insertSignedClaim(
  data: Omit<SignedClaimRecord, "createdAt">,
  executor: DbExecutor = db
): Promise<void> {
  await executor
    .insert(signedClaims)
    .values({
      id: data.id,
      userId: data.userId,
      verificationId: data.verificationId ?? null,
      claimType: data.claimType,
      claimPayload: data.claimPayload,
      signature: data.signature,
      issuedAt: data.issuedAt,
    })
    .run();
}

export async function recordVaultFheRegistration(data: {
  userId: string;
  secretId: string;
  keyId: string;
}): Promise<string | null> {
  const registered = await db
    .update(encryptedSecrets)
    .set({ registeredFheKeyId: data.keyId })
    .where(
      and(
        eq(encryptedSecrets.userId, data.userId),
        eq(encryptedSecrets.id, data.secretId),
        eq(encryptedSecrets.secretType, VAULT_ROOT_SECRET_TYPE),
        eq(encryptedSecrets.fheRegistrationId, data.keyId)
      )
    )
    .returning({ keyId: encryptedSecrets.registeredFheKeyId })
    .get();
  return registered?.keyId ?? null;
}

export async function getPasswordCredentialVersion(
  userId: string,
  executor: DbExecutor = db
) {
  const account = await executor
    .select({ record: accounts.registrationRecord })
    .from(accounts)
    .where(and(eq(accounts.userId, userId), eq(accounts.providerId, "opaque")))
    .get();
  return account?.record
    ? crypto.createHash("sha256").update(account.record).digest("hex")
    : null;
}

export async function getVaultEnrollment(
  userId: string,
  executor: DbExecutor = db
) {
  const rows = await executor
    .select({
      secretId: encryptedSecrets.id,
      keyId: encryptedSecrets.registeredFheKeyId,
      registrationId: encryptedSecrets.fheRegistrationId,
      bundleFingerprint: encryptedSecrets.fheBundleFingerprint,
      credentialVersion: secretWrappers.credentialVersion,
      wrapperSource: secretWrappers.kekSource,
      passkeyId: passkeys.id,
      passwordRecord: accounts.registrationRecord,
      commitment: encryptedSecrets.bindingCommitment,
    })
    .from(encryptedSecrets)
    .leftJoin(
      secretWrappers,
      and(
        eq(secretWrappers.secretId, encryptedSecrets.id),
        eq(secretWrappers.userId, userId),
        or(
          and(
            eq(secretWrappers.kekSource, "prf"),
            isNotNull(secretWrappers.prfSalt)
          ),
          and(
            eq(secretWrappers.kekSource, "opaque"),
            eq(secretWrappers.credentialId, OPAQUE_CREDENTIAL_ID)
          ),
          and(
            eq(secretWrappers.kekSource, "recovery_key"),
            eq(secretWrappers.credentialId, RECOVERY_KEY_CREDENTIAL_ID)
          )
        )
      )
    )
    .leftJoin(passkeys, eq(passkeys.id, secretWrappers.passkeyId))
    .leftJoin(accounts, eq(accounts.id, secretWrappers.passwordAccountId))
    .where(
      and(
        eq(encryptedSecrets.userId, userId),
        eq(encryptedSecrets.secretType, VAULT_ROOT_SECRET_TYPE)
      )
    )
    .all();
  const root = rows[0];
  if (!root) {
    return null;
  }
  return {
    secretId: root.secretId,
    keyId: root.keyId,
    registrationId: root.registrationId,
    bundleFingerprint: root.bundleFingerprint,
    hasUnlockingWrapper: rows.some(
      (row) =>
        row.wrapperSource === "recovery_key" ||
        (row.wrapperSource === "prf" && row.passkeyId !== null) ||
        (row.wrapperSource === "opaque" &&
          row.passwordRecord !== null &&
          row.credentialVersion ===
            crypto
              .createHash("sha256")
              .update(row.passwordRecord)
              .digest("hex"))
    ),
    commitment: root.commitment,
  };
}

export async function getVaultBindingCommitment(
  userId: string
): Promise<string | null> {
  const root = await getEncryptedSecretByUserAndType(
    userId,
    VAULT_ROOT_SECRET_TYPE
  );
  return root?.bindingCommitment ?? null;
}

export async function getLatestSignedClaimByUserTypeAndVerification(
  userId: string,
  claimType: string,
  verificationId: string,
  executor: DbExecutor = db
): Promise<SignedClaimRecord | null> {
  const row = await executor
    .select()
    .from(signedClaims)
    .where(
      and(
        eq(signedClaims.userId, userId),
        eq(signedClaims.claimType, claimType),
        eq(signedClaims.verificationId, verificationId)
      )
    )
    .orderBy(desc(signedClaims.issuedAt))
    .limit(1)
    .get();

  return row ?? null;
}
