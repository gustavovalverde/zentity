import crypto from "node:crypto";

import { and, eq } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { getAccountAssurance } from "@/lib/assurance/posture";
import {
  buildOidcVerifiedClaims,
  buildProofClaims,
  loadCredentialClaimsAndHumanity,
} from "@/lib/auth/oidc/disclosure/claims";
import { filterProofClaimsByScopes } from "@/lib/auth/oidc/disclosure/registry";
import { POLICY_VERSION } from "@/lib/blockchain/attestation/policy";
import { db } from "@/lib/db/connection";
import { getCurrentMirrorComplianceLevel } from "@/lib/db/queries/attestation";
import {
  attachHumanityCredential,
  detachHumanityCredential,
} from "@/lib/db/queries/humanity";
import {
  consumeIdentityVerificationSession,
  createIdentityVerificationSession,
  createVerification,
  getIdentityBundleByUserId,
  getIdentityVerificationSessionById,
  isNullifierUsedByOtherUser,
  reconcileIdentityBundle,
  revokeIdentity,
  upsertIdentityBundle,
} from "@/lib/db/queries/identity";
import {
  createProofSession,
  insertProofArtifact,
  insertSignedClaim,
  upsertEncryptedAttribute,
} from "@/lib/db/queries/privacy";
import { oauthClients } from "@/lib/db/schema/oauth-provider";
import { verificationChecks } from "@/lib/db/schema/privacy";
import { markDueIdentitiesStale } from "@/lib/identity/validity/freshness";
import { getIdentityValidityOverview } from "@/lib/identity/validity/read-model";
import { getRpValidityState } from "@/lib/identity/validity/rp-notice";
import {
  materializeVerificationChecks,
  rematerializeAllUserVerifications,
} from "@/lib/identity/verification/materialize";
import { getVerificationReadModel } from "@/lib/identity/verification/read-model";
import {
  type ProofVerificationEvidence,
  recordProofVerification,
} from "@/lib/privacy/zk/verification-evidence";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

async function seedFullOcrVerification(
  userId: string,
  verificationEvidence?: ProofVerificationEvidence
): Promise<string> {
  const verificationId = crypto.randomUUID();
  await createVerification({
    id: verificationId,
    userId,
    method: "ocr",
    status: "verified",
    documentHash: `doc-${crypto.randomUUID()}`,
    verifiedAt: new Date().toISOString(),
  });
  await reconcileIdentityBundle(userId);

  const proofSessionId = crypto.randomUUID();
  const now = Date.now();
  await createProofSession({
    id: proofSessionId,
    userId,
    verificationId,
    msgSender: userId,
    audience: "http://localhost:3000",
    policyVersion: POLICY_VERSION,
    createdAt: now,
    expiresAt: now + 60_000,
  });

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
      verificationId,
      proofSessionId,
      proofSystem: "noir_ultrahonk",
      proofType,
      proofHash: crypto.randomBytes(32).toString("hex"),
      proofPayload: crypto.randomBytes(64).toString("hex"),
      ...(verificationEvidence && { verificationEvidence }),
      policyVersion: POLICY_VERSION,
      verified: true,
    });
  }

  await insertSignedClaim({
    id: crypto.randomUUID(),
    userId,
    verificationId,
    claimType: "liveness_score",
    claimPayload: JSON.stringify({ score: 1 }),
    signature: crypto.randomBytes(64).toString("hex"),
    issuedAt: new Date().toISOString(),
  });

  return verificationId;
}

async function getSybilCheck(verificationId: string) {
  return await db
    .select({
      evidenceRef: verificationChecks.evidenceRef,
      passed: verificationChecks.passed,
      source: verificationChecks.source,
    })
    .from(verificationChecks)
    .where(
      and(
        eq(verificationChecks.verificationId, verificationId),
        eq(verificationChecks.checkType, "sybil_resistant")
      )
    )
    .get();
}

describe("verification read model", () => {
  beforeEach(async () => {
    await resetDatabase();
  });

  it("returns grouped identity with a deterministic effective credential", async () => {
    const userId = await createTestUser();
    const ocrVerificationId = crypto.randomUUID();
    const nfcVerificationId = crypto.randomUUID();

    await createVerification({
      id: ocrVerificationId,
      userId,
      method: "ocr",
      status: "verified",
      dedupKey: "dedup-grouped-ocr",
      documentHash: "hash-ocr",
      verifiedAt: "2026-04-20T09:00:00Z",
    });

    await createVerification({
      id: nfcVerificationId,
      userId,
      method: "nfc_chip",
      status: "verified",
      chipNullifier: "nullifier-grouped-nfc",
      verifiedAt: "2026-04-20T10:00:00Z",
    });
    await reconcileIdentityBundle(userId);

    const model = await getVerificationReadModel(userId);

    expect(model.groupedIdentity.effectiveVerificationId).toBe(
      nfcVerificationId
    );
    expect(model.groupedIdentity.credentials).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          credentialId: ocrVerificationId,
          method: "ocr",
          isEffective: false,
        }),
        expect.objectContaining({
          credentialId: nfcVerificationId,
          method: "nfc_chip",
          isEffective: true,
        }),
      ])
    );
  });

  it("ends chip compliance at the evidence deadline before the freshness job runs", async () => {
    const userId = await createTestUser();
    const otherUserId = await createTestUser();
    const chipNullifier = "test-chip";
    const now = Date.now();
    const expiresAt = new Date(now + 60_000).toISOString();
    const verifier = {
      library: "@aztec-foundation/bb.js",
      version: "6.0.0",
    } as const;
    const evidence = {
      ...recordProofVerification(verifier, []),
      verifiedAt: new Date(now - 60_000).toISOString(),
      expiresAt,
    };

    async function recordRead(
      verificationId: string,
      verificationEvidence: ProofVerificationEvidence
    ) {
      const session = await createIdentityVerificationSession({
        userId,
        method: "nfc_chip",
        provider: "zkpassport",
        proofScope: "scope",
        proofBinding: "binding",
        queryHash: "query",
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
      });
      await consumeIdentityVerificationSession({
        id: session.id,
        verificationId,
        requestId: "request",
        verificationEvidence,
      });
      return session.id;
    }

    async function seedVerification(
      verificationEvidence: ProofVerificationEvidence
    ) {
      const id = crypto.randomUUID();
      await createVerification({
        id,
        userId,
        method: "nfc_chip",
        status: "verified",
        chipNullifier,
        nationalityCommitment: "test-nationality-commitment",
        verifiedAt: verificationEvidence.verifiedAt,
      });
      const sessionId = await recordRead(id, verificationEvidence);
      await insertSignedClaim({
        id: crypto.randomUUID(),
        userId,
        verificationId: id,
        claimType: "chip_verification",
        claimPayload: "{}",
        signature: "test-signature",
        issuedAt: verificationEvidence.verifiedAt,
      });
      await materializeVerificationChecks(userId, id);
      await reconcileIdentityBundle(userId);
      return { id, sessionId };
    }

    const original = await seedVerification(evidence);
    const clientId = "proof-reader";
    await db
      .insert(oauthClients)
      .values({
        clientId,
        name: "Proof reader",
        redirectUris: '["https://client.example/callback"]',
        subjectType: "public",
      })
      .run();
    const readChipClaim = async () =>
      filterProofClaimsByScopes(
        await buildProofClaims(userId),
        ["proof:chip"],
        "userinfo"
      );
    expect(await readChipClaim()).toMatchObject({ chip_verified: true });
    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(3);
    expect(await getRpValidityState({ clientId, sub: userId })).toMatchObject({
      validityStatus: "verified",
    });
    await recordRead(original.id, recordProofVerification(verifier, []));
    await reconcileIdentityBundle(userId);
    expect(
      (await getVerificationReadModel(userId)).compliance.identity.verified
    ).toBe(true);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date(expiresAt));
      expect((await getIdentityBundleByUserId(userId))?.validityStatus).toBe(
        "verified"
      );
      const model = await getVerificationReadModel(userId);
      expect(await readChipClaim()).toEqual({ chip_verified: false });
      expect(await buildOidcVerifiedClaims(userId)).toBeNull();
      const { claims } = await loadCredentialClaimsAndHumanity(userId, null);
      expect(claims).toMatchObject({
        verification_level: "none",
        verified: false,
        chip_verified: false,
        document_verified: false,
        liveness_verified: false,
        age_verification: false,
        face_match_verified: false,
        nationality_verified: false,
        identity_bound: false,
        sybil_resistant: false,
      });
      expect(await getCurrentMirrorComplianceLevel(userId)).toBeNull();
      expect(await getRpValidityState({ clientId, sub: userId })).toMatchObject(
        { validityStatus: "stale", eventId: null }
      );
      expect(
        (await getIdentityValidityOverview(userId)).snapshot?.validityStatus
      ).toBe("stale");
      expect(model.compliance.identity).toMatchObject({
        verified: false,
        strength: "none",
      });
      expect(model.checks).toEqual([]);
      expect(model.bundle).toMatchObject({
        validityStatus: "stale",
        verificationExpiresAt: expiresAt,
      });
      expect(await isNullifierUsedByOtherUser(chipNullifier, otherUserId)).toBe(
        true
      );
      expect(await markDueIdentitiesStale()).toMatchObject({
        staleTransitionsCreated: 1,
      });
      expect((await getIdentityBundleByUserId(userId))?.validityStatus).toBe(
        "stale"
      );

      const renewalEvidence = recordProofVerification(verifier, []);
      const renewed = await seedVerification(renewalEvidence);
      const renewedModel = await getVerificationReadModel(userId);
      expect(renewedModel.compliance.identity.verified).toBe(true);
      expect(renewedModel.bundle.verificationExpiresAt).toBe(
        renewalEvidence.expiresAt
      );
      expect(renewedModel.groupedIdentity.credentials).toContainEqual(
        expect.objectContaining({
          credentialId: original.id,
          supersededByVerificationId: renewed.id,
        })
      );
      expect(
        (await getIdentityVerificationSessionById(original.sessionId))
          ?.verificationEvidence
      ).toEqual(evidence);
      expect(await isNullifierUsedByOtherUser(chipNullifier, otherUserId)).toBe(
        true
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["legacy expired", "2000-01-01T00:00:00.000Z", null, "stale"],
    ["legacy fresh", "2026-12-01T00:00:00.000Z", null, "verified"],
    ["legacy whole-second timestamp", "2026-12-01T00:00:00Z", null, "verified"],
    ["missing timestamps", null, null, "stale"],
    ["invalid deadline", "2026-12-01T00:00:00.000Z", "invalid", "stale"],
    ["invalid legacy timestamp", "invalid", null, "stale"],
    ["duplicate time separator", null, "2027-01-01TT00:00:00Z", "stale"],
    ["nonexistent leap day", null, "2027-02-29T00:00:00.000Z", "stale"],
    ["nonexistent legacy leap day", "2027-02-29", null, "stale"],
    [
      "NUL-suffixed deadline",
      "2026-12-01T00:00:00.000Z",
      "2028-02-29T00:00:00.000Z\0suffix",
      "stale",
    ],
    ["NUL-suffixed legacy date", "2026-12-01T00:00:00Z\0suffix", null, "stale"],
    ["valid canonical leap day", null, "2028-02-29T00:00:00.000Z", "verified"],
  ] as const)(
    "reports and processes %s chip evidence",
    async (_case, verifiedAt, verificationExpiresAt, expected) => {
      const userId = await createTestUser();
      const verificationId = crypto.randomUUID();
      await createVerification({
        id: verificationId,
        userId,
        method: "nfc_chip",
        status: "verified",
        chipNullifier: "legacy-chip",
        verifiedAt,
      });
      await upsertIdentityBundle({
        userId,
        effectiveVerificationId: verificationId,
        validityStatus: "verified",
        verificationExpiresAt,
      });
      await materializeVerificationChecks(userId, verificationId);
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        vi.setSystemTime(new Date("2026-12-01T00:00:00.000Z"));
        const isCurrent = expected === "verified";
        const claims = filterProofClaimsByScopes(
          await buildProofClaims(userId),
          ["proof:chip"],
          "userinfo"
        );
        const mirrorTier = await getCurrentMirrorComplianceLevel(userId);
        const transition = await markDueIdentitiesStale();
        const storedStatus = (await getIdentityBundleByUserId(userId))
          ?.validityStatus;
        expect({
          claim: claims.chip_verified,
          mirrorTier,
          transitions: transition.staleTransitionsCreated,
          storedStatus,
        }).toEqual({
          claim: isCurrent,
          mirrorTier: isCurrent ? 3 : null,
          transitions: isCurrent ? 0 : 1,
          storedStatus: expected,
        });
      } finally {
        vi.useRealTimers();
      }
    }
  );

  it("enforces the complete OCR proof set's deadline in compliance and assurance", async () => {
    const userId = await createTestUser();
    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    const verificationId = await seedFullOcrVerification(userId, {
      ...recordProofVerification(
        { library: "@aztec-foundation/bb.js", version: "6.0.0" },
        []
      ),
      expiresAt,
    });
    await upsertIdentityBundle({ userId, fheKeyId: "test-key" });
    for (const attributeType of ["dob_days", "liveness_score"]) {
      await upsertEncryptedAttribute({
        userId,
        attributeType,
        source: "web2_tfhe",
        keyId: "test-key",
        ciphertext: Buffer.from("test-ciphertext"),
      });
    }
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "test-ocr-subject",
    });
    await materializeVerificationChecks(userId, verificationId);
    await reconcileIdentityBundle(userId);
    expect(
      (await getVerificationReadModel(userId)).compliance.identity.verified
    ).toBe(true);
    expect((await getAccountAssurance(userId)).tier).toBe(2);

    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date(expiresAt));
      expect(
        (await getVerificationReadModel(userId)).compliance.identity.verified
      ).toBe(false);
      expect((await getAccountAssurance(userId)).tier).toBe(1);
      expect(await buildProofClaims(userId)).toMatchObject({
        verification_level: "none",
        document_verified: false,
        humanity_proven: true,
        sybil_resistant: true,
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("flags humanity.proven for an account with only a humanity credential", async () => {
    const userId = await createTestUser();
    await upsertIdentityBundle({ userId });
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "subject-hash-read-model",
    });

    const model = await getVerificationReadModel(userId);

    expect(model.verificationId).toBeNull();
    expect(model.compliance.identity.verified).toBe(false);
    expect(model.compliance.identity.strength).toBe("none");
    expect(model.compliance.humanity.proven).toBe(true);
    expect(model.compliance.policy.checks.sybilResistant).toBe(true);
    expect(model.humanityCredentials).toHaveLength(1);
    expect(model.humanityCredentials[0]?.provider).toBe("world_id_orb");
  });

  it("rematerializes sybil resistance when a humanity credential is detached", async () => {
    const userId = await createTestUser();
    const verificationId = await seedFullOcrVerification(userId);
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "subject-hash-detach-rematerialize",
    });
    await materializeVerificationChecks(userId, verificationId);

    await expect(getSybilCheck(verificationId)).resolves.toMatchObject({
      passed: true,
      source: "humanity_signal",
    });

    await detachHumanityCredential({ userId, provider: "world_id_orb" });
    await rematerializeAllUserVerifications(userId);

    await expect(getSybilCheck(verificationId)).resolves.toMatchObject({
      passed: false,
      source: "none",
      evidenceRef: null,
    });
    const model = await getVerificationReadModel(userId);
    expect(model.compliance.identity.verified).toBe(false);
    expect(model.compliance.humanity.proven).toBe(false);
    expect(model.compliance.policy.checks.sybilResistant).toBe(false);
  });

  it("excludes expired humanity credentials when materializing sybil resistance", async () => {
    const userId = await createTestUser();
    const verificationId = await seedFullOcrVerification(userId);
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "subject-hash-expired-materialize",
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });

    await materializeVerificationChecks(userId, verificationId);

    await expect(getSybilCheck(verificationId)).resolves.toMatchObject({
      passed: false,
      source: "none",
      evidenceRef: null,
    });
    const model = await getVerificationReadModel(userId);
    expect(model.humanityCredentials).toHaveLength(0);
    expect(model.compliance.humanity.proven).toBe(false);
    expect(model.compliance.policy.checks.sybilResistant).toBe(false);
  });

  it("does not count humanity for users whose identity bundle is revoked", async () => {
    const userId = await createTestUser();
    await upsertIdentityBundle({ userId });
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "subject-hash-revoked-read-model",
    });

    await revokeIdentity(userId, "admin@zentity.app", "fraud", "admin");

    const model = await getVerificationReadModel(userId);

    expect(model.verificationId).toBeNull();
    expect(model.bundle.validityStatus).toBe("revoked");
    // revokeIdentity cascades into humanity_credentials, so the active
    // set is empty and the read model surfaces no providers.
    expect(model.humanityCredentials).toHaveLength(0);
    expect(model.compliance.identity.verified).toBe(false);
    expect(model.compliance.humanity.proven).toBe(false);
    expect(model.compliance.policy.checks.sybilResistant).toBe(false);
  });
});
