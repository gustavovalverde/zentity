/**
 * Verification read model.
 *
 * Single function all consumers call to get a user's verification state.
 * Reads from the materialized verification_checks table plus supplementary
 * tables for bundle, FHE, vault, attestation, and humanity status.
 */
import "server-only";

import { and, eq } from "drizzle-orm";
import { cache } from "react";

import { db } from "@/lib/db/connection";
import {
  attestationDisplayStatus,
  getCurrentBlockchainAttestations,
} from "@/lib/db/queries/attestation";
import { listActiveHumanityCredentials } from "@/lib/db/queries/humanity";
import {
  hasProfileSecret,
  isChipVerified,
  loadAccountIdentity,
} from "@/lib/db/queries/identity";
import {
  getEncryptedAttributeTypesByUserId,
  getLatestSignedClaimByUserTypeAndVerification,
} from "@/lib/db/queries/privacy";
import { proofArtifacts, verificationChecks } from "@/lib/db/schema/privacy";
import { currentVerificationStatus } from "@/lib/identity/validity/freshness-deadline";

import {
  type ComplianceResult,
  complianceOnchainTier,
  deriveComplianceFromChecks,
  isFheComplete,
  type VerificationMethod,
} from "./compliance";
import { selectLatestCompleteOcrProofRows } from "./ocr-completeness";

// ─── Types ─────────────────────────────────────────────────────────

export interface VerificationCheck {
  checkType: string;
  evidenceRef: string | null;
  passed: boolean;
  source: string;
}

export interface ProofSummary {
  createdAt: string;
  proofHash: string;
  proofSystem: string;
  proofType: string;
  verified: boolean;
}

interface GroupedIdentityCredential {
  credentialId: string;
  isEffective: boolean;
  method: "ocr" | "nfc_chip";
  status: "pending" | "verified" | "failed" | "revoked";
  supersededAt?: string | null;
  supersededByVerificationId?: string | null;
  verifiedAt: string | null;
}

interface HumanityCredentialSummary {
  attachedAt: string;
  expiresAt: string | null;
  provider: string;
  providerSubjectKind: string;
}

export interface VerificationReadModel {
  bundle: {
    exists: boolean;
    fheKeyId: string | null;
    policyVersion: string | null;
    attestationExpiresAt: string | null;
    verificationExpiresAt: string | null;
    updatedAt: string | null;
    validityStatus: "pending" | "verified" | "failed" | "revoked" | "stale";
  };

  checks: VerificationCheck[];

  compliance: ComplianceResult;

  fhe: {
    complete: boolean;
    attributeTypes: string[];
  };
  groupedIdentity: {
    effectiveVerificationId: string | null;
    credentials: GroupedIdentityCredential[];
  };
  /** Active humanity credentials for the user (provider list, no nullifiers). */
  humanityCredentials: HumanityCredentialSummary[];
  issuerCountry: string | null;
  method: VerificationMethod;
  needsDocumentReprocessing: boolean;

  onChainAttested: boolean;
  proofs: ProofSummary[];

  vault: {
    hasProfileSecret: boolean;
  };
  verificationId: string | null;
  verifiedAt: string | null;
}

// ─── DB queries ─────────────────────────────────────────────────────

async function getChecksByVerificationId(
  verificationId: string
): Promise<VerificationCheck[]> {
  return await db
    .select({
      checkType: verificationChecks.checkType,
      passed: verificationChecks.passed,
      source: verificationChecks.source,
      evidenceRef: verificationChecks.evidenceRef,
    })
    .from(verificationChecks)
    .where(eq(verificationChecks.verificationId, verificationId))
    .all();
}

async function getProofSummaries(
  userId: string,
  verificationId: string,
  method: "ocr" | "nfc_chip"
): Promise<ProofSummary[]> {
  const rows = await db
    .select({
      proofSystem: proofArtifacts.proofSystem,
      proofType: proofArtifacts.proofType,
      proofHash: proofArtifacts.proofHash,
      proofSessionId: proofArtifacts.proofSessionId,
      policyVersion: proofArtifacts.policyVersion,
      verified: proofArtifacts.verified,
      createdAt: proofArtifacts.createdAt,
    })
    .from(proofArtifacts)
    .where(
      and(
        eq(proofArtifacts.userId, userId),
        eq(proofArtifacts.verificationId, verificationId),
        eq(proofArtifacts.verified, true)
      )
    )
    .all();

  const selectedRows =
    method === "ocr" ? selectLatestCompleteOcrProofRows(rows) : rows;

  return selectedRows.map((r) => ({
    proofSystem: r.proofSystem,
    proofType: r.proofType,
    proofHash: r.proofHash,
    verified: r.verified ?? false,
    createdAt: r.createdAt,
  }));
}

interface OcrClaimData {
  claimHashes?: {
    age?: string | null;
    docValidity?: string | null;
    nationality?: string | null;
  };
}

async function checkNeedsReprocessing(
  userId: string,
  verificationId: string
): Promise<boolean> {
  const ocrClaim = await getLatestSignedClaimByUserTypeAndVerification(
    userId,
    "ocr_result",
    verificationId
  );

  if (!ocrClaim) {
    return false;
  }

  try {
    const payload = JSON.parse(ocrClaim.claimPayload) as OcrClaimData;
    const hashes = payload.claimHashes;
    return !(hashes?.age && hashes?.docValidity && hashes?.nationality);
  } catch {
    return true;
  }
}

// ─── Empty model ────────────────────────────────────────────────────

type BundleData = Awaited<ReturnType<typeof loadAccountIdentity>>["bundle"];

function buildBundle(
  bundle: BundleData,
  verificationExpiresAt: string | null
): VerificationReadModel["bundle"] {
  const snapshot = {
    verificationExpiresAt,
    validityStatus: bundle?.validityStatus ?? null,
  };
  return {
    exists: bundle !== null,
    fheKeyId: bundle?.fheKeyId ?? null,
    policyVersion: bundle?.policyVersion ?? null,
    attestationExpiresAt: bundle?.attestationExpiresAt ?? null,
    verificationExpiresAt,
    updatedAt: bundle?.updatedAt ?? null,
    validityStatus: currentVerificationStatus(snapshot),
  };
}

function isHumanityUsable(hasActive: boolean, bundle: BundleData): boolean {
  return hasActive && bundle?.validityStatus !== "revoked";
}

function buildEmptyModel(args: {
  attested: boolean;
  bundle: BundleData;
  fheTypes: string[];
  groupedIdentity: VerificationReadModel["groupedIdentity"];
  humanityCredentials: HumanityCredentialSummary[];
  humanityUsable: boolean;
  profileExists: boolean;
  verificationExpiresAt: string | null;
}): VerificationReadModel {
  const compliance = deriveComplianceFromChecks(
    [],
    null,
    null,
    args.humanityUsable
  );

  return {
    method: null,
    verificationId: null,
    verifiedAt: null,
    issuerCountry: null,
    compliance,
    checks: [],
    proofs: [],
    bundle: buildBundle(args.bundle, args.verificationExpiresAt),
    fhe: {
      complete: isFheComplete(args.fheTypes, null),
      attributeTypes: args.fheTypes,
    },
    vault: { hasProfileSecret: args.profileExists },
    onChainAttested: args.attested,
    needsDocumentReprocessing: false,
    groupedIdentity: args.groupedIdentity,
    humanityCredentials: args.humanityCredentials,
  };
}

function buildGroupedIdentity(
  accountIdentity: Awaited<ReturnType<typeof loadAccountIdentity>>
): VerificationReadModel["groupedIdentity"] {
  const effectiveVerificationId =
    accountIdentity.effectiveVerification?.id ?? null;

  return {
    effectiveVerificationId,
    credentials: accountIdentity.groupedCredentials.map((credential) => ({
      credentialId: credential.id,
      method: credential.method,
      status: credential.status,
      supersededAt: credential.supersededAt ?? null,
      supersededByVerificationId: credential.supersededByVerificationId ?? null,
      verifiedAt: credential.verifiedAt ?? null,
      isEffective: credential.id === effectiveVerificationId,
    })),
  };
}

// ─── Main read function ─────────────────────────────────────────────

export async function loadVerificationReadModel(
  userId: string,
  activeHumanity = listActiveHumanityCredentials(userId, db)
): Promise<VerificationReadModel> {
  // Batch 1: independent queries
  const [accountIdentity, profileExists, attestations, humanityRows] =
    await Promise.all([
      loadAccountIdentity(userId),
      hasProfileSecret(userId),
      getCurrentBlockchainAttestations(userId),
      activeHumanity,
    ]);

  const verification = accountIdentity.effectiveVerification;
  const bundle = accountIdentity.bundle;
  const fheTypes = bundle?.fheKeyId
    ? await getEncryptedAttributeTypesByUserId(userId, {
        keyId: bundle.fheKeyId,
      })
    : [];
  const groupedIdentity = buildGroupedIdentity(accountIdentity);
  const humanityCredentials: HumanityCredentialSummary[] = humanityRows.map(
    (row) => ({
      provider: row.provider,
      providerSubjectKind: row.providerSubjectKind,
      attachedAt: row.attachedAt,
      expiresAt: row.expiresAt ?? null,
    })
  );
  const humanityUsable = isHumanityUsable(humanityRows.length > 0, bundle);

  if (!verification) {
    return buildEmptyModel({
      bundle,
      fheTypes,
      profileExists,
      attested: false,
      groupedIdentity,
      humanityCredentials,
      humanityUsable,
      verificationExpiresAt: accountIdentity.verificationExpiresAt,
    });
  }

  const verificationId = verification.id;
  const chipVerified = isChipVerified(verification);
  const method: "ocr" | "nfc_chip" = chipVerified ? "nfc_chip" : "ocr";

  // Batch 2: verification-dependent queries
  const secondBatch = [
    getChecksByVerificationId(verificationId),
    getProofSummaries(userId, verificationId, method),
  ] as const;
  // OCR-only: check if document needs reprocessing
  const reprocessPromise =
    method === "ocr"
      ? checkNeedsReprocessing(userId, verificationId)
      : Promise.resolve(false);

  const [storedChecks, proofs, needsDocumentReprocessing] = await Promise.all([
    ...secondBatch,
    reprocessPromise,
  ]);

  const currentBundle = buildBundle(
    bundle,
    accountIdentity.verificationExpiresAt
  );
  const isCurrent = currentBundle.validityStatus === "verified";
  const checks = isCurrent
    ? storedChecks.map((check) =>
        check.checkType === "sybil_resistant" &&
        check.source === "humanity_signal" &&
        !humanityUsable
          ? { ...check, passed: false }
          : check
      )
    : [];
  const compliance = deriveComplianceFromChecks(
    checks,
    isCurrent ? method : null,
    isCurrent ? verification.birthYearOffset : null,
    humanityUsable
  );

  return {
    method,
    verificationId,
    verifiedAt: verification.verifiedAt ?? null,
    issuerCountry: verification.issuerCountry ?? null,
    compliance,
    checks,
    proofs,
    bundle: currentBundle,
    fhe: {
      complete: isFheComplete(fheTypes, method),
      attributeTypes: fheTypes,
    },
    vault: { hasProfileSecret: profileExists },
    onChainAttested:
      isCurrent &&
      complianceOnchainTier(compliance) > 0 &&
      attestations.some(
        (attestation) =>
          attestation.issuedVerificationId === verificationId &&
          attestationDisplayStatus(attestation) === "confirmed"
      ),
    needsDocumentReprocessing:
      compliance.policy.checks.documentVerified && needsDocumentReprocessing,
    groupedIdentity,
    humanityCredentials,
  };
}

export const getVerificationReadModel = cache((userId: string) =>
  loadVerificationReadModel(userId)
);

export function currentIdentityStrength(
  model: VerificationReadModel
): ComplianceResult["identity"]["strength"] {
  return model.bundle.validityStatus === "verified"
    ? model.compliance.identity.strength
    : "none";
}

/**
 * Convenience accessor for callers that only need the compliance projection.
 * Replaces the legacy `getComplianceStatus` and ensures a single source of
 * truth: there is no separate raw-query path.
 */
export const getComplianceStatus = cache(async function getComplianceStatus(
  userId: string
): Promise<ComplianceResult> {
  return (await getVerificationReadModel(userId)).compliance;
});
