import "server-only";

import type { FheStatus } from "@/lib/db/schema/identity";

import { and, eq, sql } from "drizzle-orm";
import { revalidateTag } from "next/cache";
import { after } from "next/server";

import {
  computeClaimHash,
  getDocumentHashField,
} from "@/lib/blockchain/attestation/claim-hash";
import { ISSUER_ID, POLICY_VERSION } from "@/lib/blockchain/attestation/policy";
import { db } from "@/lib/db/connection";
import {
  dedupKeyExistsForOtherUser,
  deleteIdentityDraft,
  getIdentityBundleByUserId,
  getIdentityDraftById,
  getIdentityVerificationJobById,
  getVerificationById,
  reconcileIdentityBundle,
  updateIdentityBundleFheStatus,
  updateIdentityDraft,
  updateIdentityVerificationJobStatus,
  upsertIdentityBundle,
  upsertVerification,
} from "@/lib/db/queries/identity";
import { insertSignedClaim } from "@/lib/db/queries/privacy";
import { identityVerificationJobs } from "@/lib/db/schema/identity";
import {
  ANTISPOOF_LIVE_THRESHOLD,
  ANTISPOOF_REAL_THRESHOLD,
  FACE_MATCH_MIN_CONFIDENCE,
} from "@/lib/identity/liveness/thresholds";
import { recordValidityTransition } from "@/lib/identity/validity/transition";
import { logError } from "@/lib/logging/error-logger";
import { logger } from "@/lib/logging/logger";
import { hashIdentifier, withSpan } from "@/lib/observability/telemetry";
import { signAttestationClaim } from "@/lib/privacy/zk/attestation-claims";

/**
 * Invalidate cached verification status for a user. Call after successful
 * verification or proof storage. Uses 'max' profile for stale-while-revalidate.
 */
export function invalidateVerificationCache(userId: string) {
  try {
    revalidateTag(`user-verification-${userId}`, "max");
  } catch {
    // Ignore when running outside Next.js request/route context (tests, scripts).
  }
}

export interface VerifyIdentityResponse {
  error?: string;
  fheErrors?: Array<{
    operation: string;
    issue: string;
    kind: string;
    status?: number;
    message?: string;
    bodyText?: string;
  }>;
  fheStatus?: FheStatus;
  issues: string[];

  processingTimeMs: number;

  results: {
    documentProcessed: boolean;
    documentType?: string;
    documentOrigin?: string;
    isDocumentValid: boolean;
    livenessPassed: boolean;
    faceMatched: boolean;
    isDuplicateDocument: boolean;
    ageProofGenerated: boolean;
    docValidityProofGenerated: boolean;
    nationalityCommitmentGenerated: boolean;
    countryCodeEncrypted: boolean;
    livenessScoreEncrypted: boolean;
  };
  success: boolean;

  transientData?: {
    fullName?: string;
    firstName?: string;
    lastName?: string;
    documentNumber?: string;
    dateOfBirth?: string;
  };
  verificationId?: string | null;
  verified: boolean;
}

const activeIdentityJobs = new Set<string>();

export function scheduleIdentityJob(jobId: string): void {
  if (activeIdentityJobs.has(jobId)) {
    return;
  }
  activeIdentityJobs.add(jobId);
  after(async () => {
    try {
      await processIdentityVerificationJob(jobId);
    } finally {
      activeIdentityJobs.delete(jobId);
    }
  });
}

function processIdentityVerificationJob(jobId: string): Promise<void> {
  return withSpan(
    "identity.finalize_job",
    {
      "identity.job_id_hash": hashIdentifier(jobId),
    },
    async (span) => {
      const claimTime = new Date().toISOString();
      await db
        .update(identityVerificationJobs)
        .set({
          status: "running",
          startedAt: claimTime,
          attempts: sql`${identityVerificationJobs.attempts} + 1`,
        })
        .where(
          and(
            eq(identityVerificationJobs.id, jobId),
            eq(identityVerificationJobs.status, "queued")
          )
        )
        .run();

      const job = await getIdentityVerificationJobById(jobId);
      if (job?.status !== "running" || job.startedAt !== claimTime) {
        span.setAttribute("identity.job_skipped", true);
        return;
      }

      span.setAttribute("identity.job_id", job.id);
      span.setAttribute("identity.user_id_hash", hashIdentifier(job.userId));
      span.setAttribute("identity.draft_id_hash", hashIdentifier(job.draftId));
      span.setAttribute("identity.fhe_key_present", Boolean(job.fheKeyId));

      const startTime = Date.now();
      const issues: string[] = [];
      const finishedAt = new Date().toISOString();

      try {
        const draft = await getIdentityDraftById(job.draftId);
        if (!draft) {
          await updateIdentityVerificationJobStatus({
            jobId,
            status: "error",
            error: "Identity draft not found",
            finishedAt: new Date().toISOString(),
          });
          span.setAttribute("identity.draft_missing", true);
          return;
        }

        const verificationId = draft.verificationId;
        const documentProcessed = Boolean(draft.documentProcessed);
        const isDocumentValid = Boolean(draft.isDocumentValid);
        const isDuplicateDocument = Boolean(draft.isDuplicateDocument);
        const livenessPassed =
          (draft.antispoofScore ?? 0) >= ANTISPOOF_REAL_THRESHOLD &&
          (draft.liveScore ?? 0) >= ANTISPOOF_LIVE_THRESHOLD;
        const faceMatchPassed =
          (draft.faceMatchConfidence ?? 0) >= FACE_MATCH_MIN_CONFIDENCE;

        span.setAttribute("identity.document_processed", documentProcessed);
        span.setAttribute("identity.document_valid", isDocumentValid);
        span.setAttribute("identity.document_duplicate", isDuplicateDocument);
        span.setAttribute("identity.liveness_passed", livenessPassed);
        span.setAttribute("identity.face_match_passed", faceMatchPassed);

        if (!documentProcessed) {
          issues.push("document_processing_failed");
        }
        if (documentProcessed && !isDocumentValid) {
          issues.push("document_invalid");
        }
        if (isDuplicateDocument) {
          issues.push("duplicate_document");
        }
        if (!livenessPassed) {
          issues.push("liveness_failed");
        }
        if (!faceMatchPassed) {
          issues.push("face_match_failed");
        }

        // Resolve documentHash and documentHashField from the verification record
        let documentHashField = draft.documentHashField ?? null;
        const verificationRecord = await getVerificationById(verificationId);

        const documentHash = verificationRecord?.documentHash ?? null;
        const dedupKey = verificationRecord?.dedupKey ?? null;

        if (!documentHashField && documentHash) {
          try {
            documentHashField = await getDocumentHashField(documentHash);
            await updateIdentityDraft(draft.id, { documentHashField });
          } catch (error) {
            logger.error(
              { error: String(error), jobId, documentHash },
              "Failed to generate document hash field in finalize job"
            );
            issues.push("document_hash_field_failed");
          }
        }

        const issuedAt = new Date().toISOString();
        let ocrClaimSigned = false;
        if (documentProcessed && documentHash && documentHashField) {
          try {
            const claimHashes = {
              age: draft.ageClaimHash ?? null,
              docValidity: draft.docValidityClaimHash ?? null,
              nationality: draft.nationalityClaimHash ?? null,
            };

            const ocrClaimPayload = {
              type: "ocr_result" as const,
              userId: job.userId,
              issuedAt,
              version: 1,
              policyVersion: POLICY_VERSION,
              documentHash,
              documentHashField,
              data: {
                documentType: verificationRecord?.documentType ?? null,
                issuerCountry: verificationRecord?.issuerCountry ?? null,
                confidence: verificationRecord?.confidenceScore ?? null,
                claimHashes,
              },
            };

            const ocrSignature = await signAttestationClaim(ocrClaimPayload);
            await insertSignedClaim({
              id: crypto.randomUUID(),
              userId: job.userId,
              verificationId,
              claimType: ocrClaimPayload.type,
              claimPayload: JSON.stringify(ocrClaimPayload),
              signature: ocrSignature,
              issuedAt,
            });
            ocrClaimSigned = true;
          } catch (error) {
            logger.error(
              { error: String(error), jobId, userId: job.userId },
              "Failed to sign OCR claim in finalize job"
            );
            issues.push("signed_ocr_claim_failed");
          }
        }

        let livenessClaimSigned = false;
        if (
          typeof draft.antispoofScore === "number" &&
          typeof draft.liveScore === "number"
        ) {
          try {
            const antispoofScoreFixed = Math.round(
              draft.antispoofScore * 10_000
            );
            const liveScoreFixed = Math.round(draft.liveScore * 10_000);

            const livenessClaimPayload = {
              type: "liveness_score" as const,
              userId: job.userId,
              issuedAt,
              version: 1,
              policyVersion: POLICY_VERSION,
              documentHash,
              documentHashField,
              data: {
                antispoofScore: draft.antispoofScore,
                liveScore: draft.liveScore,
                passed: livenessPassed,
                antispoofScoreFixed,
                liveScoreFixed,
              },
            };

            const livenessSignature =
              await signAttestationClaim(livenessClaimPayload);
            await insertSignedClaim({
              id: crypto.randomUUID(),
              userId: job.userId,
              verificationId,
              claimType: livenessClaimPayload.type,
              claimPayload: JSON.stringify(livenessClaimPayload),
              signature: livenessSignature,
              issuedAt,
            });
            livenessClaimSigned = true;
          } catch (error) {
            logger.error(
              { error: String(error), jobId, userId: job.userId },
              "Failed to sign liveness claim in finalize job"
            );
            issues.push("signed_liveness_claim_failed");
          }
        }

        let faceMatchClaimSigned = false;
        if (
          typeof draft.faceMatchConfidence === "number" &&
          documentHashField
        ) {
          try {
            const confidenceFixed = Math.round(
              draft.faceMatchConfidence * 10_000
            );
            const thresholdFixed = Math.round(
              FACE_MATCH_MIN_CONFIDENCE * 10_000
            );
            const claimHash = await computeClaimHash({
              value: confidenceFixed,
              documentHashField,
            });

            const faceMatchClaimPayload = {
              type: "face_match_score" as const,
              userId: job.userId,
              issuedAt,
              version: 1,
              policyVersion: POLICY_VERSION,
              documentHash,
              documentHashField,
              data: {
                confidence: draft.faceMatchConfidence,
                confidenceFixed,
                thresholdFixed,
                passed: faceMatchPassed,
                claimHash,
              },
            };

            const faceMatchSignature = await signAttestationClaim(
              faceMatchClaimPayload
            );
            await insertSignedClaim({
              id: crypto.randomUUID(),
              userId: job.userId,
              verificationId,
              claimType: faceMatchClaimPayload.type,
              claimPayload: JSON.stringify(faceMatchClaimPayload),
              signature: faceMatchSignature,
              issuedAt,
            });
            faceMatchClaimSigned = true;
          } catch (error) {
            logger.error(
              {
                error: error instanceof Error ? error.message : String(error),
                stack: error instanceof Error ? error.stack : undefined,
                jobId,
                userId: job.userId,
                faceMatchConfidence: draft.faceMatchConfidence,
                documentHashField,
              },
              "Failed to sign face match claim in finalize job"
            );
            issues.push("signed_face_match_claim_failed");
          }
        }

        const countryCodeEncrypted = false;
        const livenessScoreEncrypted = false;
        const existingBundle = await getIdentityBundleByUserId(job.userId);
        const effectiveFheKeyId = existingBundle?.fheKeyId;
        const fheStatus: FheStatus = "pending";
        if (!effectiveFheKeyId) {
          issues.push("fhe_key_missing");
        }

        const duplicateDocumentDetected =
          isDuplicateDocument ||
          (dedupKey
            ? await dedupKeyExistsForOtherUser(dedupKey, job.userId)
            : false);

        if (duplicateDocumentDetected && !isDuplicateDocument) {
          issues.push("duplicate_document");
        }

        const verified =
          documentProcessed &&
          isDocumentValid &&
          livenessPassed &&
          faceMatchPassed &&
          !duplicateDocumentDetected;

        const missingProofPrerequisites: string[] = [];
        if (verified) {
          if (!documentHash) {
            missingProofPrerequisites.push("document_hash_missing");
          }
          if (!documentHashField) {
            missingProofPrerequisites.push("document_hash_field_missing");
          }
          if (!ocrClaimSigned) {
            missingProofPrerequisites.push("signed_ocr_claim_missing");
          }
          if (!livenessClaimSigned) {
            missingProofPrerequisites.push("signed_liveness_claim_missing");
          }
          if (!faceMatchClaimSigned) {
            missingProofPrerequisites.push("signed_face_match_claim_missing");
          }
        }

        if (missingProofPrerequisites.length > 0) {
          const errorMessage = missingProofPrerequisites.some((issue) =>
            issue.startsWith("document_hash")
          )
            ? "Verification finalization is missing the document commitment required for privacy proofs. Please retry the document step."
            : "Verification finalization did not produce the signed claims required for privacy proofs. Please retry verification.";

          logger.error(
            {
              jobId,
              userId: job.userId,
              verificationId,
              missingProofPrerequisites,
              issues,
            },
            "Finalize job completed without mandatory proof prerequisites"
          );

          await updateIdentityVerificationJobStatus({
            jobId,
            status: "error",
            error: errorMessage,
            finishedAt,
          });
          span.setAttribute("identity.job_error", true);
          span.setAttribute(
            "identity.missing_proof_prerequisites",
            missingProofPrerequisites.join(",")
          );
          return;
        }

        const bundleStatus = ((): "pending" | "verified" | "failed" => {
          if (verified) {
            return "verified";
          }
          if (documentProcessed) {
            return "failed";
          }
          return "pending";
        })();
        if (documentProcessed && verificationId) {
          try {
            await db.transaction(async (tx) => {
              await upsertVerification(
                {
                  id: verificationId,
                  userId: job.userId,
                  method: "ocr",
                  status: verified ? "verified" : "failed",
                  documentHash: duplicateDocumentDetected
                    ? null
                    : (documentHash ?? null),
                  livenessScore: draft.antispoofScore ?? null,
                  verifiedAt: verified ? new Date().toISOString() : null,
                },
                tx
              );

              await upsertIdentityBundle(
                {
                  userId: job.userId,
                  validityStatus: bundleStatus,
                  issuerId: ISSUER_ID,
                  policyVersion: POLICY_VERSION,
                },
                tx
              );
              if (effectiveFheKeyId) {
                await updateIdentityBundleFheStatus(
                  {
                    userId: job.userId,
                    fheKeyId: effectiveFheKeyId,
                    fheStatus,
                  },
                  tx
                );
              }
              const reconcileResult = await reconcileIdentityBundle(
                job.userId,
                tx
              );
              let eventKind: "verified" | "failed" | "superseded" = "failed";
              if (verified) {
                eventKind = reconcileResult.credentialSuperseded
                  ? "superseded"
                  : "verified";
              }

              await recordValidityTransition({
                executor: tx,
                userId: job.userId,
                verificationId,
                eventKind,
                source: "system",
                occurredAt: finishedAt,
              });
            });
          } catch (error) {
            logger.error(
              {
                error: String(error),
                jobId,
                userId: job.userId,
                verificationId,
              },
              "Failed to upsert verification in finalize job"
            );
            issues.push("failed_to_upsert_verification");
          }
        } else {
          await upsertIdentityBundle({
            userId: job.userId,
            validityStatus: bundleStatus,
            issuerId: ISSUER_ID,
            policyVersion: POLICY_VERSION,
          });
          if (effectiveFheKeyId) {
            await updateIdentityBundleFheStatus({
              userId: job.userId,
              fheKeyId: effectiveFheKeyId,
              fheStatus,
            });
          }
        }

        invalidateVerificationCache(job.userId);

        // Delete draft after successful promotion
        if (verified) {
          try {
            await deleteIdentityDraft(draft.id);
          } catch (error) {
            logger.warn(
              { error: String(error), draftId: draft.id },
              "Failed to delete draft after finalization"
            );
          }
        }

        const resultPayload = {
          success: true,
          verified,
          verificationId,
          results: {
            documentProcessed,
            documentType: verificationRecord?.documentType ?? undefined,
            documentOrigin: verificationRecord?.issuerCountry ?? undefined,
            isDocumentValid,
            livenessPassed,
            faceMatched: faceMatchPassed,
            isDuplicateDocument: duplicateDocumentDetected,
            ageProofGenerated: false,
            docValidityProofGenerated: false,
            nationalityCommitmentGenerated: Boolean(draft.nationalityClaimHash),
            countryCodeEncrypted,
            livenessScoreEncrypted,
          },
          fheStatus,
          fheErrors: undefined,
          processingTimeMs: Date.now() - startTime,
          issues,
        };

        await updateIdentityVerificationJobStatus({
          jobId,
          status: "complete",
          result: JSON.stringify(resultPayload),
          finishedAt,
        });

        span.setAttribute("identity.verified", verified);
        span.setAttribute("identity.fhe_status", fheStatus);
        span.setAttribute("identity.issue_count", issues.length);
        span.setAttribute("identity.processing_ms", Date.now() - startTime);
      } catch (error) {
        logError(error, { operation: "identity/job-processor", path: jobId });
        await updateIdentityVerificationJobStatus({
          jobId,
          status: "error",
          error: "Verification processing failed",
          finishedAt,
        });
        span.setAttribute("identity.job_error", true);
      }
    }
  );
}
