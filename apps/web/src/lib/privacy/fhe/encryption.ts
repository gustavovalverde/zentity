import "server-only";

import crypto from "node:crypto";

import { after } from "next/server";

import {
  getAccountIdentity,
  loadIdentityBundleByUserId,
  updateIdentityBundleFheStatus,
} from "@/lib/db/queries/identity";
import {
  getEncryptedAttributeTypesByUserId,
  getLatestEncryptedAttributeByUserAndType,
  insertEncryptedAttribute,
} from "@/lib/db/queries/privacy";
import {
  complianceOnchainTier,
  isFheComplete,
} from "@/lib/identity/verification/compliance";
import { getComplianceStatus } from "@/lib/identity/verification/read-model";
import { logger } from "@/lib/logging/logger";
import { hashIdentifier, withSpan } from "@/lib/observability/telemetry";
import { runSecretBlobTransaction } from "@/lib/privacy/secrets/uploads.server";

import { encryptBatchFhe, FheServiceError } from "./backend";

interface FheEncryptionSchedule {
  /** Full DOB as days since 1900-01-01 (UTC) */
  dobDays?: number | null | undefined;
  flowId?: string | undefined;
  /** Synthetic liveness score for non-OCR paths (e.g. chip NFC = 1.0) */
  livenessScore?: number | null | undefined;
  reason?: string | undefined;
  requestId?: string | undefined;
  userId: string;
}

const activeFheJobs = new Set<string>();
const pendingContexts = new Map<
  string,
  Omit<FheEncryptionSchedule, "userId">
>();

/**
 * Transient DOB cache — survives across FHE encryption attempts.
 *
 * dobDays is the only FHE attribute never persisted to the DB (privacy).
 * If encryption fails on the first attempt, dobDays would be lost because
 * pendingContexts is consumed before runFheEncryption executes.
 * This cache preserves dobDays until encryption succeeds.
 */
const transientDobDays = new Map<string, number>();
const transientDobDaysTtl = new Map<string, ReturnType<typeof setTimeout>>();
const TRANSIENT_DOB_TTL_MS = 5 * 60 * 1000; // 5 minutes

function shouldEncryptWithKey(
  existing: { keyId: string | null } | null,
  keyId: string
): boolean {
  if (!existing) {
    return true;
  }
  if (existing.keyId && existing.keyId !== keyId) {
    return true;
  }
  if (!existing.keyId && keyId) {
    return true;
  }
  return false;
}

async function runFheEncryption(
  userId: string,
  context: Omit<FheEncryptionSchedule, "userId"> | undefined
): Promise<void> {
  await withSpan(
    "fhe.encryption_job",
    {
      "identity.user_id_hash": hashIdentifier(userId),
      "fhe.reason": context?.reason,
    },
    async (span) => {
      const bundle = await loadIdentityBundleByUserId(userId);
      const keyId = bundle?.fheKeyId ?? null;
      if (!keyId) {
        span.setAttribute("fhe.key_missing", true);
        return;
      }

      span.setAttribute("fhe.key_id_hash", hashIdentifier(keyId));

      const accountIdentity = await getAccountIdentity(userId);
      const verification = accountIdentity.effectiveVerification;

      // dobDays is never persisted to DB (privacy). Resolve from context first,
      // then fall back to transient cache (survives across FHE retry attempts).
      const dobDays =
        typeof context?.dobDays === "number"
          ? context.dobDays
          : (transientDobDays.get(userId) ?? null);
      const livenessScore =
        verification?.livenessScore ?? context?.livenessScore ?? undefined;

      const verificationStatus = await getComplianceStatus(userId);
      const complianceLevel = verificationStatus.identity.verified
        ? complianceOnchainTier(verificationStatus)
        : null;

      // Parallelize independent attribute lookups
      const [existingDobDays, existingLivenessScore, existingCompliance] =
        await Promise.all([
          getLatestEncryptedAttributeByUserAndType(userId, "dob_days"),
          getLatestEncryptedAttributeByUserAndType(userId, "liveness_score"),
          getLatestEncryptedAttributeByUserAndType(userId, "compliance_level"),
        ]);

      // DOB days: bounded integer (base 1900-01-01).
      const hasDobDaysValue =
        typeof dobDays === "number" &&
        Number.isInteger(dobDays) &&
        dobDays >= 0 &&
        dobDays <= 150_000;

      const shouldEncryptDobDays =
        hasDobDaysValue && shouldEncryptWithKey(existingDobDays, keyId);
      const shouldEncryptLivenessScore =
        typeof livenessScore === "number" &&
        Number.isFinite(livenessScore) &&
        shouldEncryptWithKey(existingLivenessScore, keyId);
      const shouldEncryptCompliance =
        complianceLevel !== null &&
        shouldEncryptWithKey(existingCompliance, keyId);

      span.setAttribute("fhe.request_dob_days", shouldEncryptDobDays);
      span.setAttribute(
        "fhe.request_liveness_score",
        shouldEncryptLivenessScore
      );
      span.setAttribute(
        "fhe.request_compliance_level",
        shouldEncryptCompliance
      );

      const needsEncryption =
        shouldEncryptDobDays ||
        shouldEncryptLivenessScore ||
        shouldEncryptCompliance;

      if (!needsEncryption) {
        const missingInputs = !(hasDobDaysValue || existingDobDays);
        await updateIdentityBundleFheStatus({
          userId,
          fheStatus:
            verificationStatus.identity.verified && !missingInputs
              ? "complete"
              : "pending",
          fheError: null,
          fheKeyId: keyId,
        });
        span.setAttribute("fhe.encryption_skipped", true);
        span.setAttribute("fhe.inputs_missing", missingInputs);
        return;
      }

      const started = await updateIdentityBundleFheStatus({
        userId,
        fheStatus: "pending",
        fheError: null,
        fheKeyId: keyId,
      });
      if (!started) {
        return;
      }

      const startTime = Date.now();
      try {
        const result = await encryptBatchFhe({
          keyId,
          dobDays: shouldEncryptDobDays ? (dobDays ?? undefined) : undefined,
          livenessScore: shouldEncryptLivenessScore ? livenessScore : undefined,
          complianceLevel: shouldEncryptCompliance
            ? complianceLevel
            : undefined,
          requestId: context?.requestId,
          flowId: context?.flowId,
        });
        const durationMs = Date.now() - startTime;

        const savedDobDays = await runSecretBlobTransaction(async (tx) => {
          const current = await loadIdentityBundleByUserId(userId, tx);
          if (current?.fheKeyId !== keyId) {
            return false;
          }

          const attributes = [
            ["dob_days", shouldEncryptDobDays, result.dobDaysCiphertext],
            [
              "liveness_score",
              shouldEncryptLivenessScore,
              result.livenessScoreCiphertext,
            ],
            [
              "compliance_level",
              shouldEncryptCompliance,
              result.complianceLevelCiphertext,
            ],
          ] as const;
          const missingCiphertexts: string[] = [];
          for (const [attributeType, requested, ciphertext] of attributes) {
            if (!requested) {
              continue;
            }
            if (!ciphertext) {
              missingCiphertexts.push(attributeType);
              continue;
            }
            await insertEncryptedAttribute(
              {
                id: crypto.randomUUID(),
                userId,
                source: "web2_tfhe",
                attributeType,
                ciphertext: Buffer.from(ciphertext),
                keyId,
                encryptionTimeMs: durationMs,
              },
              tx
            );
          }

          const incomplete = missingCiphertexts.length > 0;
          const finalAttributeTypes = await getEncryptedAttributeTypesByUserId(
            userId,
            tx
          );
          const completionStatus =
            verificationStatus.identity.verified &&
            isFheComplete(finalAttributeTypes)
              ? "complete"
              : "pending";
          await updateIdentityBundleFheStatus(
            {
              userId,
              fheStatus: incomplete ? "error" : completionStatus,
              fheError: incomplete ? "fhe_encryption_failed" : null,
              fheKeyId: keyId,
            },
            tx
          );
          if (incomplete) {
            span.setAttribute("fhe.missing_ciphertexts", missingCiphertexts);
          }
          span.setAttribute("fhe.encryption_ms", durationMs);
          return Boolean(shouldEncryptDobDays && result.dobDaysCiphertext);
        });
        if (savedDobDays) {
          transientDobDays.delete(userId);
          clearTimeout(transientDobDaysTtl.get(userId));
          transientDobDaysTtl.delete(userId);
        }
      } catch (error) {
        const isHttp =
          error instanceof FheServiceError && error.kind === "http";
        const issue = isHttp
          ? "fhe_encryption_failed"
          : "fhe_service_unavailable";
        await updateIdentityBundleFheStatus({
          userId,
          fheStatus: "error",
          fheError: issue,
          fheKeyId: keyId,
        });
        span.setAttribute("fhe.encryption_error", issue);
        if (error instanceof Error) {
          span.recordException(error);
        }
        logger.warn(
          {
            error: error instanceof Error ? error.message : String(error),
            userId: hashIdentifier(userId),
            issue,
          },
          "FHE encryption job failed"
        );
      }
    }
  );
}

export function scheduleFheEncryption(args: FheEncryptionSchedule): void {
  if (typeof args.dobDays === "number") {
    transientDobDays.set(args.userId, args.dobDays);
    clearTimeout(transientDobDaysTtl.get(args.userId));
    transientDobDaysTtl.set(
      args.userId,
      setTimeout(() => {
        transientDobDays.delete(args.userId);
        transientDobDaysTtl.delete(args.userId);
      }, TRANSIENT_DOB_TTL_MS)
    );
  }
  const existing = pendingContexts.get(args.userId);
  pendingContexts.set(args.userId, {
    requestId: args.requestId ?? existing?.requestId,
    flowId: args.flowId ?? existing?.flowId,
    reason: args.reason ?? existing?.reason,
    dobDays: args.dobDays ?? existing?.dobDays,
    livenessScore: args.livenessScore ?? existing?.livenessScore,
  });
  if (activeFheJobs.has(args.userId)) {
    return;
  }
  activeFheJobs.add(args.userId);
  after(async () => {
    try {
      while (pendingContexts.has(args.userId)) {
        const context = pendingContexts.get(args.userId);
        pendingContexts.delete(args.userId);
        await runFheEncryption(args.userId, context);
      }
    } catch (error) {
      logger.warn(
        {
          error: error instanceof Error ? error.message : String(error),
          userId: hashIdentifier(args.userId),
        },
        "FHE encryption scheduler failed"
      );
    } finally {
      activeFheJobs.delete(args.userId);
    }
  });
}
