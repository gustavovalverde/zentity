import type { ProofVerificationEvidence } from "../../privacy/zk/verification-evidence";

import { type SQLWrapper, sql } from "drizzle-orm";
import {
  check,
  foreignKey,
  index,
  integer,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

import { isoTimestampNow, users } from "./auth";

export const validityStatusEnum = [
  "pending",
  "verified",
  "failed",
  "revoked",
  "stale",
] as const;

export type ValidityStatus = (typeof validityStatusEnum)[number];

export const verificationStatusEnum = [
  "pending",
  "verified",
  "failed",
  "revoked",
] as const;

export type VerificationStatus = (typeof verificationStatusEnum)[number];

export const verificationMethodEnum = ["ocr", "nfc_chip"] as const;

export type VerificationMethod = (typeof verificationMethodEnum)[number];

export const validityTransitionSourceEnum = [
  "product",
  "admin",
  "system",
  "chain",
] as const;

export type ValidityTransitionSource =
  (typeof validityTransitionSourceEnum)[number];

export const validityEventKindEnum = [
  "verified",
  "failed",
  "revoked",
  "stale",
  "superseded",
] as const;

export type ValidityEventKind = (typeof validityEventKindEnum)[number];

export const validityDeliveryTargetEnum = [
  "oidc4vci_credential_status",
  "ciba_request_cancellation",
  "rp_validity_notice",
] as const;

export type ValidityDeliveryTarget =
  (typeof validityDeliveryTargetEnum)[number];

export const validityDeliveryStatusEnum = [
  "pending",
  "delivered",
  "retrying",
  "dead_letter",
] as const;

export type ValidityDeliveryStatus =
  (typeof validityDeliveryStatusEnum)[number];

export const fheStatusEnum = ["pending", "complete", "error"] as const;

export type FheStatus = (typeof fheStatusEnum)[number];

export const identityJobStatusEnum = [
  "queued",
  "running",
  "complete",
  "error",
] as const;

export type IdentityJobStatus = (typeof identityJobStatusEnum)[number];

export const screeningResultEnum = [
  "pending",
  "clear",
  "match",
  "error",
] as const;

export type ScreeningResult = (typeof screeningResultEnum)[number];

export const riskLevelEnum = ["low", "medium", "high", "critical"] as const;

export type RiskLevel = (typeof riskLevelEnum)[number];

export const identityBundles = sqliteTable(
  "identity_bundles",
  {
    userId: text("user_id")
      .primaryKey()
      .references(() => users.id, { onDelete: "cascade" }),
    effectiveVerificationId: text("effective_verification_id").references(
      () => identityVerifications.id,
      { onDelete: "set null" }
    ),
    nullifierSeed: text("nullifier_seed"),
    walletAddress: text("wallet_address"),
    validityStatus: text("validity_status", {
      enum: validityStatusEnum,
    }).default("pending"),
    policyVersion: text("policy_version"),
    issuerId: text("issuer_id"),
    attestationExpiresAt: text("attestation_expires_at"),
    fheKeyId: text("fhe_key_id"),
    fheStatus: text("fhe_status", {
      enum: fheStatusEnum,
    }),
    fheError: text("fhe_error"),

    // Compliance commitments (SHA256 hashes - never store plaintext)
    dobCommitment: text("dob_commitment"),
    addressCommitment: text("address_commitment"),
    addressCountryCode: integer("address_country_code"),

    // Screening results (PEP/Sanctions)
    pepScreeningResult: text("pep_screening_result", {
      enum: screeningResultEnum,
    }),
    pepScreenedAt: text("pep_screened_at"),
    pepScreeningProvider: text("pep_screening_provider"),
    sanctionsScreeningResult: text("sanctions_screening_result", {
      enum: screeningResultEnum,
    }),
    sanctionsScreenedAt: text("sanctions_screened_at"),
    sanctionsScreeningProvider: text("sanctions_screening_provider"),

    // Risk assessment
    riskLevel: text("risk_level", {
      enum: riskLevelEnum,
    }),
    riskScore: integer("risk_score"),
    riskAssessedAt: text("risk_assessed_at"),

    // Revocation metadata
    revokedAt: text("revoked_at"),
    revokedBy: text("revoked_by"),
    revokedReason: text("revoked_reason"),

    // Re-verification tracking
    lastVerifiedAt: text("last_verified_at"),
    verificationExpiresAt: text("verification_expires_at"),
    freshnessCheckedAt: text("freshness_checked_at"),
    verificationCount: integer("verification_count").default(0),

    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    index("idx_identity_bundles_validity_status").on(table.validityStatus),
  ]
);

/**
 * Humanity credential — one row per (user, provider) external uniqueness
 * attestation. The provider column is open `text()`; new providers register
 * via `src/lib/identity/humanity/registry.ts`, no DB migration required.
 *
 * `provider_subject_hash` is HMAC-derived from the raw provider identifier;
 * the raw identifier never lands in the DB. `provider_metadata` carries
 * provider-specific JSON (e.g. World ID's verification level).
 */
export const humanityCredentials = sqliteTable(
  "humanity_credentials",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    provider: text("provider").notNull(),
    providerSubjectKind: text("provider_subject_kind").notNull(),
    providerSubjectHash: text("provider_subject_hash").notNull(),
    providerMetadata: text("provider_metadata", { mode: "json" }).$type<
      Record<string, unknown>
    >(),
    attachedAt: text("attached_at").notNull().default(isoTimestampNow),
    expiresAt: text("expires_at"),
    revokedAt: text("revoked_at"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    index("idx_humanity_credentials_user_provider").on(
      table.userId,
      table.provider
    ),
    index("idx_humanity_credentials_expires_at").on(table.expiresAt),
    uniqueIndex("humanity_credentials_active_subject_unique")
      .on(table.provider, table.providerSubjectHash)
      .where(sql`revoked_at is null`),
    uniqueIndex("humanity_credentials_active_user_provider_unique")
      .on(table.userId, table.provider)
      .where(sql`revoked_at is null`),
  ]
);

export const humanityChallenges = sqliteTable(
  "humanity_challenges",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    provider: text("provider").notNull(),
    nonce: text("nonce").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
  },
  (table) => [
    index("idx_humanity_challenges_user_provider").on(
      table.userId,
      table.provider
    ),
    index("idx_humanity_challenges_expires_at").on(table.expiresAt),
    uniqueIndex("humanity_challenges_provider_nonce_unique").on(
      table.provider,
      table.nonce
    ),
  ]
);

export const identityValidityEvents = sqliteTable(
  "identity_validity_events",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    verificationId: text("verification_id").references(
      () => identityVerifications.id,
      { onDelete: "set null" }
    ),
    eventKind: text("event_kind", {
      enum: validityEventKindEnum,
    }).notNull(),
    validityStatus: text("validity_status", {
      enum: validityStatusEnum,
    }).notNull(),
    source: text("source", {
      enum: validityTransitionSourceEnum,
    }).notNull(),
    sourceEventId: text("source_event_id"),
    sourceNetwork: text("source_network"),
    sourceBlockNumber: integer("source_block_number"),
    triggeredBy: text("triggered_by"),
    reason: text("reason"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
  },
  (table) => [
    index("idx_identity_validity_events_user_created_at").on(
      table.userId,
      table.createdAt
    ),
    index("idx_identity_validity_events_verification_created_at").on(
      table.verificationId,
      table.createdAt
    ),
    uniqueIndex("identity_validity_events_source_event_unique").on(
      table.source,
      table.sourceNetwork,
      table.sourceEventId
    ),
  ]
);

export const identityValiditySourceCursors = sqliteTable(
  "identity_validity_source_cursors",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    source: text("source", {
      enum: validityTransitionSourceEnum,
    }).notNull(),
    network: text("network").notNull(),
    cursor: text("cursor"),
    lastSeenBlockNumber: integer("last_seen_block_number"),
    lastSeenBlockHash: text("last_seen_block_hash"),
    scanFailedAt: text("scan_failed_at"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    uniqueIndex("identity_validity_source_cursors_source_network_unique").on(
      table.source,
      table.network
    ),
  ]
);

export const identityValidityDeliveries = sqliteTable(
  "identity_validity_deliveries",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    eventId: text("event_id")
      .notNull()
      .references(() => identityValidityEvents.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    target: text("target", {
      enum: validityDeliveryTargetEnum,
    }).notNull(),
    targetKey: text("target_key").notNull(),
    status: text("status", {
      enum: validityDeliveryStatusEnum,
    })
      .notNull()
      .default("pending"),
    attemptCount: integer("attempt_count").notNull().default(0),
    availableAt: text("available_at").notNull().default(isoTimestampNow),
    lastAttemptedAt: text("last_attempted_at"),
    deliveredAt: text("delivered_at"),
    lastError: text("last_error"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    index("idx_identity_validity_deliveries_event").on(table.eventId),
    index("idx_identity_validity_deliveries_user_created_at").on(
      table.userId,
      table.createdAt
    ),
    index("idx_identity_validity_deliveries_status_available_at").on(
      table.status,
      table.availableAt
    ),
    uniqueIndex("identity_validity_deliveries_event_target_unique").on(
      table.eventId,
      table.target,
      table.targetKey
    ),
  ]
);

/**
 * Unified identity verification table — replaces identity_documents + passport_chip_verifications.
 * The `method` column discriminates between OCR and NFC verification paths.
 */
export const identityVerifications = sqliteTable(
  "identity_verifications",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    method: text("method", { enum: verificationMethodEnum }).notNull(),
    status: text("status", { enum: verificationStatusEnum })
      .notNull()
      .default("pending"),
    supersededAt: text("superseded_at"),
    supersededByVerificationId: text("superseded_by_verification_id"),
    documentType: text("document_type"),
    issuerCountry: text("issuer_country"),
    documentHash: text("document_hash"),
    dedupKey: text("dedup_key"),
    nameCommitment: text("name_commitment"),
    dobCommitment: text("dob_commitment"),
    nationalityCommitment: text("nationality_commitment"),
    addressCommitment: text("address_commitment"),
    addressCountryCode: integer("address_country_code"),
    confidenceScore: real("confidence_score"),
    livenessScore: real("liveness_score"),
    birthYearOffset: integer("birth_year_offset"),
    // Raw ZKPassport chip nullifier (NFC only). Never emitted in claims.
    chipNullifier: text("chip_nullifier"),
    // Domain-separated HMAC of the raw credential; safe to copy into identity_bundles.
    nullifierSeed: text("nullifier_seed"),
    verifiedAt: text("verified_at"),
    revokedAt: text("revoked_at"),
    revokedBy: text("revoked_by"),
    revokedReason: text("revoked_reason"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    foreignKey({
      columns: [table.supersededByVerificationId],
      foreignColumns: [table.id],
      name: "identity_verifications_superseded_by_fk",
    }).onDelete("set null"),
    index("idx_identity_verifications_user_id").on(table.userId),
    index("idx_identity_verifications_doc_hash").on(table.documentHash),
    index("idx_identity_verifications_dedup_key").on(table.dedupKey),
    index("idx_identity_verifications_chip_nullifier").on(table.chipNullifier),
  ]
);

export const identityVerificationSessions = sqliteTable(
  "identity_verification_sessions",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    method: text("method", { enum: verificationMethodEnum }).notNull(),
    provider: text("provider").notNull(),
    status: text("status").notNull().default("pending"),
    requestId: text("request_id"),
    proofScope: text("proof_scope").notNull(),
    proofBinding: text("proof_binding").notNull(),
    queryHash: text("query_hash").notNull(),
    verificationEvidence: text("verification_evidence", {
      mode: "json",
    }).$type<ProofVerificationEvidence>(),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
    consumedAt: integer("consumed_at"),
    verificationId: text("verification_id"),
  },
  (table) => [
    index("idx_identity_verification_sessions_user_id").on(table.userId),
    index("idx_identity_verification_sessions_expires_at").on(table.expiresAt),
    index("idx_identity_verification_sessions_status").on(table.status),
  ]
);

export const identityVerificationDrafts = sqliteTable(
  "identity_verification_drafts",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    verificationId: text("verification_id").notNull(),
    documentProcessed: integer("document_processed", { mode: "boolean" })
      .notNull()
      .default(false),
    isDocumentValid: integer("is_document_valid", { mode: "boolean" })
      .notNull()
      .default(false),
    isDuplicateDocument: integer("is_duplicate_document", {
      mode: "boolean",
    })
      .notNull()
      .default(false),
    documentHashField: text("document_hash_field"),
    ageClaimHash: text("age_claim_hash"),
    docValidityClaimHash: text("doc_validity_claim_hash"),
    nationalityClaimHash: text("nationality_claim_hash"),
    ocrIssues: text("ocr_issues"),
    antispoofScore: real("antispoof_score"),
    liveScore: real("live_score"),
    faceMatchConfidence: real("face_match_confidence"),

    // SHA-256 of the baseline frame captured during liveness completion.
    verifiedSelfieHash: text("verified_selfie_hash"),

    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    index("idx_identity_drafts_user").on(table.userId),
    index("idx_identity_drafts_verification").on(table.verificationId),
  ]
);

export const identityVerificationJobs = sqliteTable(
  "identity_verification_jobs",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    draftId: text("draft_id").notNull(),
    verificationId: text("verification_id"),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    status: text("status", { enum: identityJobStatusEnum })
      .notNull()
      .default("queued"),
    fheKeyId: text("fhe_key_id"),
    result: text("result"),
    error: text("error"),
    attempts: integer("attempts").notNull().default(0),
    startedAt: text("started_at"),
    finishedAt: text("finished_at"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    index("idx_identity_jobs_draft").on(table.draftId),
    index("idx_identity_jobs_status").on(table.status),
    index("idx_identity_jobs_user").on(table.userId),
  ]
);

export type IdentityBundle = typeof identityBundles.$inferSelect;
export type NewIdentityBundle = typeof identityBundles.$inferInsert;

export type HumanityCredential = typeof humanityCredentials.$inferSelect;
export type NewHumanityCredential = typeof humanityCredentials.$inferInsert;

export type HumanityChallenge = typeof humanityChallenges.$inferSelect;
export type NewHumanityChallenge = typeof humanityChallenges.$inferInsert;

export type IdentityValidityEvent = typeof identityValidityEvents.$inferSelect;
export type NewIdentityValidityEvent =
  typeof identityValidityEvents.$inferInsert;

export type IdentityValiditySourceCursor =
  typeof identityValiditySourceCursors.$inferSelect;
export type NewIdentityValiditySourceCursor =
  typeof identityValiditySourceCursors.$inferInsert;

export type IdentityValidityDelivery =
  typeof identityValidityDeliveries.$inferSelect;
export type NewIdentityValidityDelivery =
  typeof identityValidityDeliveries.$inferInsert;

export type IdentityVerification = typeof identityVerifications.$inferSelect;
export type NewIdentityVerification = typeof identityVerifications.$inferInsert;

export type IdentityVerificationSession =
  typeof identityVerificationSessions.$inferSelect;
export type NewIdentityVerificationSession =
  typeof identityVerificationSessions.$inferInsert;

export type IdentityVerificationDraft =
  typeof identityVerificationDrafts.$inferSelect;
export type NewIdentityVerificationDraft =
  typeof identityVerificationDrafts.$inferInsert;

export type IdentityVerificationJob =
  typeof identityVerificationJobs.$inferSelect;
export type NewIdentityVerificationJob =
  typeof identityVerificationJobs.$inferInsert;

// ── Attestation (on-chain identity proof) ────────────────

export const attestationEvidence = sqliteTable(
  "attestation_evidence",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    verificationId: text("verification_id").notNull(),
    policyVersion: text("policy_version"),
    policyHash: text("policy_hash"),
    proofSetHash: text("proof_set_hash"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
  },
  (table) => [
    index("idx_attestation_evidence_user_id").on(table.userId),
    index("idx_attestation_evidence_verification_id").on(table.verificationId),
    uniqueIndex("attestation_evidence_user_verification_unique").on(
      table.userId,
      table.verificationId
    ),
  ]
);

export const liveIssuanceStatuses = ["pending", "confirmed"] as const;

export function attestationDisplayOrder(
  status: SQLWrapper,
  chainAttestationId: SQLWrapper
) {
  return [
    sql`case ${status} when 'confirmed' then 0 when 'pending' then 1 else 2 end`,
    sql`case when ${status} = 'confirmed' then length(${chainAttestationId}) end desc`,
    sql`case when ${status} = 'confirmed' then ${chainAttestationId} end desc`,
  ];
}

export const blockchainAttestations = sqliteTable(
  "blockchain_attestations",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id").references(() => users.id, { onDelete: "cascade" }),
    walletAddress: text("wallet_address").notNull(),
    networkId: text("network_id").notNull(),
    chainId: integer("chain_id").notNull(),
    registryAddress: text("registry_address"),
    status: text("status", {
      enum: [...liveIssuanceStatuses, "expired", "revoked", "superseded"],
    })
      .notNull()
      .default("pending"),
    version: integer("version").notNull().default(0),
    revocationRequestedAt: text("revocation_requested_at"),
    issuedCommitment: text("issued_commitment"),
    issuedVerificationId: text("issued_verification_id"),
    permitNonce: text("permit_nonce"),
    permitHash: text("permit_hash"),
    permitDeadline: integer("permit_deadline"),
    chainAttestationId: text("chain_attestation_id"),
    submissionHash: text("submission_hash"),
    mirrorGeneration: text("mirror_generation"),
    consentReceipt: text("consent_receipt"),
    consentScope: text("consent_scope"),
    confirmingBlockHash: text("confirming_block_hash"),
    txHash: text("tx_hash"),
    blockNumber: integer("block_number"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
    updatedAt: text("updated_at")
      .notNull()
      .default(isoTimestampNow)
      .$onUpdate(() => isoTimestampNow),
    confirmedAt: text("confirmed_at"),
    revokedAt: text("revoked_at"),
  },
  (table) => [
    check(
      "attestation_status",
      sql`${table.status} in ('pending', 'confirmed', 'expired', 'revoked', 'superseded')`
    ),
    check(
      "attestation_receipt_binding",
      sql`(${table.userId} is null or (${table.chainAttestationId} is null) = (${table.txHash} is null))
        and (${table.status} != 'confirmed' or (
          ${table.blockNumber} is not null and ${table.chainAttestationId} is not null and ${table.registryAddress} is not null
          and (
            (${table.userId} is null and ${table.revocationRequestedAt} is not null)
            or (
              ${table.userId} is not null and ${table.txHash} is not null and ${table.confirmingBlockHash} is not null
              and ${table.permitNonce} is not null and ${table.issuedCommitment} is not null
              and ${table.issuedVerificationId} is not null and ${table.permitDeadline} is not null
              and ${table.permitHash} is not null
              and ${table.consentReceipt} is not null and ${table.consentScope} is not null
            )
          )
        ))`
    ),
    uniqueIndex("idx_attestations_permit").on(table.permitHash),
    index("idx_attestations_user_status").on(table.userId, table.status),
    index("idx_attestations_user_issuance").on(table.userId, table.id),
    index("idx_attestations_user_network_status_issuance").on(
      table.userId,
      table.networkId,
      table.status,
      table.id
    ),
    index("idx_attestations_network").on(table.networkId),
    index("idx_attestations_status").on(table.status),
    index("idx_attestations_display_order").on(
      table.userId,
      table.networkId,
      ...attestationDisplayOrder(table.status, table.chainAttestationId),
      sql`${table.createdAt} desc`,
      sql`${table.id} desc`
    ),
    index("idx_attestations_registry_wallet").on(
      table.networkId,
      table.chainId,
      table.registryAddress,
      sql`lower(${table.walletAddress})`,
      table.issuedCommitment,
      table.chainAttestationId
    ),
  ]
);

export const finalizedNetworkHeads = sqliteTable("finalized_network_heads", {
  chainId: integer("chain_id").primaryKey(),
  blockNumber: integer("block_number").notNull(),
});

export const registrarMintReservations = sqliteTable(
  "registrar_mint_reservations",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    walletAddress: text("wallet_address").notNull(),
    networkId: text("network_id").notNull(),
    chainId: integer("chain_id").notNull(),
    tokenAddress: text("token_address").notNull().$type<`0x${string}`>(),
    amount: text("amount").notNull(),
    status: text("status", {
      enum: ["pending", "succeeded", "failed"],
    })
      .notNull()
      .default("pending"),
    minedHash: text("mined_hash").$type<`0x${string}`>(),
    failureReason: text("failure_reason"),
    retryAfter: integer("retry_after"),
    createdAt: text("created_at").notNull().default(isoTimestampNow),
  },
  (table) => [
    uniqueIndex("registrar_mint_open_user")
      .on(table.userId)
      .where(sql`${table.status} = 'pending'`),
    index("registrar_mint_user_created").on(table.userId, table.createdAt),
    check(
      "registrar_mint_status",
      sql`${table.status} in ('pending', 'succeeded', 'failed')`
    ),
  ]
);

export interface RegistrarVariant {
  feeSetAtBlock: number;
  hash: `0x${string}`;
  lastRetryAtBlock?: number;
  signedTransaction: `0x${string}`;
  status: "signed" | "accepted" | "rejected";
}

export const registrarTransactions = sqliteTable(
  "registrar_transactions",
  {
    id: text("id")
      .primaryKey()
      .$defaultFn(() => crypto.randomUUID()),
    chainId: integer("chain_id").notNull(),
    registrar: text("registrar").notNull(),
    walletAddress: text("wallet_address").notNull(),
    nonce: integer("nonce").notNull(),
    revision: integer("revision").notNull().default(0),
    variants: text("variants", { mode: "json" })
      .$type<RegistrarVariant[]>()
      .notNull(),
    recoveryRetryAfter: integer("recovery_retry_after"),
    settledAt: text("settled_at"),
    settlementOutcome: text("settlement_outcome", {
      enum: ["success", "reverted", "externally_consumed"],
    }),
    mintReservationId: text("mint_reservation_id").references(
      () => registrarMintReservations.id,
      { onDelete: "set null" }
    ),
    mirrorIssuanceId: text("mirror_issuance_id").references(
      () => blockchainAttestations.id,
      { onDelete: "set null" }
    ),
    mirrorSourceHeights: text("mirror_source_heights", { mode: "json" }).$type<
      { chainId: number; height: number }[]
    >(),
  },
  (table) => [
    uniqueIndex("registrar_transactions_signer_nonce").on(
      table.chainId,
      table.registrar,
      table.nonce
    ),
    uniqueIndex("registrar_transactions_chain_wallet")
      .on(table.chainId, table.walletAddress)
      .where(sql`${table.settledAt} is null`),
  ]
);

export type AttestationEvidenceRecord = typeof attestationEvidence.$inferSelect;
export type NewAttestationEvidence = typeof attestationEvidence.$inferInsert;

export type BlockchainAttestation = typeof blockchainAttestations.$inferSelect;
export type NewBlockchainAttestation =
  typeof blockchainAttestations.$inferInsert;
