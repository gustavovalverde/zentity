import { sql } from "drizzle-orm";
import {
  index,
  integer,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

import { defaultId, users } from "./auth";

// ---------------------------------------------------------------------------
// OIDC4VCI: credential offers + issued credentials (wallet flow)
// ---------------------------------------------------------------------------

export const oidc4vciOffers = sqliteTable(
  "oidc4vci_offer",
  {
    id: text("id").primaryKey().default(defaultId),
    walletClientId: text("wallet_client_id").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    credentialConfigurationId: text("credential_configuration_id").notNull(),
    preAuthorizedCodeEncrypted: text("pre_authorized_code_encrypted").notNull(),
    txCodeHash: text("tx_code_hash"),
    txCodeInputMode: text("tx_code_input_mode"),
    txCodeLength: integer("tx_code_length"),
    issuerState: text("issuer_state"),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    createdAt: integer("created_at", { mode: "timestamp_ms" })
      .notNull()
      .default(sql`(unixepoch() * 1000)`),
  },
  (table) => [
    index("oidc4vci_offer_user_id_idx").on(table.userId),
    index("oidc4vci_offer_expires_at_idx").on(table.expiresAt),
  ]
);

export const oidc4vciApprovals = sqliteTable(
  "oidc4vci_approval",
  {
    id: text("id").primaryKey().default(defaultId),
    identifier: text("identifier").notNull(),
    value: text("value").notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    leaseOwner: text("lease_owner"),
    leaseTakeoverAt: integer("lease_takeover_at", { mode: "timestamp_ms" }),
  },
  (table) => [
    uniqueIndex("oidc4vci_approval_identifier_unique").on(table.identifier),
    index("oidc4vci_approval_expires_at_idx").on(table.expiresAt),
  ]
);

export const oidc4vciGrantSelections = sqliteTable(
  "oidc4vci_grant_selection",
  {
    id: text("id").primaryKey().default(defaultId),
    grantKey: text("grant_key").notNull(),
    ownerHash: text("owner_hash").notNull(),
    configurations: text("configurations").notNull(),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  },
  (table) => [
    uniqueIndex("oidc4vci_grant_selection_grant_key_unique").on(table.grantKey),
    index("oidc4vci_grant_selection_created_at_idx").on(table.createdAt),
  ]
);

export const oidc4vciCredentialSpends = sqliteTable(
  "oidc4vci_credential_spend",
  {
    id: text("id").primaryKey().default(defaultId),
    grantReference: text("grant_reference").notNull(),
    credentialConfigurationId: text("credential_configuration_id").notNull(),
  },
  (table) => [
    uniqueIndex("oidc4vci_credential_spend_grant_configuration_unique").on(
      table.grantReference,
      table.credentialConfigurationId
    ),
  ]
);

export const oidc4vciCredentialQuotas = sqliteTable(
  "oidc4vci_credential_quota",
  {
    id: text("id").primaryKey().default(defaultId),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    credentialConfigurationId: text("credential_configuration_id").notNull(),
    revision: text("revision").notNull(),
  },
  (table) => [
    uniqueIndex("oidc4vci_credential_quota_user_configuration_unique").on(
      table.userId,
      table.credentialConfigurationId
    ),
  ]
);

// The vendored issuer allocates an index, reserves quota, and signs before publication.
export const OIDC4VCI_ALLOCATED_STATUS = -2;
export const OIDC4VCI_PROVISIONAL_STATUS = -1;
export const OIDC4VCI_PREPARED_STATUS = -3;
export const OIDC4VCI_VALID_STATUS = 0;
export const OIDC4VCI_REVOKED_STATUS = 1;
export const OIDC4VCI_UNPUBLISHED_STATUSES = [
  OIDC4VCI_ALLOCATED_STATUS,
  OIDC4VCI_PROVISIONAL_STATUS,
  OIDC4VCI_PREPARED_STATUS,
] as const;

export const oidc4vciIssuedCredentials = sqliteTable(
  "oidc4vci_issued_credential",
  {
    id: text("id").primaryKey().default(defaultId),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    credentialConfigurationId: text("credential_configuration_id").notNull(),
    format: text("format").notNull(),
    statusListId: text("status_list_id").notNull(),
    statusListIndex: integer("status_list_index").notNull(),
    status: integer("status").notNull().default(0),
    quotaReservationExpiresAt: integer("quota_reservation_expires_at", {
      mode: "timestamp_ms",
    }),
    signedNotBefore: integer("signed_not_before", { mode: "timestamp_ms" }),
    signedExpiresAt: integer("signed_expires_at", { mode: "timestamp_ms" }),
    humanityEvidenceId: text("humanity_evidence_id"),
    humanityIndependent: integer("humanity_independent", { mode: "boolean" }),
    revokedAt: integer("revoked_at", { mode: "timestamp_ms" }),
    createdAt: integer("created_at", { mode: "timestamp_ms" })
      .notNull()
      .default(sql`(unixepoch() * 1000)`),
  },
  (table) => [
    index("oidc4vci_issued_credential_user_id_idx").on(table.userId),
    index("oidc4vci_issued_credential_quota_reservation_expires_at_idx").on(
      table.quotaReservationExpiresAt
    ),
    index("oidc4vci_issued_credential_signed_expires_at_idx").on(
      table.signedExpiresAt
    ),
    index("oidc4vci_issued_credential_created_at_idx").on(table.createdAt),
    index("oidc4vci_issued_credential_humanity_evidence_idx")
      .on(table.humanityEvidenceId)
      .where(sql`humanity_evidence_id is not null and status = 0`),
    uniqueIndex("oidc4vci_issued_credential_status_entry_unique").on(
      table.statusListId,
      table.statusListIndex
    ),
  ]
);

export type Oidc4vciOffer = typeof oidc4vciOffers.$inferSelect;
export type NewOidc4vciOffer = typeof oidc4vciOffers.$inferInsert;
export type Oidc4vciIssuedCredential =
  typeof oidc4vciIssuedCredentials.$inferSelect;
export type NewOidc4vciIssuedCredential =
  typeof oidc4vciIssuedCredentials.$inferInsert;
