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

export const oidc4vciDeferredLeases = sqliteTable(
  "oidc4vci_deferred_lease",
  {
    id: text("id").primaryKey().default(defaultId),
    verificationId: text("verification_id").notNull(),
    owner: text("owner").notNull(),
    takeoverAt: integer("takeover_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
  },
  (table) => [
    uniqueIndex("oidc4vci_deferred_lease_verification_id_unique").on(
      table.verificationId
    ),
    index("oidc4vci_deferred_lease_expires_at_idx").on(table.expiresAt),
  ]
);

// The issuer reserves this status and promotes it to valid after signing.
export const OIDC4VCI_PROVISIONAL_STATUS = -1;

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
    humanityEvidenceId: text("humanity_evidence_id"),
    humanityIndependent: integer("humanity_independent", { mode: "boolean" }),
    revokedAt: integer("revoked_at", { mode: "timestamp_ms" }),
    createdAt: integer("created_at", { mode: "timestamp_ms" })
      .notNull()
      .default(sql`(unixepoch() * 1000)`),
  },
  (table) => [
    index("oidc4vci_issued_credential_user_id_idx").on(table.userId),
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
