import type { NewCibaApproval, NewCibaRequest } from "@/lib/db/schema/ciba";

import crypto from "node:crypto";

import { getConfirmationJkt } from "@better-auth/core/oauth2";
import { and, eq, like, notLike } from "drizzle-orm";

import { createAuthenticationContext } from "@/lib/auth/auth-context";
import { parseStoredStringArray } from "@/lib/db/adapter-compat";
import { db } from "@/lib/db/connection";
import {
  createVerification,
  upsertIdentityBundle,
} from "@/lib/db/queries/identity";
import { insertSignedClaim } from "@/lib/db/queries/privacy";
import {
  accounts,
  authenticationContexts,
  passkeys,
  sessions,
  users,
  verifications,
} from "@/lib/db/schema/auth";
import {
  cibaApprovals,
  cibaRequests,
  pushSubscriptions,
} from "@/lib/db/schema/ciba";
import {
  attestationEvidence,
  blockchainAttestations,
  finalizedNetworkHeads,
  humanityChallenges,
  humanityCredentials,
  identityBundles,
  identityValidityDeliveries,
  identityValidityEvents,
  identityValiditySourceCursors,
  identityVerificationDrafts,
  identityVerificationJobs,
  identityVerifications,
  registrarMintReservations,
  registrarTransactions,
} from "@/lib/db/schema/identity";
import {
  firstPartyAuthSessions,
  firstPartyFailureBudgets,
  haipVpSessions,
  oauthAccessTokens,
  oauthClients,
  oauthConsents,
  oauthRefreshTokens,
  pairwiseSubjects,
} from "@/lib/db/schema/oauth-provider";
import {
  oidc4vciApprovals,
  oidc4vciCredentialQuotas,
  oidc4vciCredentialSpends,
  oidc4vciGrantSelections,
  oidc4vciIssuedCredentials,
  oidc4vciOffers,
} from "@/lib/db/schema/oidc-credentials";
import {
  encryptedAttributes,
  encryptedSecrets,
  fheKeyRetirements,
  pendingSecretUploads,
  proofArtifacts,
  secretWrappers,
  signedClaims,
  usedIntentJtis,
  verificationChecks,
  zkChallenges,
} from "@/lib/db/schema/privacy";
import { revokedTokens } from "@/lib/db/schema/revoked-tokens";
import { materializeVerificationChecks } from "@/lib/identity/verification/materialize";

export async function seedTestChipEvidence(
  userId: string,
  expiresAt = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000).toISOString()
) {
  const verifiedAt = new Date().toISOString();
  const verificationId = crypto.randomUUID();
  await createVerification({
    id: verificationId,
    userId,
    method: "nfc_chip",
    status: "verified",
    chipNullifier: "test-wallet-chip",
    nationalityCommitment: "test-wallet-nationality",
    verifiedAt,
  });
  await insertSignedClaim({
    id: crypto.randomUUID(),
    userId,
    verificationId,
    claimType: "chip_verification",
    claimPayload: "{}",
    signature: "test-signature",
    issuedAt: verifiedAt,
  });
  await upsertIdentityBundle({
    userId,
    effectiveVerificationId: verificationId,
    fheKeyId: "test-key",
    validityStatus: "verified",
    verificationExpiresAt: expiresAt,
  });
  await materializeVerificationChecks(userId, verificationId);
  return { expiresAt, verificationId };
}

interface CreateUserInput {
  createdAt?: Date;
  email?: string;
  emailVerified?: boolean;
  id?: string;
  image?: string | null;
  updatedAt?: Date;
}

// Signing keys survive a reset, as they do across a deployment's requests: the
// OAuth provider caches the JWKS and refetches it for an unknown kid at most
// every 30 seconds, so a fresh key per test would leave tokens unverifiable.
export async function resetDatabase(): Promise<void> {
  await db.transaction(async (tx) => {
    await tx.delete(attestationEvidence).run();
    await tx.delete(blockchainAttestations).run();
    await tx.delete(registrarTransactions).run();
    await tx.delete(registrarMintReservations).run();
    await tx.delete(finalizedNetworkHeads).run();
    await tx.delete(humanityChallenges).run();
    await tx.delete(humanityCredentials).run();
    await tx.delete(signedClaims).run();
    await tx.delete(encryptedAttributes).run();
    await tx.delete(secretWrappers).run();
    await tx.delete(encryptedSecrets).run();
    await tx.delete(fheKeyRetirements).run();
    await tx.delete(pendingSecretUploads).run();
    await tx.delete(verificationChecks).run();
    await tx.delete(proofArtifacts).run();
    await tx.delete(identityVerificationJobs).run();
    await tx.delete(identityVerificationDrafts).run();
    await tx.delete(identityValidityDeliveries).run();
    await tx.delete(identityValidityEvents).run();
    await tx.delete(identityValiditySourceCursors).run();
    await tx.delete(identityVerifications).run();
    await tx.delete(identityBundles).run();
    await tx.delete(oidc4vciApprovals).run();
    await tx.delete(oidc4vciCredentialQuotas).run();
    await tx.delete(oidc4vciCredentialSpends).run();
    await tx.delete(oidc4vciGrantSelections).run();
    await tx.delete(oidc4vciIssuedCredentials).run();
    await tx.delete(oidc4vciOffers).run();
    await tx.delete(zkChallenges).run();
    await tx.delete(revokedTokens).run();
    await tx.delete(usedIntentJtis).run();
    await tx.delete(pushSubscriptions).run();
    await tx.delete(firstPartyAuthSessions).run();
    await tx.delete(firstPartyFailureBudgets).run();
    await tx.delete(cibaRequests).run();
    await tx.delete(cibaApprovals).run();
    await tx.delete(haipVpSessions).run();
    // OAuth tables (delete children before parents)
    await tx.delete(pairwiseSubjects).run();
    await tx.delete(oauthAccessTokens).run();
    await tx.delete(oauthRefreshTokens).run();
    await tx.delete(oauthConsents).run();
    await tx.delete(oauthClients).run();
    await tx.delete(accounts).run();
    await tx.delete(sessions).run();
    await tx.delete(authenticationContexts).run();
    await tx.delete(verifications).run();
    await tx.delete(passkeys).run();
    await tx.delete(users).run();
  });
}

export async function createTestUser(
  input: CreateUserInput = {}
): Promise<string> {
  const id = input.id ?? crypto.randomUUID();
  const createdAt = input.createdAt ?? new Date();
  const updatedAt = input.updatedAt ?? createdAt;
  const email = input.email ?? `user-${id}@example.com`;

  await db
    .insert(users)
    .values({
      id,
      email,
      emailVerified: input.emailVerified ?? false,
      image: input.image ?? null,
      createdAt,
      updatedAt,
    })
    .run();

  return id;
}

// ---------------------------------------------------------------------------
// Auth context helpers
// ---------------------------------------------------------------------------

export async function createTestAuthContext(userId: string): Promise<string> {
  const ctx = await createAuthenticationContext({
    userId,
    loginMethod: "passkey",
    authenticatedAt: new Date(),
    sourceKind: "better_auth",
    referenceType: "session",
  });
  return ctx.id;
}

// ---------------------------------------------------------------------------
// Session helpers
// ---------------------------------------------------------------------------

interface TestSessionResult {
  authContextId: string;
  sessionId: string;
  token: string;
}

export async function createTestSession(
  userId: string,
  authContextId?: string
): Promise<TestSessionResult> {
  const resolvedAuthContextId =
    authContextId ?? (await createTestAuthContext(userId));
  const sessionId = crypto.randomUUID();
  const token = crypto.randomUUID();
  const now = new Date();

  await db
    .insert(sessions)
    .values({
      id: sessionId,
      token,
      userId,
      authContextId: resolvedAuthContextId,
      expiresAt: new Date(Date.now() + 3_600_000),
      createdAt: now,
      updatedAt: now,
    })
    .run();

  return { sessionId, token, authContextId: resolvedAuthContextId };
}

// ---------------------------------------------------------------------------
// CIBA request helpers
// ---------------------------------------------------------------------------

type CibaApprovalOverrides = Partial<
  Omit<NewCibaApproval, "clientId" | "referenceId" | "requestId" | "userId">
>;

type CibaRequestOverrides = Partial<NewCibaRequest> & {
  /** For an approved request: fields of the decision record it gets. */
  approval?: CibaApprovalOverrides;
  clientId: string;
  userId: string;
};

interface TestCibaRequestResult {
  authContextId: string | null;
  authReqId: string;
  /** The stored auth_req_id hash that keys CIBA-scoped stores. */
  authReqIdHash: string;
  requestId: string;
}

export const TEST_CIBA_CLIENT_SECRET = "confidential-ciba-test-client";
export const testCibaClientCredentials = {
  clientSecret: crypto
    .createHash("sha256")
    .update(TEST_CIBA_CLIENT_SECRET)
    .digest("base64url"),
  tokenEndpointAuthMethod: "client_secret_post",
} as const;

/**
 * The stored form of a raw `auth_req_id`: the OAuth provider's default token
 * hash (SHA-256, base64url without padding).
 */
export function hashCibaAuthReqId(rawAuthReqId: string): string {
  return crypto
    .createHash("sha256")
    .update(new TextEncoder().encode(rawAuthReqId))
    .digest("base64url");
}

/**
 * Records the decision a Zentity approval writes for a request, a session
 * approval on the approval page unless `overrides` says otherwise.
 */
export async function createTestCibaApproval(input: {
  authReqIdHash: string;
  clientId: string;
  overrides?: CibaApprovalOverrides;
  requestId: string;
  scope?: string;
  userId: string;
}): Promise<void> {
  const now = new Date();
  await db
    .insert(cibaApprovals)
    .values({
      referenceId: input.authReqIdHash,
      requestId: input.requestId,
      userId: input.userId,
      clientId: input.clientId,
      scope: input.scope ?? "openid",
      decision: "approved",
      approvalMethod: "session",
      approvalChannel: "page",
      requestedAt: now,
      decidedAt: now,
      expiresAt: new Date(now.getTime() + 300_000),
      ...input.overrides,
    })
    .run();
}

/**
 * Creates a CIBA request for testing. When status is "approved" and no
 * authContextId is provided, one is auto-created, and the request references
 * its own hash and gets a decision record, mirroring what a Zentity approval
 * records.
 */
export async function createTestCibaRequest(
  input: CibaRequestOverrides
): Promise<TestCibaRequestResult> {
  const { approval, ...request } = input;
  const authReqId = input.authReqId ?? crypto.randomUUID();
  const authReqIdHash = hashCibaAuthReqId(authReqId);
  const status = input.status ?? "pending";

  let authContextId: string | null = input.authContextId ?? null;

  if (status === "approved" && !authContextId) {
    authContextId = await createTestAuthContext(input.userId);
  }

  const [row] = await db
    .insert(cibaRequests)
    .values({
      scope: "openid",
      expiresAt: new Date(Date.now() + 300_000),
      ...(status === "approved" ? { referenceId: authReqIdHash } : {}),
      ...request,
      // The CIBA plugin stores the hash of auth_req_id at rest and the token
      // endpoint hashes the raw value for lookup; callers receive the raw value.
      authReqId: authReqIdHash,
      status,
      authContextId,
    })
    .returning({ id: cibaRequests.id });
  if (!row) {
    throw new Error("Failed to create test CIBA request");
  }
  if (status === "approved") {
    await createTestCibaApproval({
      authReqIdHash,
      clientId: input.clientId,
      requestId: row.id,
      scope: input.scope ?? "openid",
      userId: input.userId,
      overrides: {
        authContextId,
        agentSessionId: input.assertionVerified ? input.agentSessionId : null,
        hostId: input.assertionVerified ? input.hostId : null,
        attestationTier: input.assertionVerified ? input.attestationTier : null,
        attestationProvider: input.assertionVerified
          ? input.attestationProvider
          : null,
        ...approval,
      },
    });
  }

  return { authReqId, authReqIdHash, authContextId, requestId: row.id };
}

// ---------------------------------------------------------------------------
// OAuth token storage helpers
// ---------------------------------------------------------------------------

function parseJson(raw: string | null): unknown {
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

/**
 * Reads an opaque access token's stored row by its presented value, for
 * assertions about what was issued. It validates nothing.
 */
export async function findStoredOpaqueAccessToken(token: string) {
  const row = await db
    .select()
    .from(oauthAccessTokens)
    .where(
      eq(
        oauthAccessTokens.token,
        crypto.createHash("sha256").update(token).digest("base64url")
      )
    )
    .limit(1)
    .get();
  if (!row) {
    return null;
  }
  const accessTokenClaims = parseJson(row.accessTokenClaims);
  return {
    ...row,
    accessTokenClaims:
      accessTokenClaims && typeof accessTokenClaims === "object"
        ? (accessTokenClaims as Record<string, unknown>)
        : {},
    act: parseJson(row.act),
    dpopJkt: getConfirmationJkt(parseJson(row.confirmation)) ?? null,
    scopes: parseStoredStringArray(row.scopes),
  };
}

/**
 * Authorization requests the OAuth provider holds for `request_uri` values
 * from `/oauth2/par`, before their first visit to the authorize endpoint.
 */
export async function findPushedAuthorizationQueries(): Promise<
  Record<string, unknown>[]
> {
  const rows = await db
    .select({ value: verifications.value })
    .from(verifications)
    .where(
      and(
        like(verifications.identifier, "pushed_authorization_request:%"),
        notLike(verifications.identifier, "%:loaded")
      )
    )
    .all();
  return rows.map(
    (row) => (JSON.parse(row.value) as { query: Record<string, unknown> }).query
  );
}
