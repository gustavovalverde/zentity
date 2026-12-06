/**
 * OIDC Claims: proof claims construction, the OIDC `claims` parameter, and
 * consent-scope HMAC integrity.
 *
 * - buildProofClaims / buildOidcVerifiedClaims: pull verification state into
 *   OIDC claim objects for id_token and userinfo.
 * - loadCredentialClaimsAndHumanity: proof claims for an OID4VCI credential,
 *   with day-rounded timestamps.
 * - parseClaimsParameter / filterClaimsByRequest: parse and apply the OIDC
 *   Core `claims` request parameter to selectively disclose per endpoint.
 * - computeConsentHmac: HMAC-SHA256 over a consent record to detect scope
 *   tampering between record creation and disclosure.
 * - computeConsentReferenceId: the keyed reference a consent is stored under.
 */

import type { ResolveClaimsInput } from "@better-auth/oidc4vci";
import type { ComplianceResult } from "@/lib/identity/verification/compliance";
import type { VerificationReadModel } from "@/lib/identity/verification/read-model";

import { createHash, createHmac } from "node:crypto";

import { z } from "zod";

import { NATIONALITY_GROUP } from "@/lib/blockchain/attestation/policy";
import { db } from "@/lib/db/connection";
import {
  bindCredentialEvidence,
  listActiveHumanityCredentials,
} from "@/lib/db/queries/humanity";
import { deriveComplianceFromChecks } from "@/lib/identity/verification/compliance";
import {
  getVerificationReadModel,
  loadVerificationReadModel,
} from "@/lib/identity/verification/read-model";
import { encodeAad } from "@/lib/privacy/primitives/symmetric";

// ---------------------------------------------------------------------------
// Proof claims construction
// ---------------------------------------------------------------------------

export const PROOF_DISCLOSURE_KEYS = [
  "verification_level",
  "verified",
  "humanity_proven",
  "document_verified",
  "liveness_verified",
  "age_verification",
  "face_match_verified",
  "nationality_verified",
  "nationality_group",
  "identity_bound",
  "sybil_resistant",
  "policy_version",
  "verification_time",
  "attestation_expires_at",
  "chip_verified",
  "chip_verification_method",
] as const satisfies readonly (keyof VerificationClaims)[];

interface VerificationClaims extends Record<string, unknown> {
  age_verification: boolean;
  attestation_expires_at?: string | undefined;
  chip_verification_method?: "nfc" | undefined;
  chip_verified: boolean;
  document_verified: boolean;
  face_match_verified: boolean;
  humanity_proven: boolean;
  identity_bound: boolean;
  liveness_verified: boolean;
  nationality_group?: string | undefined;
  nationality_verified: boolean;
  policy_version?: string | undefined;
  sybil_resistant: boolean;
  verification_level: string;
  verification_time?: string | undefined;
  verified: boolean;
}

/** Claim names `verified_claims.claims` can carry (OIDC4IDA §5). */
export const VERIFIED_CLAIM_NAMES = [
  "verification_level",
  "verified",
  "humanity_proven",
  "document_verified",
  "liveness_verified",
  "age_verification",
  "face_match_verified",
  "nationality_verified",
  "nationality_group",
  "identity_bound",
  "sybil_resistant",
  "chip_verified",
  "chip_verification_method",
] as const;

function mapComplianceToClaims(
  compliance: ComplianceResult
): VerificationClaims {
  const isChip = compliance.identity.strength === "cryptographic_chip";
  return {
    verification_level: compliance.identity.strength,
    verified: compliance.identity.verified,
    humanity_proven: compliance.humanity.proven,
    document_verified: compliance.policy.checks.documentVerified,
    liveness_verified: compliance.policy.checks.livenessVerified,
    age_verification: compliance.policy.checks.ageVerified,
    face_match_verified: compliance.policy.checks.faceMatchVerified,
    nationality_verified: compliance.policy.checks.nationalityVerified,
    nationality_group: compliance.policy.checks.nationalityVerified
      ? NATIONALITY_GROUP
      : undefined,
    identity_bound: compliance.policy.checks.identityBound,
    sybil_resistant: compliance.policy.checks.sybilResistant,
    chip_verified: isChip,
    chip_verification_method: isChip ? "nfc" : undefined,
  };
}

export async function buildProofClaims(
  userId: string
): Promise<Record<string, unknown>> {
  return proofClaimsFromModel(await getVerificationReadModel(userId));
}

function proofClaimsFromModel(
  model: VerificationReadModel
): VerificationClaims {
  const claims = mapComplianceToClaims(model.compliance);
  if (model.bundle.policyVersion) {
    claims.policy_version = model.bundle.policyVersion;
  }
  const verificationTime = model.verifiedAt ?? model.bundle.updatedAt ?? null;
  if (verificationTime) {
    claims.verification_time = verificationTime;
  }
  if (model.bundle.attestationExpiresAt) {
    claims.attestation_expires_at = model.bundle.attestationExpiresAt;
  }

  return claims;
}

const CREDENTIAL_TIMESTAMP_CLAIMS = [
  "verification_time",
  "attestation_expires_at",
] as const;

function startOfUtcDay(timestamp: string): string | undefined {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    return undefined;
  }
  date.setUTCHours(0, 0, 0, 0);
  return date.toISOString();
}

/**
 * The proof claims of an OID4VCI credential. Its timestamps are rounded down
 * to the start of the UTC day (OID4VCI 1.0 §15.4.1), which hides the user
 * among everyone verified that day. They still match in every credential of
 * one user, so they still link those credentials; batch issuance or leaving
 * the claims out would remove that link.
 */
function credentialClaimsFromModel(
  model: VerificationReadModel
): VerificationClaims {
  const claims = proofClaimsFromModel(model);
  for (const name of CREDENTIAL_TIMESTAMP_CLAIMS) {
    const value = claims[name];
    if (typeof value !== "string") {
      continue;
    }
    const rounded = startOfUtcDay(value);
    if (rounded) {
      claims[name] = rounded;
    } else {
      delete claims[name];
    }
  }
  return claims;
}

const credentialIssuanceContextSchema = z.object({
  verificationId: z.string(),
  evidenceRevision: z.string(),
  humanityEvidence: z
    .object({
      id: z.string(),
      updatedAt: z.string(),
      expiresAt: z.iso.datetime().nullable(),
    })
    .nullable(),
});

function currentCredentialEvidence(model: VerificationReadModel) {
  const { verificationId, bundle } = model;
  if (
    !(verificationId && bundle.verificationExpiresAt) ||
    bundle.validityStatus !== "verified" ||
    !model.compliance.identity.verified
  ) {
    return null;
  }

  const { humanity_proven: _humanity, ...documentClaims } =
    proofClaimsFromModel(model);
  const checks = model.checks.map((check) => {
    if (check.checkType !== "sybil_resistant") {
      return check;
    }
    if (check.source === "document_and_humanity") {
      return {
        ...check,
        source: "document_signal",
        evidenceRef: verificationId,
      };
    }
    return check.source === "humanity_signal"
      ? { ...check, evidenceRef: null }
      : check;
  });

  const evidenceRevision = createHash("sha256")
    .update(
      JSON.stringify([
        bundle.verificationExpiresAt,
        documentClaims,
        checks.map((check) => JSON.stringify(check)).sort(),
        model.proofs.map((proof) => JSON.stringify(proof)).sort(),
      ])
    )
    .digest("hex");
  return {
    expiresAt: bundle.verificationExpiresAt,
    context: { verificationId, evidenceRevision },
  };
}

export async function resolveCredentialClaimEvidence(
  userId: string,
  requestedClaims?: ResolveClaimsInput["requestedClaims"]
) {
  const { claims, model, humanityEvidence } =
    await loadCredentialClaimsAndHumanity(userId, requestedClaims);
  const identityEvidence = currentCredentialEvidence(model);
  if (!identityEvidence || humanityEvidence === undefined) {
    return { claims, issuanceContext: null };
  }

  return {
    claims,
    issuanceContext: { ...identityEvidence.context, humanityEvidence },
  };
}

export async function loadCredentialClaimsAndHumanity(
  userId: string,
  requestedClaims: ResolveClaimsInput["requestedClaims"]
) {
  const activeHumanity = listActiveHumanityCredentials(userId, db);
  const model = await loadVerificationReadModel(userId, activeHumanity);
  const claims = credentialClaimsFromModel(model);

  const needsHumanity =
    claims.humanity_proven &&
    requestedClaimsRelyOnHumanity(model, claims, requestedClaims);
  if (!needsHumanity) {
    return { claims, model, humanityEvidence: null };
  }

  // Any one active provider can support the claim. Use the proof with the
  // longest remaining validity and bind the status entry to that exact proof.
  const humanityEvidence = (await activeHumanity).toSorted((left, right) => {
    const leftExpiry = left.expiresAt
      ? Date.parse(left.expiresAt)
      : Number.POSITIVE_INFINITY;
    const rightExpiry = right.expiresAt
      ? Date.parse(right.expiresAt)
      : Number.POSITIVE_INFINITY;
    return rightExpiry - leftExpiry || left.id.localeCompare(right.id);
  })[0];
  if (!humanityEvidence) {
    return { claims, model, humanityEvidence: undefined };
  }

  const { id, updatedAt, expiresAt } = humanityEvidence;
  return {
    claims,
    model,
    humanityEvidence: { id, updatedAt, expiresAt },
  };
}

function requestedClaimsRelyOnHumanity(
  model: VerificationReadModel,
  claims: VerificationClaims,
  requestedClaims: ResolveClaimsInput["requestedClaims"]
): boolean {
  const documentCompliance = deriveComplianceFromChecks(
    model.checks.filter(
      (check) =>
        check.checkType !== "sybil_resistant" ||
        check.source !== "humanity_signal"
    ),
    model.compliance.identity.method,
    model.compliance.policy.birthYearOffset,
    false
  );
  const documentClaims = mapComplianceToClaims(documentCompliance);
  return Object.entries(documentClaims).some(
    ([name, value]) =>
      claims[name] !== value &&
      (!requestedClaims || requestedClaims.some((claim) => claim.name === name))
  );
}

export async function resolveCredentialExpiry({
  userId,
  issuanceContext,
  statusListId,
  statusListIndex,
}: {
  userId: string;
  issuanceContext: unknown;
  statusListId: string;
  statusListIndex: number;
}): Promise<Date> {
  const parsed = credentialIssuanceContextSchema.safeParse(issuanceContext);
  if (!parsed.success) {
    return new Date(0);
  }

  const context = parsed.data;
  const evidence = currentCredentialEvidence(
    await loadVerificationReadModel(userId)
  );
  if (
    !evidence ||
    evidence.context.verificationId !== context.verificationId ||
    evidence.context.evidenceRevision !== context.evidenceRevision
  ) {
    return new Date(0);
  }
  const dependencyRecorded = await bindCredentialEvidence({
    userId,
    documentEvidence: {
      verificationId: context.verificationId,
      expiresAt: evidence.expiresAt,
    },
    humanityEvidence: context.humanityEvidence,
    statusListId,
    statusListIndex,
  });
  if (!dependencyRecorded) {
    return new Date(0);
  }

  const humanityExpiry = context.humanityEvidence?.expiresAt ?? null;
  return new Date(
    Math.min(
      Date.parse(evidence.expiresAt),
      humanityExpiry === null
        ? Number.POSITIVE_INFINITY
        : Date.parse(humanityExpiry)
    )
  );
}

export async function buildOidcVerifiedClaims(userId: string): Promise<{
  verification: Record<string, unknown>;
  claims: Record<string, unknown>;
} | null> {
  const model = await getVerificationReadModel(userId);

  if (!model.compliance.identity.verified) {
    return null;
  }

  const verification: Record<string, unknown> = {
    trust_framework: "eidas",
    assurance_level: model.compliance.identity.strength,
  };
  const verificationTime = model.verifiedAt ?? model.bundle.updatedAt ?? null;
  if (verificationTime) {
    verification.time = verificationTime;
  }
  if (model.bundle.policyVersion) {
    verification.policy_version = model.bundle.policyVersion;
  }
  if (model.bundle.attestationExpiresAt) {
    verification.attestation_expires_at = model.bundle.attestationExpiresAt;
  }

  return {
    verification,
    claims: mapComplianceToClaims(model.compliance),
  };
}

// ---------------------------------------------------------------------------
// OIDC `claims` request parameter (OIDC Core §5.5)
// ---------------------------------------------------------------------------

/** Parsed claims request for a single endpoint (id_token or userinfo). */
export type ClaimsRequest = Record<
  string,
  null | {
    essential?: boolean;
    value?: unknown;
    values?: unknown[];
  }
>;

export interface ParsedClaimsParameter {
  id_token?: ClaimsRequest | undefined;
  userinfo?: ClaimsRequest | undefined;
}

function isClaimsRequest(v: unknown): v is ClaimsRequest {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Parse the raw `claims` JSON string from the authorization request.
 * Returns null if absent, empty, or malformed.
 */
export function parseClaimsParameter(
  raw: unknown
): ParsedClaimsParameter | null {
  if (typeof raw !== "string" || raw.length === 0) {
    return null;
  }

  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (typeof parsed !== "object" || parsed === null) {
      return null;
    }

    const result: ParsedClaimsParameter = {};

    if (isClaimsRequest(parsed.id_token)) {
      result.id_token = parsed.id_token;
    }
    if (isClaimsRequest(parsed.userinfo)) {
      result.userinfo = parsed.userinfo;
    }

    return Object.keys(result).length > 0 ? result : null;
  } catch {
    return null;
  }
}

/**
 * Filter a claims object to only include claims requested for a specific endpoint.
 * If no claims parameter was provided, returns the full claims object unchanged.
 */
export function filterClaimsByRequest(
  allClaims: Record<string, unknown>,
  requested: ClaimsRequest | undefined
): Record<string, unknown> {
  if (!requested) {
    return allClaims;
  }

  const filtered: Record<string, unknown> = {};

  for (const [claimName, constraint] of Object.entries(requested)) {
    if (!(claimName in allClaims)) {
      continue;
    }

    const value = allClaims[claimName];

    if (constraint === null) {
      filtered[claimName] = value;
      continue;
    }

    if (constraint.value !== undefined && value !== constraint.value) {
      continue;
    }

    if (constraint.values !== undefined && !constraint.values.includes(value)) {
      continue;
    }

    filtered[claimName] = value;
  }

  return filtered;
}

// ---------------------------------------------------------------------------
// Consent-scope HMAC integrity
// ---------------------------------------------------------------------------

const CONSENT_HMAC_CONTEXT = "zentity-consent-scope";

const CONSENT_REFERENCE_CONTEXT = "zentity-consent-reference";
export const PAIRWISE_PROOF_CONSENT_REFERENCE_PREFIX = "pairwise-proof-v1:";

/**
 * The reference a consent is stored under, which the provider also copies into
 * JWT access tokens and introspection as `reference_id`. It binds the consent
 * to one client, one session, and one scope set, so consent is asked again in
 * each session. Keyed and per client, so it neither correlates a session
 * across clients nor can be recomputed from a known user or session id.
 * Deterministic: the consent and authorize endpoints must derive the same
 * value.
 */
export function computeConsentReferenceId(
  secret: string,
  input: {
    clientId: string;
    codeChallenge?: string;
    scopes: readonly string[];
    sessionId: string;
  }
): string {
  const aadParts = [
    CONSENT_REFERENCE_CONTEXT,
    input.clientId,
    input.sessionId,
    [...input.scopes].sort().join(" "),
  ];
  if (input.codeChallenge) {
    aadParts.push("authorization-code", input.codeChallenge);
  }
  const aad = encodeAad(aadParts);
  const reference = createHmac("sha256", secret)
    .update(aad)
    .digest("base64url");
  return input.codeChallenge
    ? `${PAIRWISE_PROOF_CONSENT_REFERENCE_PREFIX}${reference}`
    : reference;
}

/**
 * HMAC-SHA256 over consent record fields. Length-prefixed via encodeAad to
 * prevent field-concatenation collisions (clientId="ab"+userId="cd" vs
 * "abc"+"d"). Scopes sorted so insertion order doesn't affect the tag.
 */
export function computeConsentHmac(
  secret: string,
  userId: string,
  clientId: string,
  referenceId: string | null,
  scopes: string[]
): string {
  const sortedScopes = [...scopes].sort().join(" ");
  const aad = encodeAad([
    CONSENT_HMAC_CONTEXT,
    userId,
    clientId,
    referenceId ?? "",
    sortedScopes,
  ]);
  return createHmac("sha256", secret).update(aad).digest("hex");
}

export function consentScopesMatchApproved(
  persistedScopes: readonly string[],
  approvedScopes: readonly string[]
): boolean {
  const persisted = [...persistedScopes].sort();
  const approved = [...approvedScopes].sort();
  return (
    persisted.length === approved.length &&
    persisted.every((scope, index) => scope === approved[index])
  );
}
