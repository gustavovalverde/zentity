import { z } from "zod";

const IPV6_LOOPBACK = /^\[(::1)\]$/;

export function extractMetadataHostname(
  metadataUrl: string | null | undefined
): string | null {
  if (!metadataUrl) {
    return null;
  }

  try {
    return new URL(metadataUrl).hostname;
  } catch {
    return null;
  }
}

function normalizeHostname(hostname: string): string {
  const ipv6Match = hostname.match(IPV6_LOOPBACK);
  return ipv6Match?.[1] ?? hostname;
}

function isLocalRedirectUri(uri: string): boolean {
  try {
    const host = normalizeHostname(new URL(uri).hostname);
    return host === "localhost" || host === "127.0.0.1" || host === "::1";
  } catch {
    return false;
  }
}

export function areAllRedirectUrisLocal(
  redirectUris: string[] | null | undefined
): boolean {
  if (!redirectUris || redirectUris.length === 0) {
    return false;
  }

  return redirectUris.every(isLocalRedirectUri);
}

const credentialDetailsSchema = z
  .array(
    z.object({
      type: z.literal("openid_credential"),
      credential_configuration_id: z.string(),
      claims: z.array(z.object({ path: z.tuple([z.string()]) })).default([]),
    })
  )
  .min(1);

const credentialLabels: Record<string, string> = {
  identity_verification: "Zentity Identity Credential",
  identity_verification_deferred: "Zentity Identity Credential (deferred)",
};

const claimLabels: Record<string, string> = {
  verified: "Identity verified",
  verification_level: "Verification level",
  document_verified: "Document verified",
  liveness_verified: "Liveness verified",
  age_verification: "Age verified",
  nationality_verified: "Nationality verified",
  nationality_group: "Nationality group",
  face_match_verified: "Photo match verified",
  identity_bound: "Identity bound to account",
  sybil_resistant: "Uniqueness verified",
  humanity_proven: "Proof of humanity verified",
  policy_version: "Verification policy version",
  verification_time: "Verification time",
  attestation_expires_at: "Verification expiration",
};

export function describeCredentialConsent(value: string) {
  try {
    const details = credentialDetailsSchema.parse(JSON.parse(value));
    return details.map(({ credential_configuration_id: id, claims }) => ({
      id,
      name: credentialLabels[id] ?? id,
      claims: claims.map(({ path: [claim] }) => claimLabels[claim] ?? claim),
    }));
  } catch {
    return null;
  }
}
