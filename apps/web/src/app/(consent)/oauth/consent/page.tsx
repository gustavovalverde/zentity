import type { SecurityBadgeInput } from "./_components/client-security-badges";

import { eq } from "drizzle-orm";
import { headers } from "next/headers";

import { env } from "@/env";
import { extractSignedOAuthQuery } from "@/lib/auth/oidc/oauth-query";
import { verifySignedOAuthQuery } from "@/lib/auth/oidc/oauth-request";
import {
  type AuthMode,
  detectAuthMode,
  getCachedSession,
} from "@/lib/auth/session";
import { parseStoredStringArray } from "@/lib/db/adapter-compat";
import { db } from "@/lib/db/connection";
import { oauthClients } from "@/lib/db/schema/oauth-provider";

import { OAuthConsentClient } from "./consent-client";
import {
  areAllRedirectUrisLocal,
  describeCredentialConsent,
  extractMetadataHostname,
} from "./consent-view-model";

const CREDENTIAL_DETAILS = "oidc4vci_authorization_details";

const CONSENT_ERROR_MESSAGES: Record<string, string> = {
  consent_failed: "Unable to process consent request.",
};

export default async function OAuthConsentPage({
  searchParams,
}: Readonly<{
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}>) {
  const params = new URLSearchParams();
  for (const [key, values] of Object.entries(await searchParams)) {
    for (const value of Array.isArray(values) ? values : [values]) {
      if (value !== undefined) {
        params.append(key, value);
      }
    }
  }
  const clientId = params.get("client_id");
  const signedParams = params.has(CREDENTIAL_DETAILS)
    ? extractSignedOAuthQuery(params)
    : null;
  const signedQuery = signedParams
    ? await verifySignedOAuthQuery(signedParams).catch(() => null)
    : null;
  const credentialDetails = signedQuery?.get(CREDENTIAL_DETAILS);
  const credentials = credentialDetails
    ? describeCredentialConsent(credentialDetails)
    : null;
  const credentialConsentInvalid =
    params.has(CREDENTIAL_DETAILS) && !credentials;
  const consentError = params.get("consent_error");

  let clientMeta: {
    name: string;
    icon: string | null;
    uri: string | null;
    metadataUrl: string | null;
    redirectUris: string[] | null;
  } | null = null;
  let clientHostname: string | null = null;
  let isLocalApp = false;
  let optionalScopes: string[] = [];
  let securityBadgeInput: SecurityBadgeInput | null = null;

  if (clientId) {
    const row = await db
      .select({
        name: oauthClients.name,
        icon: oauthClients.icon,
        uri: oauthClients.uri,
        metadata: oauthClients.metadata,
        subjectType: oauthClients.subjectType,
        metadataUrl: oauthClients.metadataUrl,
        redirectUris: oauthClients.redirectUris,
      })
      .from(oauthClients)
      .where(eq(oauthClients.clientId, clientId))
      .limit(1)
      .get();

    if (row?.name) {
      const redirectUris = parseStoredStringArray(row.redirectUris);
      clientMeta = {
        name: row.name,
        icon: row.icon,
        uri: row.uri,
        metadataUrl: row.metadataUrl,
        redirectUris,
      };
      clientHostname = extractMetadataHostname(row.metadataUrl);
      isLocalApp = areAllRedirectUrisLocal(redirectUris);
    }

    let requiresDpop = false;

    if (row?.metadata) {
      const meta = JSON.parse(row.metadata) as Record<string, unknown> | null;
      if (Array.isArray(meta?.optionalScopes)) {
        optionalScopes = meta.optionalScopes as string[];
      }
      if (meta?.dpop_bound_access_tokens === true) {
        requiresDpop = true;
      }
    }

    const isPairwise = row?.subjectType === "pairwise" && !!env.PAIRWISE_SECRET;

    securityBadgeInput = {
      isPairwise,
      requiresDpop,
    };
  }

  // Detect auth mode for vault unlock UI
  const session = await getCachedSession(await headers());
  let authMode: AuthMode = null;
  let wallet: { address: string; chainId: number } | null = null;

  if (session?.user?.id) {
    const detected = await detectAuthMode(session.user.id);
    authMode = detected.authMode;
    wallet = detected.wallet;
  }

  return (
    <OAuthConsentClient
      authMode={authMode}
      clientHostname={clientHostname}
      clientId={clientId}
      clientMeta={clientMeta}
      credentialConsentInvalid={credentialConsentInvalid}
      credentials={credentials ?? []}
      initialErrorMessage={
        consentError
          ? params.get("consent_error_description")?.trim() ||
            CONSENT_ERROR_MESSAGES[consentError] ||
            "Unable to process consent request."
          : null
      }
      isLocalApp={isLocalApp}
      optionalScopes={optionalScopes}
      scopeParam={params.get("scope") ?? ""}
      securityBadgeInput={securityBadgeInput}
      wallet={wallet}
    />
  );
}
