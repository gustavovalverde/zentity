import { metadataResponse } from "@better-auth/oauth-provider";

import { auth } from "@/lib/auth/auth-config";
import {
  DEFAULT_AUTH_BASE_PATH,
  issuerPathMatches,
} from "@/lib/auth/oidc/well-known";

// Include token_endpoint for wallets that read it from issuer metadata.
export async function GET(
  _request: Request,
  { params }: { params: Promise<{ issuer?: string[] }> }
) {
  const { issuer: issuerSegments } = await params;
  const requestedPath = issuerSegments?.join("/") ?? "";

  if (!issuerPathMatches(requestedPath, DEFAULT_AUTH_BASE_PATH)) {
    return new Response("Not Found", { status: 404 });
  }

  const metadata = await auth.api.getCredentialIssuerMetadata();
  const authServer =
    metadata.authorization_servers?.[0] ?? metadata.credential_issuer;

  return metadataResponse({
    ...metadata,
    token_endpoint: `${authServer}/oauth2/token`,
  });
}
