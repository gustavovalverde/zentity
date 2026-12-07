import "server-only";

import { PRE_AUTH_GRANT_TYPE } from "@better-auth/oidc4vci";
import { eq } from "drizzle-orm";

import { parseStoredStringArray } from "@/lib/db/adapter-compat";
import { db } from "@/lib/db/connection";
import { oauthClients } from "@/lib/db/schema/oauth-provider";

export async function canRedeemCredentialOffers(
  clientId: string
): Promise<boolean> {
  const client = await db
    .select({
      disabled: oauthClients.disabled,
      grantTypes: oauthClients.grantTypes,
      authMethod: oauthClients.tokenEndpointAuthMethod,
    })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientId))
    .limit(1)
    .get();
  return (
    !!client &&
    !client.disabled &&
    Boolean(client.authMethod && client.authMethod !== "none") &&
    parseStoredStringArray(client.grantTypes).includes(PRE_AUTH_GRANT_TYPE)
  );
}
