import { createHash } from "node:crypto";

import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";

import { oauthClients } from "../src/lib/db/schema/oauth-provider";
import globalSetup from "./global-setup";

async function provisionVeripassWallet() {
  const {
    E2E_TURSO_DATABASE_URL: dbUrl,
    OIDC4VCI_WALLET_CLIENT_ID: clientId,
    OIDC4VCI_WALLET_CLIENT_SECRET: clientSecret,
  } = process.env;
  if (!(dbUrl?.startsWith("file:") && clientId && clientSecret)) {
    throw new Error("Missing VeriPass wallet or local issuer database for E2E");
  }

  const client = createClient({ url: dbUrl });
  try {
    await drizzle(client)
      .insert(oauthClients)
      .values({
        clientId,
        clientSecret: createHash("sha256")
          .update(clientSecret)
          .digest("base64url"),
        name: "VeriPass E2E Wallet",
        grantTypes: JSON.stringify([
          "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        ]),
        redirectUris: JSON.stringify([]),
        scopes: JSON.stringify(["openid"]),
        subjectType: "pairwise",
        sectorIdentifier: `client/${clientId}`,
        tokenEndpointAuthMethod: "client_secret_basic",
      })
      .run();
  } finally {
    client.close();
  }
}

const baseURL = process.env.PLAYWRIGHT_TEST_BASE_URL ?? "http://localhost:3100";

const config: Parameters<typeof globalSetup>[0] = {
  projects: [
    {
      use: {
        baseURL,
      },
    },
  ],
};

await globalSetup(config);

if (process.argv.includes("--provision-veripass-wallet")) {
  await provisionVeripassWallet();
}
