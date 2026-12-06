import { existsSync, rmSync } from "node:fs";
import path from "node:path";
import { urlToHttpOptions } from "node:url";

import { bootstrapDevServer } from "./dev-server";
import { resolveJourneyEnvironment } from "./journey-env";

const webRoot = process.cwd();
const journey = process.env.E2E_OIDC_JOURNEY === "true";
const journeyEnv = journey
  ? resolveJourneyEnvironment(process.env, webRoot)
  : undefined;
if (journeyEnv) {
  process.env.E2E_DATABASE_PATH = journeyEnv.dbPath;
  process.env.E2E_TURSO_DATABASE_URL = journeyEnv.dbUrl;
  process.env.TURSO_DATABASE_URL = journeyEnv.dbUrl;
}
const shouldResetDb =
  process.env.E2E_RESET_DB === "true" || process.env.E2E_OIDC_ONLY === "true";
const fallbackDbPath =
  journeyEnv?.dbPath ?? path.join(webRoot, "e2e", ".data", "e2e.db");

function resetNextArtifacts() {
  const nextDir = path.join(webRoot, ".next");
  if (existsSync(nextDir)) {
    rmSync(nextDir, { recursive: true, force: true });
  }
}

bootstrapDevServer({
  hostname: journey
    ? (urlToHttpOptions(
        new URL(process.env.PLAYWRIGHT_TEST_BASE_URL ?? "http://localhost")
      ).hostname ?? undefined)
    : undefined,
  env: {
    ...process.env,
    ...(journey && {
      TRUSTED_ORIGINS: [
        process.env.TRUSTED_ORIGINS,
        "https://journey-rp.example.test",
      ]
        .filter(Boolean)
        .join(","),
    }),
    NEXT_PUBLIC_ENABLE_HARDHAT: "false",
    NEXT_PUBLIC_ENABLE_CONFIDENTIAL_CHAIN: "false",
    NEXT_PUBLIC_APPKIT_ENABLE_WALLETCONNECT: "false",
    NEXT_PUBLIC_APPKIT_ENABLE_INJECTED: "false",
    NEXT_PUBLIC_APPKIT_ENABLE_EIP6963: "false",
    NEXT_PUBLIC_APPKIT_ANALYTICS: "false",
    NEXT_PUBLIC_COOP: "same-origin-allow-popups",
    TURBOPACK: "",
    NEXT_DISABLE_TURBOPACK: "1",
  },
  resetDb: shouldResetDb,
  dbResetFallback: fallbackDbPath,
  beforeSpawn: resetNextArtifacts,
});
