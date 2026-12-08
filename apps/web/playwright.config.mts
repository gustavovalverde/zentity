/**
 * Playwright configuration with feature-based test projects.
 *
 * Run specific projects:
 *   pnpm test:e2e --project=auth
 *   pnpm test:e2e --project=sign-up
 *   pnpm test:e2e --project=web3-hardhat
 *   pnpm test:e2e --project=web3-sepolia
 *   pnpm test:e2e --project=oidc
 *   pnpm test:e2e --project=dashboard
 */
import { join } from "node:path";

import { defineConfig, devices } from "@playwright/test";

import { resolveJourneyEnvironment } from "./e2e/automation/journey-env";

const authFile = join(import.meta.dirname, "e2e", ".auth", "user.json");
const isOidcOnly = process.env.E2E_OIDC_ONLY === "true";
const isJourney = process.env.E2E_OIDC_JOURNEY === "true";
if (process.env.E2E_RUN_WEB3 === "true") {
  process.env.E2E_IDENTITY_SEED_VARIANT ??= "verified_with_profile";
}
const useExternalServer = process.env.E2E_EXTERNAL_WEB_SERVER === "true";
const useWebServer = !useExternalServer && process.env.E2E_SEPOLIA !== "true";
const defaultBaseURL = useExternalServer
  ? "http://localhost:3000"
  : "http://localhost:3100";
const baseURL = process.env.PLAYWRIGHT_TEST_BASE_URL ?? defaultBaseURL;
const baseUrl = new URL(baseURL);
const webPort = baseUrl.port || (baseUrl.protocol === "https:" ? "443" : "80");
process.env.PLAYWRIGHT_TEST_BASE_URL ??= baseURL;

// When running the technical journey, validate and isolate its local SQLite DB
// before server bootstrap or global setup can touch any external/app database.
// When using an external web server, use the dev server's database (defaults to .data/dev.db).
// Otherwise use the isolated E2E database (e2e/.data/e2e.db).
let e2eDbPath: string;
let e2eDbUrl: string;
if (isJourney) {
  const journeyEnv = resolveJourneyEnvironment(
    process.env,
    import.meta.dirname
  );
  e2eDbPath = journeyEnv.dbPath;
  e2eDbUrl = journeyEnv.dbUrl;
  process.env.E2E_DATABASE_PATH = e2eDbPath;
  process.env.E2E_TURSO_DATABASE_URL = e2eDbUrl;
  process.env.TURSO_DATABASE_URL = e2eDbUrl;
} else {
  const devDbPath = join(import.meta.dirname, ".data", "dev.db");
  e2eDbPath =
    process.env.E2E_DATABASE_PATH ??
    (useExternalServer
      ? devDbPath
      : join(import.meta.dirname, "e2e", ".data", "e2e.db"));
  e2eDbUrl =
    process.env.E2E_TURSO_DATABASE_URL ??
    (e2eDbPath.startsWith("file:") ? e2eDbPath : `file:${e2eDbPath}`);

  process.env.E2E_DATABASE_PATH ??= e2eDbPath;
  process.env.E2E_TURSO_DATABASE_URL ??= e2eDbUrl;
  process.env.TURSO_DATABASE_URL ??= e2eDbUrl;
}
const webServerEnv = {
  TURSO_DATABASE_URL: e2eDbUrl,
  E2E_DATABASE_PATH: e2eDbPath,
  E2E_TURSO_DATABASE_URL: e2eDbUrl,
  PLAYWRIGHT_TEST_BASE_URL: baseURL,
  BETTER_AUTH_SECRET:
    process.env.BETTER_AUTH_SECRET ?? "test-secret-32-chars-minimum........",
  KEY_ENCRYPTION_KEY:
    process.env.KEY_ENCRYPTION_KEY ?? "e2e-key-encryption-key-minimum-32-chars",
  BETTER_AUTH_URL: baseURL,
  NEXT_PUBLIC_APP_URL: baseURL,
  HOSTNAME: baseUrl.hostname,
  PORT: webPort,
  TRUSTED_AGENT_ATTESTERS:
    process.env.TRUSTED_AGENT_ATTESTERS ?? "http://localhost:4999/jwks",
  WALLET_AUDIENCE:
    process.env.WALLET_AUDIENCE ?? "urn:zentity:wallet:zspend-demo",
  NEXT_PUBLIC_WORLD_ID_ENABLED:
    process.env.NEXT_PUBLIC_WORLD_ID_ENABLED ?? "true",
  NEXT_PUBLIC_WORLD_ID_APP_ID:
    process.env.NEXT_PUBLIC_WORLD_ID_APP_ID ??
    "app_e2e000000000000000000000000000",
  WORLD_ID_RP_ID: process.env.WORLD_ID_RP_ID ?? "rp_e2e0000000000000",
  WORLD_ID_RP_SIGNING_KEY:
    process.env.WORLD_ID_RP_SIGNING_KEY ??
    "0x1111111111111111111111111111111111111111111111111111111111111111",
  WORLD_ID_ENVIRONMENT: process.env.WORLD_ID_ENVIRONMENT ?? "staging",
  HUMANITY_HMAC_SECRET:
    process.env.HUMANITY_HMAC_SECRET ?? "e2e-humanity-hmac-secret-32-chars-min",
  MAILPIT_SEND_API_URL: "http://127.0.0.1:4998/api/v1/send",
  ...(process.env.E2E_OIDC_ONLY
    ? { E2E_OIDC_ONLY: process.env.E2E_OIDC_ONLY }
    : {}),
  ...(isJourney ? { E2E_OIDC_JOURNEY: "true" } : {}),
};

const chromeOptions = { ...devices["Desktop Chrome"] };

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: "html",
  globalSetup: "./e2e/global-setup.ts",
  use: {
    baseURL,
    storageState: authFile,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    // Auth tests - foundational, wipe storage to test unauthenticated flows
    {
      name: "auth",
      testMatch: /e2e\/auth\/.*\.spec\.ts/,
      use: chromeOptions,
    },
    // Automation smoke tests - validate the seeded auth session works
    // end-to-end. Runs early so session mutations by later specs (sign-up)
    // don't invalidate the cookie before we can check it.
    {
      name: "automation",
      testMatch: /e2e\/automation\/.*\.spec\.ts/,
      use: chromeOptions,
    },
    // Dashboard tests - requires authenticated session
    {
      name: "dashboard",
      testMatch: /e2e\/dashboard\/.*\.spec\.ts/,
      use: chromeOptions,
    },
    // Sign-up flow tests
    {
      name: "sign-up",
      testMatch: /e2e\/sign-up\/.*\.spec\.ts/,
      use: chromeOptions,
    },
    // Web3 tests with local Hardhat
    {
      name: "web3-hardhat",
      testMatch: /e2e\/web3\/(?!sepolia).*\.spec\.ts/,
      use: chromeOptions,
    },
    // Web3 tests with Sepolia testnet
    {
      name: "web3-sepolia",
      testMatch: /e2e\/web3\/sepolia.*\.spec\.ts/,
      use: chromeOptions,
    },
    // OIDC protocol tests
    {
      name: "oidc",
      testMatch: isJourney
        ? /e2e\/oidc\/pqc-technical-journey\.ts$/
        : /e2e\/oidc\/.*\.spec\.ts/,
      use: chromeOptions,
    },
  ],
  ...(useWebServer
    ? {
        webServer: {
          command: isOidcOnly
            ? "pnpm exec tsx e2e/automation/start-oidc-dev.ts"
            : "pnpm exec tsx e2e/automation/start-web3-dev.ts",
          url: baseURL,
          reuseExistingServer: false,
          timeout: 240 * 1000,
          env: webServerEnv,
        },
      }
    : {}),
});
