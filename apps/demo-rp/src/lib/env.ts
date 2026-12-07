import { createEnv } from "@t3-oss/env-nextjs";
import { z } from "zod";

const TRAILING_SLASHES = /\/+$/;

const KNOWN_INSECURE_SECRETS = new Set(["demo-rp-secret-at-least-32-chars"]);

export const env = createEnv({
  server: {
    NODE_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),

    BETTER_AUTH_SECRET: z
      .string()
      .min(1)
      .refine(
        (s) =>
          process.env.NODE_ENV !== "production" ||
          (s.length >= 32 && !KNOWN_INSECURE_SECRETS.has(s)),
        "BETTER_AUTH_SECRET must be at least 32 characters and not a known placeholder in production"
      ),

    ZENTITY_URL: z
      .string()
      .default("http://localhost:3000")
      .transform((s) => s.replace(TRAILING_SLASHES, "")),
    PQ_SIGNING_ENABLED: z
      .stringbool({
        truthy: ["true", "1"],
        falsy: ["false", "0"],
        case: "sensitive",
      })
      .default(false),

    // Derives the one DPoP key that binds every Zentity sign-in token. It
    // must outlive the stored tokens and differ from ZPAY_DPOP_KEY_SEED.
    OAUTH_DPOP_KEY_SEED: z
      .string()
      .min(32)
      .optional()
      .refine(
        (s) => process.env.NODE_ENV !== "production" || s !== undefined,
        "OAUTH_DPOP_KEY_SEED is required in production"
      ),

    // Default matches the bind address shipped in zpay-runtime's
    // Dockerfile and docker-compose. Running `docker compose up` next
    // to `pnpm dev` is enough; production overrides this with a
    // reachable host.
    ZPAY_URL: z
      .string()
      .default("http://127.0.0.1:8080")
      .transform((s) => s.replace(TRAILING_SLASHES, "")),
    ZPAY_PAYEE_ID: z.string().default("aether-demo"),
    ZPAY_DPOP_KEY_SEED: z.string().min(32).optional(),

    // zspend-runtime endpoint (Proposal-0003 Phase 4). Defaults to the
    // bind address shipped by zspend-runtime's docker-compose entry; the
    // Aether BFF orchestrator posts to /v1/payments/sign here to obtain a
    // signed payload before forwarding to zpay /settle.
    ZSPEND_URL: z
      .string()
      .default("http://127.0.0.1:8090")
      .transform((s) => s.replace(TRAILING_SLASHES, "")),

    DATABASE_URL: z.string().default("file:./.data/demo-rp.db"),
    DATABASE_AUTH_TOKEN: z.string().optional(),

    OIDC4VCI_WALLET_CLIENT_ID: z.string().optional(),
    OIDC4VCI_WALLET_CLIENT_SECRET: z.string().optional(),
    VERIFIER_CERT_PATH: z.string().default(".data/certs/"),
    VERIFIER_LEAF_PEM: z.string().optional(),
    VERIFIER_CA_PEM: z.string().optional(),
    VERIFIER_LEAF_KEY_PEM: z.string().optional(),
    ZENTITY_JWKS_URL: z.string().optional(),
    // The x402 facilitator that verifies and settles payments; @x402/core's
    // public facilitator when unset.
    X402_FACILITATOR_URL: z.string().url().optional(),

    BASE_SEPOLIA_RPC_URL: z.string().default("https://sepolia.base.org"),
    BASE_SEPOLIA_IDENTITY_REGISTRY_MIRROR: z.string().optional(),
  },

  client: {
    NEXT_PUBLIC_APP_URL: z.string().default("http://localhost:3102"),
    NEXT_PUBLIC_ZENTITY_URL: z
      .string()
      .default("http://localhost:3000")
      .transform((s) => s.replace(TRAILING_SLASHES, "")),
  },

  emptyStringAsUndefined: true,
  skipValidation: process.env.NEXT_PHASE === "phase-production-build",

  runtimeEnv: {
    NODE_ENV: process.env.NODE_ENV,
    BETTER_AUTH_SECRET: process.env.BETTER_AUTH_SECRET,
    ZENTITY_URL: process.env.ZENTITY_URL,
    PQ_SIGNING_ENABLED: process.env.PQ_SIGNING_ENABLED,
    OAUTH_DPOP_KEY_SEED: process.env.OAUTH_DPOP_KEY_SEED,
    ZPAY_URL: process.env.ZPAY_URL,
    ZPAY_PAYEE_ID: process.env.ZPAY_PAYEE_ID,
    ZPAY_DPOP_KEY_SEED: process.env.ZPAY_DPOP_KEY_SEED,
    ZSPEND_URL: process.env.ZSPEND_URL,
    DATABASE_URL: process.env.DATABASE_URL,
    DATABASE_AUTH_TOKEN: process.env.DATABASE_AUTH_TOKEN,
    OIDC4VCI_WALLET_CLIENT_ID: process.env.OIDC4VCI_WALLET_CLIENT_ID,
    OIDC4VCI_WALLET_CLIENT_SECRET: process.env.OIDC4VCI_WALLET_CLIENT_SECRET,
    VERIFIER_CERT_PATH: process.env.VERIFIER_CERT_PATH,
    VERIFIER_LEAF_PEM: process.env.VERIFIER_LEAF_PEM,
    VERIFIER_CA_PEM: process.env.VERIFIER_CA_PEM,
    VERIFIER_LEAF_KEY_PEM: process.env.VERIFIER_LEAF_KEY_PEM,
    ZENTITY_JWKS_URL: process.env.ZENTITY_JWKS_URL,
    X402_FACILITATOR_URL: process.env.X402_FACILITATOR_URL,
    BASE_SEPOLIA_RPC_URL: process.env.BASE_SEPOLIA_RPC_URL,
    BASE_SEPOLIA_IDENTITY_REGISTRY_MIRROR:
      process.env.BASE_SEPOLIA_IDENTITY_REGISTRY_MIRROR,
    NEXT_PUBLIC_APP_URL: process.env.NEXT_PUBLIC_APP_URL,
    NEXT_PUBLIC_ZENTITY_URL: process.env.NEXT_PUBLIC_ZENTITY_URL,
  },
});
