import {
  type CryptoKey,
  createRemoteJWKSet,
  decodeProtectedHeader,
  type JWTPayload,
  type JWTVerifyOptions,
  type JWTVerifyResult,
  jwtVerify,
  type ResolvedKey,
} from "jose";
import { createDiscoveryResolver } from "../protocol/discovery";

const DEFAULT_JWKS_TTL_MS = 5 * 60 * 1000;

type RemoteJwkSet = ReturnType<typeof createRemoteJWKSet>;

type VerifiedToken<T extends JWTPayload> = JWTVerifyResult<T> &
  ResolvedKey<CryptoKey>;

export interface TokenVerifier {
  verify<T extends JWTPayload = JWTPayload>(
    token: string,
    options?: JWTVerifyOptions
  ): Promise<JWTVerifyResult<T>>;
}

export interface JwksTokenVerifierOptions {
  issuer?: string;
  jwksTtlMs?: number;
  jwksUrl: string | URL;
}

export interface OpenIdTokenVerifierOptions {
  discoveryTtlMs?: number;
  discoveryUrl?: string | URL;
  issuerUrl: string | URL;
}

function throwVerificationError(token: string, error: unknown): never {
  if (
    error instanceof Error &&
    (error.name === "NotSupportedError" ||
      (error.cause instanceof Error &&
        error.cause.name === "NotSupportedError"))
  ) {
    const { alg } = decodeProtectedHeader(token);
    if (alg === "ML-DSA-44" || alg === "ML-DSA-65" || alg === "ML-DSA-87") {
      throw new Error(
        `This runtime does not support Web Crypto verification with ${alg}`,
        { cause: error }
      );
    }
  }
  throw error;
}

function toUrl(value: string | URL): URL {
  return value instanceof URL ? value : new URL(value);
}

export function createJwksTokenVerifier(options: JwksTokenVerifierOptions) {
  const jwks = createRemoteJWKSet(toUrl(options.jwksUrl), {
    cacheMaxAge: options.jwksTtlMs ?? DEFAULT_JWKS_TTL_MS,
  });

  return {
    async verify<T extends JWTPayload = JWTPayload>(
      token: string,
      verifyOptions: JWTVerifyOptions = {}
    ): Promise<VerifiedToken<T>> {
      return jwtVerify<T, CryptoKey>(
        token,
        jwks,
        options.issuer
          ? { ...verifyOptions, issuer: options.issuer }
          : verifyOptions
      ).catch((error: unknown) => throwVerificationError(token, error));
    },
  } satisfies TokenVerifier;
}

export function createOpenIdTokenVerifier(options: OpenIdTokenVerifierOptions) {
  const resolver = createDiscoveryResolver({
    issuerUrl: options.issuerUrl,
    ...(options.discoveryUrl ? { discoveryUrl: options.discoveryUrl } : {}),
    ...(typeof options.discoveryTtlMs === "number"
      ? { discoveryTtlMs: options.discoveryTtlMs }
      : {}),
  });
  // One key set per jwks_uri, so a refreshed discovery document that keeps
  // the same jwks_uri keeps jose's key cache.
  let cachedJwks: { jwksUri: string; value: RemoteJwkSet } | undefined;

  async function getVerificationContext() {
    const document = await resolver.read();
    if (!document.jwks_uri) {
      throw new Error("OpenID discovery response missing jwks_uri");
    }

    if (cachedJwks?.jwksUri !== document.jwks_uri) {
      cachedJwks = {
        jwksUri: document.jwks_uri,
        value: createRemoteJWKSet(new URL(document.jwks_uri), {
          cacheMaxAge: DEFAULT_JWKS_TTL_MS,
        }),
      };
    }

    return { issuer: document.issuer, jwks: cachedJwks.value };
  }

  return {
    async verify<T extends JWTPayload = JWTPayload>(
      token: string,
      verifyOptions: JWTVerifyOptions = {}
    ): Promise<VerifiedToken<T>> {
      const context = await getVerificationContext();
      return jwtVerify<T, CryptoKey>(token, context.jwks, {
        ...verifyOptions,
        issuer: context.issuer,
      }).catch((error: unknown) => throwVerificationError(token, error));
    },
  } satisfies TokenVerifier;
}
