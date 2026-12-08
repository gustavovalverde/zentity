import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import fixture from "./__fixtures__/mixed-jwks.json";
import {
  createJwksTokenVerifier,
  createOpenIdTokenVerifier,
} from "./token-verifier";

const issuer = "https://issuer.example";
const jwksUrl = `${issuer}/keys`;
const audience = "fixture-rp";

describe("mixed signing keys at the discovered jwks_uri", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: URL) => {
        switch (url.toString()) {
          case `${issuer}/.well-known/openid-configuration`:
            return Response.json({ issuer, jwks_uri: jwksUrl });
          case jwksUrl:
            return Response.json({ keys: fixture.keys });
          default:
            throw new Error("Unexpected issuer URL");
        }
      })
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it.each(["RS256", "EdDSA"] as const)(
    "verifies %s with an AKP in the JWKS",
    async (alg) => {
      const verifier = createOpenIdTokenVerifier({ issuerUrl: issuer });
      const result = await verifier.verify(fixture.tokens[alg], { audience });
      expect(result.protectedHeader.alg).toBe(alg);
      expect(result.payload.sub).toBe("fixture-user");
    }
  );

  it("verifies ML-DSA-65 under the caller's algorithm policy", async () => {
    const verifier = createOpenIdTokenVerifier({ issuerUrl: issuer });
    const token = fixture.tokens["ML-DSA-65"];
    const verification = verifier.verify(token, {
      audience,
      algorithms: ["ML-DSA-65"],
    });
    if (
      "supports" in SubtleCrypto &&
      typeof SubtleCrypto.supports === "function" &&
      SubtleCrypto.supports("verify", "ML-DSA-65")
    ) {
      await expect(verification).resolves.toMatchObject({
        protectedHeader: { alg: "ML-DSA-65" },
        payload: { sub: "fixture-user" },
      });
    } else {
      await expect(verification).rejects.toThrow(
        "This runtime does not support Web Crypto verification with ML-DSA-65"
      );
    }
    await expect(
      verifier.verify(token, { audience, algorithms: ["RS256", "EdDSA"] })
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });
  });

  it("reports a missing verification operation after importing the key", async () => {
    const unavailable = new DOMException(
      "Unsupported operation",
      "NotSupportedError"
    );
    vi.spyOn(crypto.subtle, "verify").mockRejectedValueOnce(unavailable);
    const verifier = createOpenIdTokenVerifier({ issuerUrl: issuer });
    await expect(
      verifier.verify(fixture.tokens["ML-DSA-65"], {
        audience,
        algorithms: ["ML-DSA-65"],
      })
    ).rejects.toThrow(
      "This runtime does not support Web Crypto verification with ML-DSA-65"
    );
  });

  it.each([
    ["discovery", () => createOpenIdTokenVerifier({ issuerUrl: issuer })],
    ["explicit JWKS", () => createJwksTokenVerifier({ issuer, jwksUrl })],
  ] as const)(
    "explains missing Web Crypto support with %s",
    async (_mode, createVerifier) => {
      const unavailable = new DOMException(
        "Unrecognized algorithm name",
        "NotSupportedError"
      );
      vi.spyOn(crypto.subtle, "importKey").mockRejectedValueOnce(unavailable);
      await expect(
        createVerifier().verify(fixture.tokens["ML-DSA-65"], {
          audience,
          algorithms: ["ML-DSA-65"],
        })
      ).rejects.toMatchObject({
        message:
          "This runtime does not support Web Crypto verification with ML-DSA-65",
        cause: unavailable,
      });
    }
  );
});
