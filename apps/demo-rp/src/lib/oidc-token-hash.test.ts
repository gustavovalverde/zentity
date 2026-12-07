// @vitest-environment node

import { generateKeyPair } from "jose";
import { describe, expect, it, vi } from "vitest";
import { validateAtHash } from "./oidc-token-hash";

// OIDC Token Hash Algorithms draft 00, Table 2. OpenSSL and @noble/hashes
// independently produce these left-half digests for the same ASCII token.
const ACCESS_TOKEN =
  "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL";
const SHA256 = "xsZZrUssMXjL3FBlzoSh2g";
const SHA384 = "adt46pcdiB-l6eTNifgoVM-5AIJAxq84";
const SHA512 = "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY";
const SHAKE114 =
  "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3LAL7REi9JYutRW_s1yE4lD8cOfMZf83gi4";
const SHAKE64 = "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I";

describe("OIDC at_hash", () => {
  it.each([
    ["RS256", SHA256],
    ["PS256", SHA256],
    ["ES256", SHA256],
    ["RS384", SHA384],
    ["PS384", SHA384],
    ["ES384", SHA384],
    ["RS512", SHA512],
    ["PS512", SHA512],
    ["ES512", SHA512],
    ["ML-DSA-44", SHAKE64],
    ["ML-DSA-65", SHAKE64],
    ["ML-DSA-87", SHAKE64],
  ] as const)(
    "checks the published %s vector against the signing key",
    async (alg, expected) => {
      const { publicKey } = await generateKeyPair(alg);
      await expect(
        validateAtHash(ACCESS_TOKEN, expected, alg, publicKey)
      ).resolves.toBeUndefined();
    }
  );

  it.each([
    ["Ed25519", SHA512],
    ["Ed448", SHAKE114],
  ] as const)(
    "resolves EdDSA with a verified %s key",
    async (curve, expected) => {
      const { publicKey } = (await crypto.subtle.generateKey(curve, false, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      await validateAtHash(ACCESS_TOKEN, expected, "EdDSA", publicKey);
      await validateAtHash(ACCESS_TOKEN, expected, curve, publicKey);
    }
  );

  it("uses portable SHAKE256 when Web Crypto lacks the digest", async () => {
    const { publicKey } = await generateKeyPair("ML-DSA-65");
    vi.spyOn(crypto.subtle, "digest").mockRejectedValueOnce(
      new DOMException("Unsupported", "NotSupportedError")
    );
    await validateAtHash(ACCESS_TOKEN, SHAKE64, "ML-DSA-65", publicKey);
  });

  it.each(["unknown256", "RS384", "EdDSA", "ML-DSA-65"])(
    "rejects %s with an RS256 key",
    async (alg) => {
      const { publicKey } = await generateKeyPair("RS256");
      await expect(
        validateAtHash(ACCESS_TOKEN, SHA256, alg, publicKey)
      ).rejects.toThrow("Unsupported ID token at_hash");
    }
  );
});
