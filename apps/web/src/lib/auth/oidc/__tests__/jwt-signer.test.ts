import type { JWK } from "jose";

import { eq } from "drizzle-orm";
import { exportJWK, generateKeyPair, importJWK, jwtVerify } from "jose";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { encryptPrivateKey } from "@/lib/auth/oidc/jwt-signer";
import { db } from "@/lib/db/connection";
import { jwks, oauthClients } from "@/lib/db/schema/oauth-provider";

let signJwt: typeof import("../jwt-signer").signJwt;

describe("jwt-signer multi-algorithm dispatcher", () => {
  let edDsaKid: string;
  let edDsaPublicJwk: JWK;
  let rsaKid: string;
  let rsaPublicJwk: JWK;

  beforeAll(async () => {
    // Clear keys from other test files sharing this DB
    await db.delete(jwks).run();

    // Seed EdDSA key (used for access tokens)
    const edDsa = await generateKeyPair("EdDSA", {
      crv: "Ed25519",
      extractable: true,
    });
    edDsaPublicJwk = await exportJWK(edDsa.publicKey);
    edDsaKid = crypto.randomUUID();

    await db
      .insert(jwks)
      .values({
        id: edDsaKid,
        publicKey: JSON.stringify(edDsaPublicJwk),
        privateKey: encryptPrivateKey(
          JSON.stringify(await exportJWK(edDsa.privateKey))
        ),
        alg: "EdDSA",
        crv: "Ed25519",
      })
      .run();

    // Seed RS256 key (default for id_tokens)
    const rsa = await generateKeyPair("RS256", {
      modulusLength: 2048,
      extractable: true,
    });
    rsaPublicJwk = await exportJWK(rsa.publicKey);
    rsaKid = crypto.randomUUID();

    await db
      .insert(jwks)
      .values({
        id: rsaKid,
        publicKey: JSON.stringify(rsaPublicJwk),
        privateKey: encryptPrivateKey(
          JSON.stringify(await exportJWK(rsa.privateKey))
        ),
        alg: "RS256",
        crv: null,
      })
      .run();

    // Dynamic import to reset module-level cache
    const mod = await import("../jwt-signer");
    signJwt = mod.signJwt;
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("access tokens (payload with scope)", () => {
    it("signs with EdDSA", async () => {
      const token = await signJwt({
        scope: "openid email",
        sub: "user-1",
      });

      const parts = token.split(".");
      expect(parts).toHaveLength(3);

      const header = JSON.parse(
        Buffer.from(parts[0] ?? "", "base64url").toString("utf-8")
      );
      expect(header.alg).toBe("EdDSA");
      expect(header.typ).toBe("JWT");
      expect(header.kid).toBe(edDsaKid);
    });

    it("produces tokens verifiable by jose", async () => {
      const token = await signJwt({
        scope: "openid",
        sub: "user-1",
        iss: "https://zentity.test",
      });

      const key = await importJWK(edDsaPublicJwk, "EdDSA");
      const { payload } = await jwtVerify(token, key);
      expect(payload.sub).toBe("user-1");
      expect(payload.scope).toBe("openid");
    });
  });

  it("uses the requested algorithm even when a token has scope", async () => {
    const token = await signJwt(
      { scope: "openid" },
      { typ: "at+jwt" },
      { signingAlgorithm: "RS256" }
    );
    const key = await importJWK(rsaPublicJwk, "RS256");
    const { protectedHeader, payload } = await jwtVerify(token, key);
    expect(protectedHeader).toMatchObject({
      alg: "RS256",
      kid: rsaKid,
      typ: "at+jwt",
    });
    expect(payload.scope).toBe("openid");
  });

  it("uses the requested algorithm even when a token has no scope", async () => {
    const token = await signJwt({}, undefined, { signingAlgorithm: "EdDSA" });
    const key = await importJWK(edDsaPublicJwk, "EdDSA");
    expect((await jwtVerify(token, key)).protectedHeader.kid).toBe(edDsaKid);
  });

  it("rejects a requested algorithm without a signing key configuration", async () => {
    await expect(
      signJwt({ scope: "openid" }, undefined, { signingAlgorithm: "ES256" })
    ).rejects.toThrow("Unsupported JWT signing algorithm: ES256");
  });

  describe("access token subjects", () => {
    const decodePayload = (token: string) =>
      JSON.parse(
        Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf-8")
      ) as Record<string, unknown>;

    // The provider already gave a pairwise client its own subject (and
    // `ba_sub`); hashing it again would break UserInfo and introspection.
    it("signs the subject it is given", async () => {
      const clientId = `subject-${crypto.randomUUID()}`;
      await db
        .insert(oauthClients)
        .values({
          clientId,
          redirectUris: '["http://localhost:4100/callback"]',
          subjectType: "pairwise",
        })
        .run();
      try {
        const token = await signJwt({
          scope: "openid",
          azp: clientId,
          sub: "pairwise-subject",
          ba_sub: "ciphertext",
        });
        expect(decodePayload(token)).toMatchObject({
          sub: "pairwise-subject",
          ba_sub: "ciphertext",
        });
      } finally {
        await db
          .delete(oauthClients)
          .where(eq(oauthClients.clientId, clientId))
          .run();
      }
    });
  });

  describe("id tokens (no scope)", () => {
    it("signs with RS256 by default", async () => {
      const token = await signJwt({
        aud: "some-client-id",
        sub: "user-1",
        iss: "https://zentity.test",
      });

      const header = JSON.parse(
        Buffer.from(token.split(".")[0] ?? "", "base64url").toString("utf-8")
      );
      expect(header.alg).toBe("RS256");
      expect(header.kid).toBe(rsaKid);
    });

    it("RS256 id_token is verifiable by jose", async () => {
      const token = await signJwt({
        aud: "rs256-verify-test",
        sub: "user-1",
        iss: "https://zentity.test",
      });

      const key = await importJWK(rsaPublicJwk, "RS256");
      const { payload } = await jwtVerify(token, key);
      expect(payload.sub).toBe("user-1");
      expect(payload.iss).toBe("https://zentity.test");
    });

    it("signs RS256 even when the client requests another id_token alg", async () => {
      const testClientId = `alg-pref-${crypto.randomUUID()}`;
      await db
        .insert(oauthClients)
        .values({
          clientId: testClientId,
          redirectUris: '["http://localhost/callback"]',
          metadata: '{"id_token_signed_response_alg":"ES256"}',
        })
        .run();

      try {
        const token = await signJwt({
          aud: testClientId,
          sub: "user-1",
        });

        const header = JSON.parse(
          Buffer.from(token.split(".")[0] ?? "", "base64url").toString("utf-8")
        );
        expect(header.alg).toBe("RS256");
        expect(header.kid).toBe(rsaKid);
      } finally {
        await db
          .delete(oauthClients)
          .where(eq(oauthClients.clientId, testClientId))
          .run();
      }
    });
  });

  describe("token types", () => {
    function headerTyp(token: string): unknown {
      return JSON.parse(
        Buffer.from(token.split(".")[0] ?? "", "base64url").toString("utf-8")
      ).typ;
    }

    it("keeps the type the caller asks for", async () => {
      const logoutToken = await signJwt(
        { aud: "some-client-id", sub: "user-1", events: {} },
        { typ: "logout+jwt" }
      );
      const accessToken = await signJwt(
        { scope: "openid", sub: "client-1", client_id: "client-1" },
        { typ: "at+jwt" }
      );

      expect(headerTyp(logoutToken)).toBe("logout+jwt");
      expect(headerTyp(accessToken)).toBe("at+jwt");
    });

    it("types a JWT as JWT when the caller does not say otherwise", async () => {
      const token = await signJwt({ aud: "some-client-id", sub: "user-1" });

      expect(headerTyp(token)).toBe("JWT");
    });
  });
});
