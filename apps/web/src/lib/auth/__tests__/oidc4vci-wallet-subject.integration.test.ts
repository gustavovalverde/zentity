import type { oidc4vci } from "@better-auth/oidc4vci";
import type { Session } from "@/lib/auth/auth-config";

import { setTimeout as delay } from "node:timers/promises";
import { inflateSync } from "node:zlib";

import { makeSignature } from "better-auth/crypto";
import { and, eq, isNotNull, sql } from "drizzle-orm";
import {
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  type JWTPayload,
  SignJWT,
} from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { POST as detachHumanity } from "@/app/api/humanity/[provider]/detach/route";
import { env } from "@/env";
import { auth } from "@/lib/auth/auth-config";
import { readCredentialDatabaseClock } from "@/lib/auth/oidc/credential-expiry";
import {
  resolveCredentialClaimEvidence,
  resolveCredentialExpiry,
} from "@/lib/auth/oidc/disclosure/claims";
import { db } from "@/lib/db/connection";
// biome-ignore lint/performance/noNamespaceImport: Advance the clock after the binding write.
import * as humanityQueries from "@/lib/db/queries/humanity";
import {
  attachHumanityCredential,
  detachHumanityCredential,
} from "@/lib/db/queries/humanity";
import {
  createVerification,
  getIdentityBundleByUserId,
  revokeIdentity,
  upsertIdentityBundle,
} from "@/lib/db/queries/identity";
import {
  humanityCredentials,
  identityValidityEvents,
} from "@/lib/db/schema/identity";
import { oauthClients, pairwiseSubjects } from "@/lib/db/schema/oauth-provider";
import {
  OIDC4VCI_ALLOCATED_STATUS,
  OIDC4VCI_PREPARED_STATUS,
  OIDC4VCI_PROVISIONAL_STATUS,
  OIDC4VCI_REVOKED_STATUS,
  OIDC4VCI_VALID_STATUS,
  oidc4vciApprovals,
  oidc4vciIssuedCredentials,
} from "@/lib/db/schema/oidc-credentials";
import { verificationChecks } from "@/lib/db/schema/privacy";
import { markDueIdentitiesStale } from "@/lib/identity/validity/freshness";
import { recordValidityTransition } from "@/lib/identity/validity/transition";
import { VERIFICATION_CHECK_TYPES } from "@/lib/identity/verification/compliance";
// biome-ignore lint/performance/noNamespaceImport: Spy on the claims read before the issuer allocates status.
import * as verificationReadModel from "@/lib/identity/verification/read-model";
import { recordProofVerification } from "@/lib/privacy/zk/verification-evidence";
import { verifyZkPassportProofs } from "@/lib/privacy/zk/zkpassport-verifier";
import { passportChipRouter } from "@/lib/trpc/routers/passport-chip";
import {
  createTestSession,
  createTestUser,
  resetDatabase,
  seedTestChipEvidence,
} from "@/test-utils/db-test-utils";
import {
  buildDpopProof,
  createTestDpopKeyPair,
  type DpopKeyPair,
  postTokenWithDpop,
} from "@/test-utils/dpop-test-utils";

vi.mock("@/env", async (importOriginal) => {
  const { env: testEnv } = await importOriginal<typeof import("@/env")>();
  return { env: { ...testEnv, E2E_OIDC_ONLY: true } };
});

vi.mock("@/lib/auth/oidc/disclosure/claims", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/lib/auth/oidc/disclosure/claims")>();
  return {
    ...actual,
    resolveCredentialExpiry: vi.fn(actual.resolveCredentialExpiry),
  };
});

vi.mock("@/lib/privacy/zk/zkpassport-verifier", () => ({
  verifyZkPassportProofs: vi.fn(),
}));
vi.mock("@/lib/privacy/fhe/encryption", () => ({
  scheduleFheEncryption: vi.fn(),
}));

const APP_URL = "http://localhost:3000";
const AUTH_URL = `${APP_URL}/api/auth`;
const CREDENTIAL_URL = `${AUTH_URL}/oidc4vci/credential`;
const DEFERRED_URL = `${CREDENTIAL_URL}/deferred`;
const PRE_AUTHORIZED_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const CREDENTIAL_CONFIGURATION_ID = "identity_verification";
const DEFERRED_CONFIGURATION_ID = "identity_verification_deferred";
const MS_PER_DAY = 24 * 60 * 60 * 1000;

describe("OIDC4VCI wallet subjects", () => {
  let userId: string;
  let sessionCookie: string;
  const walletSecrets = new Map<string, string>();

  beforeEach(async () => {
    await resetDatabase();
    walletSecrets.clear();
    userId = await createTestUser();
    await establishSession();
  });

  async function establishSession() {
    const { token } = await createTestSession(userId);
    const signature = await makeSignature(token, env.BETTER_AUTH_SECRET);
    sessionCookie = `better-auth.session_token=${token}.${signature}`;
  }

  afterEach(() => {
    vi.useRealTimers();
  });

  function sessionRequest(path: string, body: Record<string, unknown>) {
    return auth.handler(
      new Request(`${AUTH_URL}${path}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          cookie: sessionCookie,
          Origin: APP_URL,
        },
        body: JSON.stringify(body),
      })
    );
  }

  /** A wallet registered through `/oauth2/create-client`, which is pairwise. */
  async function registerWallet(): Promise<string> {
    const response = await sessionRequest("/oauth2/create-client", {
      client_name: "Registered Wallet",
      redirect_uris: ["https://wallet.example/cb"],
      token_endpoint_auth_method: "client_secret_post",
      grant_types: [PRE_AUTHORIZED_GRANT_TYPE],
      skip_consent: true,
    });
    const body = (await response.json()) as {
      client_id?: string;
      client_secret?: string;
    };
    if (!(body.client_id && body.client_secret)) {
      throw new Error(`client registration failed: ${JSON.stringify(body)}`);
    }
    walletSecrets.set(body.client_id, body.client_secret);
    return body.client_id;
  }

  async function preAuthorizedCode(
    clientId: string,
    claims?: string[],
    configurationId = CREDENTIAL_CONFIGURATION_ID
  ): Promise<string> {
    const response = await sessionRequest("/oidc4vci/credential-offer", {
      client_id: clientId,
      credential_configuration_id: configurationId,
      ...(claims ? { claims: claims.map((name) => ({ path: [name] })) } : {}),
    });
    const body = (await response.json()) as {
      credential_offer?: {
        grants?: Record<string, { "pre-authorized_code"?: string }>;
      };
    };
    const code =
      body.credential_offer?.grants?.[PRE_AUTHORIZED_GRANT_TYPE]?.[
        "pre-authorized_code"
      ];
    if (!code) {
      throw new Error(`credential offer failed: ${JSON.stringify(body)}`);
    }
    return code;
  }

  async function redeemWalletOffer(
    clientId: string,
    keyPair: DpopKeyPair,
    claims?: string[],
    configurationId = CREDENTIAL_CONFIGURATION_ID
  ) {
    const clientSecret = walletSecrets.get(clientId);
    if (!clientSecret) {
      throw new Error("Missing registered wallet credentials");
    }
    const { status, json } = await postTokenWithDpop(
      {
        grant_type: PRE_AUTHORIZED_GRANT_TYPE,
        "pre-authorized_code": await preAuthorizedCode(
          clientId,
          claims,
          configurationId
        ),
        client_id: clientId,
        client_secret: clientSecret,
      },
      keyPair
    );
    if (status !== 200) {
      throw new Error(`token request failed: ${JSON.stringify(json)}`);
    }
    return json as {
      access_token: string;
      authorization_details?: { credential_identifiers?: string[] }[];
    };
  }

  async function walletToken(
    clientId: string,
    keyPair: DpopKeyPair,
    claims?: string[],
    configurationId = CREDENTIAL_CONFIGURATION_ID
  ): Promise<string> {
    const token = await redeemWalletOffer(
      clientId,
      keyPair,
      claims,
      configurationId
    );
    return token.access_token;
  }

  async function requestCredential(
    accessToken: string,
    keyPair: DpopKeyPair,
    selector:
      | { credential_configuration_id: string }
      | {
          credential_identifier: string;
        } = { credential_configuration_id: CREDENTIAL_CONFIGURATION_ID }
  ): Promise<Response> {
    const nonceResponse = await auth.handler(
      new Request(`${AUTH_URL}/oidc4vci/nonce`, { method: "POST" })
    );
    const { c_nonce } = (await nonceResponse.json()) as { c_nonce: string };
    const holder = await generateKeyPair("EdDSA");
    const proofJwt = await new SignJWT({ nonce: c_nonce })
      .setProtectedHeader({
        alg: "EdDSA",
        jwk: await exportJWK(holder.publicKey),
        typ: "openid4vci-proof+jwt",
      })
      .setIssuedAt()
      .setAudience(AUTH_URL)
      .sign(holder.privateKey);
    return auth.handler(
      new Request(CREDENTIAL_URL, {
        method: "POST",
        headers: {
          Authorization: `DPoP ${accessToken}`,
          DPoP: await buildDpopProof(
            keyPair,
            "POST",
            CREDENTIAL_URL,
            accessToken
          ),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ...selector,
          proofs: { jwt: [proofJwt] },
        }),
      })
    );
  }

  async function pollDeferredCredential(
    accessToken: string,
    keyPair: DpopKeyPair,
    transactionId: string
  ): Promise<Response> {
    return auth.handler(
      new Request(DEFERRED_URL, {
        method: "POST",
        headers: {
          Authorization: `DPoP ${accessToken}`,
          DPoP: await buildDpopProof(
            keyPair,
            "POST",
            DEFERRED_URL,
            accessToken
          ),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ transaction_id: transactionId }),
      })
    );
  }

  /** Redeems an offer for the wallet and requests its credential. */
  async function issueToWallet(clientId: string, claims?: string[]) {
    const keyPair = await createTestDpopKeyPair();
    const accessToken = await walletToken(clientId, keyPair, claims);
    const response = await requestCredential(accessToken, keyPair);
    const body = (await response.json()) as {
      credentials?: Array<{ credential: string }>;
    };
    const credential = body.credentials?.[0]?.credential;
    if (!credential) {
      throw new Error(
        `credential request failed (${response.status}): ${JSON.stringify(body)}`
      );
    }
    const [sdJwt] = credential.split("~");
    const records = await db
      .select({ userId: oidc4vciIssuedCredentials.userId })
      .from(oidc4vciIssuedCredentials)
      .all();
    return {
      status: response.status,
      tokenClaims: decodeJwt(accessToken),
      credential,
      credentialClaims: decodeJwt(sdJwt ?? ""),
      records,
    };
  }

  function seedChipEvidence(expiresAt?: string) {
    return seedTestChipEvidence(userId, expiresAt);
  }

  async function seedHumanity(expiresAt: string | null = null) {
    return await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "test-wallet-humanity",
      expiresAt,
    });
  }

  async function seedLegacyStatus(createdAt = new Date(), statusListIndex = 0) {
    return await db
      .insert(oidc4vciIssuedCredentials)
      .values({
        userId,
        credentialConfigurationId: CREDENTIAL_CONFIGURATION_ID,
        format: "dc+sd-jwt",
        statusListId: "legacy",
        statusListIndex,
        createdAt,
      })
      .returning()
      .get();
  }

  function disclosedClaims(credential: string): Record<string, unknown> {
    return Object.fromEntries(
      credential
        .split("~")
        .slice(1)
        .filter(Boolean)
        .map((value) => {
          const [, name, claim] = JSON.parse(
            Buffer.from(value, "base64url").toString("utf8")
          ) as [string, string, unknown];
          return [name, claim];
        })
    );
  }

  async function detachWorldId() {
    return await detachHumanity(
      new Request(`${APP_URL}/api/humanity/world_id_orb/detach`, {
        method: "POST",
        headers: { cookie: sessionCookie, Origin: APP_URL },
      }),
      { params: Promise.resolve({ provider: "world_id_orb" }) }
    );
  }

  async function issueBeforeChipExpiry() {
    const { expiresAt, verificationId } = await seedChipEvidence();
    const wallet = await registerWallet();
    const issued = await issueToWallet(wallet);
    return { expiresAt, issued, verificationId, wallet };
  }

  async function publishedStatus(credentialClaims: JWTPayload) {
    const { idx, uri } = (
      credentialClaims.status as {
        status_list: { idx: number; uri: string };
      }
    ).status_list;
    const response = await auth.handler(new Request(uri));
    if (!response.ok) {
      throw new Error(`Status list request returned ${response.status}`);
    }
    const { bits, lst } = decodeJwt(await response.text()).status_list as {
      bits: number;
      lst: string;
    };
    if (bits !== 1) {
      throw new Error(`Expected one bit per status entry, got ${bits}`);
    }
    const bytes = inflateSync(Buffer.from(lst, "base64url"));
    const byte = bytes.readUInt8(Math.floor(idx / 8));
    return Math.floor(byte / 2 ** (idx % 8)) % 2;
  }

  it("rechecks the evidence revision even when the verification ID is unchanged", async () => {
    const { expiresAt, verificationId } = await seedChipEvidence();
    const { claims, issuanceContext } =
      await resolveCredentialClaimEvidence(userId);
    expect(claims).toMatchObject({ chip_verified: true, verified: true });
    expect(issuanceContext).toMatchObject({ verificationId });
    const [status] = await db
      .insert(oidc4vciIssuedCredentials)
      .values({
        userId,
        credentialConfigurationId: CREDENTIAL_CONFIGURATION_ID,
        format: "dc+sd-jwt",
        statusListId: "provisional",
        statusListIndex: 0,
        status: OIDC4VCI_PROVISIONAL_STATUS,
      })
      .returning();
    expect(status).toBeDefined();
    if (!status) {
      throw new Error("Missing provisional status");
    }
    const check = () =>
      resolveCredentialExpiry({
        userId,
        issuanceContext,
        statusListId: status.statusListId,
        statusListIndex: status.statusListIndex,
      });
    await expect(check()).resolves.toEqual(
      new Date(new Date(expiresAt).setUTCHours(0, 0, 0, 0))
    );

    await db
      .update(verificationChecks)
      .set({ evidenceRef: "replacement-evidence" })
      .where(eq(verificationChecks.verificationId, verificationId))
      .run();

    await expect(check()).resolves.toEqual(new Date(0));
  });

  it("revokes a legacy status when humanity is detached and preserves the revocation on retry", async () => {
    const evidence = await seedHumanity();
    const attachedAt = Date.parse(evidence.attachedAt);
    const earlier = await seedLegacyStatus(new Date(attachedAt - 1), 1);
    const status = await seedLegacyStatus(new Date(attachedAt));
    const loadStatus = (id: string) =>
      db.query.oidc4vciIssuedCredentials.findFirst({
        where: eq(oidc4vciIssuedCredentials.id, id),
      });

    expect(await (await detachWorldId()).json()).toMatchObject({
      detached: true,
    });
    const revoked = await loadStatus(status.id);
    expect(revoked).toMatchObject({ status: 1, revokedAt: expect.any(Date) });
    expect(await loadStatus(earlier.id)).toMatchObject({
      status: 0,
      revokedAt: null,
    });
    expect(await (await detachWorldId()).json()).toMatchObject({
      detached: false,
    });
    expect(await loadStatus(status.id)).toEqual(revoked);
  });

  it("revokes pre-expiry legacy statuses once when humanity evidence expires", async () => {
    const expiry = new Date(Date.now() + 15_000);
    const evidence = await seedHumanity(expiry.toISOString());
    const earlier = await seedLegacyStatus(
      new Date(Date.parse(evidence.attachedAt) - 1),
      2
    );
    const status = await seedLegacyStatus();
    const laterStatus = await seedLegacyStatus(
      new Date(expiry.getTime() + 1),
      1
    );
    const loadStatus = (id: string) =>
      db.query.oidc4vciIssuedCredentials.findFirst({
        where: eq(oidc4vciIssuedCredentials.id, id),
      });

    await markDueIdentitiesStale({ now: expiry.toISOString() });
    expect(await loadStatus(status.id)).toMatchObject({
      status: 1,
      revokedAt: expiry,
    });
    await markDueIdentitiesStale({
      now: new Date(expiry.getTime() + 1000).toISOString(),
    });
    expect(await loadStatus(status.id)).toMatchObject({
      status: 1,
      revokedAt: expiry,
    });
    expect(await loadStatus(laterStatus.id)).toMatchObject({
      status: 0,
      revokedAt: null,
    });
    expect(await loadStatus(earlier.id)).toMatchObject({
      status: 0,
      revokedAt: null,
    });
  });

  it("keeps a credential issued before the user's first humanity attachment valid", async () => {
    await seedChipEvidence();
    const issued = await issueToWallet(await registerWallet());
    expect(disclosedClaims(issued.credential).humanity_proven).toBe(false);

    await seedHumanity();
    expect((await detachWorldId()).status).toBe(200);
    expect(await publishedStatus(issued.credentialClaims)).toBe(0);
  });

  it("denies issuance when humanity is detached before status allocation", async () => {
    await seedChipEvidence();
    await seedHumanity();
    const keyPair = await createTestDpopKeyPair();
    const accessToken = await walletToken(await registerWallet(), keyPair);
    const loadReadModel = verificationReadModel.loadVerificationReadModel;
    vi.spyOn(
      verificationReadModel,
      "loadVerificationReadModel"
    ).mockImplementationOnce(async (id, activeHumanity) => {
      const model = await loadReadModel(id, activeHumanity);
      expect(model.compliance.humanity.proven).toBe(true);
      expect((await detachWorldId()).status).toBe(200);
      return model;
    });

    const response = await requestCredential(accessToken, keyPair);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({
      error: "credential_request_denied",
    });
    expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual([]);
  });

  it.each(["document", "humanity"])(
    "caps each credential at the UTC day of the %s evidence deadline",
    async (evidence) => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const databaseClock = vi.spyOn(db, "get").mockResolvedValue({
          now: new Date().toISOString(),
        });
        const { expiresAt: documentExpiry } = await seedChipEvidence(
          new Date(Date.now() + 365 * MS_PER_DAY).toISOString()
        );
        const expiresAt =
          evidence === "humanity"
            ? new Date(
                Date.parse(documentExpiry) - 2 * MS_PER_DAY
              ).toISOString()
            : documentExpiry;
        if (evidence === "humanity") {
          await seedHumanity(expiresAt);
        }
        const wallet = await registerWallet();
        const first = await issueToWallet(wallet);
        vi.setSystemTime(Date.now() + 60_000);
        databaseClock.mockResolvedValue({ now: new Date().toISOString() });
        const second = await issueToWallet(wallet);
        const dayBoundary = new Date(expiresAt).setUTCHours(0, 0, 0, 0);
        expect(first.credentialClaims.exp).toBe(dayBoundary / 1000);
        expect(second.credentialClaims.exp).toBe(dayBoundary / 1000);
        expect(second.credentialClaims.iat).not.toBe(
          first.credentialClaims.iat
        );
        expect(second.credentialClaims.cnf).not.toEqual(
          first.credentialClaims.cnf
        );
        expect(await publishedStatus(first.credentialClaims)).toBe(0);
        expect(await publishedStatus(second.credentialClaims)).toBe(0);
      } finally {
        vi.useRealTimers();
      }
    }
  );

  it("uses the normal credential lifetime when it ends before the evidence cap", async () => {
    await seedChipEvidence(
      new Date(Date.now() + 367 * MS_PER_DAY).toISOString()
    );
    const { credentialClaims } = await issueToWallet(await registerWallet());
    expect(credentialClaims.exp).toBe(
      Number(credentialClaims.iat) + (365 * MS_PER_DAY) / 1000
    );
  });

  it("keeps iat signed and refuses offers that ask to disclose it selectively", async () => {
    await seedChipEvidence();
    const clientId = await registerWallet();
    const offer = await sessionRequest("/oidc4vci/credential-offer", {
      client_id: clientId,
      credential_configuration_id: CREDENTIAL_CONFIGURATION_ID,
      claims: [{ path: ["iat"] }],
    });
    expect(offer.status).toBe(400);
    expect(await offer.json()).toMatchObject({
      error: "invalid_request",
      error_description: "protected claim iat cannot be selectively disclosed",
    });

    const { credentialClaims, credential } = await issueToWallet(clientId, [
      "chip_verified",
    ]);
    expect(credentialClaims.iat).toBeTypeOf("number");
    expect(disclosedClaims(credential)).toEqual({ chip_verified: true });
  });

  it.each([false, true])(
    "keeps capped expiry at UTC midnight across a signing clock boundary (deferred=%s)",
    async (deferred) => {
      const { expiresAt } = await seedChipEvidence();
      const configurationId = deferred
        ? DEFERRED_CONFIGURATION_ID
        : CREDENTIAL_CONFIGURATION_ID;
      const keyPair = await createTestDpopKeyPair();
      const accessToken = await walletToken(
        await registerWallet(),
        keyPair,
        undefined,
        configurationId
      );
      const pendingResponse = deferred
        ? await requestCredential(accessToken, keyPair, {
            credential_configuration_id: configurationId,
          })
        : null;
      const transaction = pendingResponse
        ? ((await pendingResponse.json()) as { transaction_id: string })
        : null;
      if (pendingResponse) {
        expect(pendingResponse.status).toBe(202);
      }

      const lastMillisecond = Math.floor(Date.now() / 1000) * 1000 + 999;
      let sample = lastMillisecond;
      const get = db.get.bind(db);
      vi.spyOn(db, "get").mockImplementation(() =>
        get(sql`select ${new Date(sample).toISOString()} as now`)
      );
      const expiryHook = vi.mocked(resolveCredentialExpiry);
      const resolveExpiry = expiryHook.getMockImplementation();
      if (!resolveExpiry) {
        throw new Error("Missing expiry hook");
      }
      expiryHook.mockImplementationOnce((input) => {
        sample = lastMillisecond + 1;
        return resolveExpiry(input);
      });

      const response = transaction
        ? await pollDeferredCredential(
            accessToken,
            keyPair,
            transaction.transaction_id
          )
        : await requestCredential(accessToken, keyPair, {
            credential_configuration_id: configurationId,
          });
      expect(response.status).toBe(200);
      const { credentials } = (await response.json()) as {
        credentials: { credential: string }[];
      };
      expect(
        decodeJwt(credentials[0]?.credential.split("~")[0] ?? "")
      ).toMatchObject({
        iat: Math.floor(lastMillisecond / 1000),
        exp: new Date(expiresAt).setUTCHours(0, 0, 0, 0) / 1000,
      });
      expect(
        await db.select().from(oidc4vciIssuedCredentials).all()
      ).toMatchObject([{ status: 0 }]);
    }
  );

  it("collects a deferred credential when the app signing clock leads the database", async () => {
    const cap = new Date().setUTCHours(48, 0, 0, 0);
    await seedChipEvidence(new Date(cap + MS_PER_DAY / 2).toISOString());
    const keyPair = await createTestDpopKeyPair();
    const accessToken = await walletToken(
      await registerWallet(),
      keyPair,
      undefined,
      DEFERRED_CONFIGURATION_ID
    );
    const pending = await requestCredential(accessToken, keyPair, {
      credential_configuration_id: DEFERRED_CONFIGURATION_ID,
    });
    expect(pending.status).toBe(202);
    const { transaction_id: transactionId } = (await pending.json()) as {
      transaction_id: string;
    };

    const earliestDatabaseTime = await readCredentialDatabaseClock();
    const latestDatabaseTime = earliestDatabaseTime + 60_000;
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(latestDatabaseTime);
    let response: Response;
    try {
      response = await pollDeferredCredential(
        accessToken,
        keyPair,
        transactionId
      );
    } finally {
      vi.useRealTimers();
    }
    expect(response.status).toBe(200);
    const { credentials } = (await response.json()) as {
      credentials: { credential: string }[];
    };
    const { iat, exp } = decodeJwt(
      credentials[0]?.credential.split("~")[0] ?? ""
    );
    expect(exp).toBe(cap / 1000);
    expect(iat).toBeGreaterThanOrEqual(Math.floor(earliestDatabaseTime / 1000));
    expect(iat).toBeLessThan(Math.floor(latestDatabaseTime / 1000));
    const retry = await pollDeferredCredential(
      accessToken,
      keyPair,
      transactionId
    );
    expect(retry.status).toBe(400);
    expect(await retry.json()).toMatchObject({
      error: "invalid_transaction_id",
    });
    expect(
      await db.select().from(oidc4vciIssuedCredentials).all()
    ).toMatchObject([{ status: 0 }]);
  });

  it.each([
    "deferred poll",
    "immediate with deferral",
    "immediate without deferral",
  ])("retries an elapsed-only expiry crossing during %s", async (flow) => {
    const cap = new Date().setUTCHours(48, 0, 0, 0);
    await seedChipEvidence(new Date(cap + MS_PER_DAY / 2).toISOString());
    const safeTime = new Date(cap - 60_000).toISOString();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(safeTime));
    await establishSession();
    vi.spyOn(db, "get").mockResolvedValue({ now: safeTime });
    const configurationId =
      flow === "deferred poll"
        ? DEFERRED_CONFIGURATION_ID
        : CREDENTIAL_CONFIGURATION_ID;
    const keyPair = await createTestDpopKeyPair();
    const token = await redeemWalletOffer(
      await registerWallet(),
      keyPair,
      undefined,
      configurationId
    );
    const accessToken = token.access_token;
    const useCredentialIdentifier = flow === "immediate without deferral";
    const credentialIdentifier = useCredentialIdentifier
      ? token.authorization_details?.[0]?.credential_identifiers?.[0]
      : undefined;
    if (useCredentialIdentifier) {
      expect(credentialIdentifier).toBeTypeOf("string");
    }
    const selector = credentialIdentifier
      ? { credential_identifier: credentialIdentifier }
      : { credential_configuration_id: configurationId };
    let transactionId: string | undefined;
    if (flow === "deferred poll") {
      const pending = await requestCredential(accessToken, keyPair, selector);
      expect(pending.status).toBe(202);
      ({ transaction_id: transactionId } = await pending.json());
      expect(transactionId).toEqual(expect.any(String));
    }

    const issuer = auth.options.plugins.find(
      (plugin): plugin is ReturnType<typeof oidc4vci> =>
        plugin.id === "oidc4vci"
    );
    if (!issuer) {
      throw new Error("Missing credential issuer");
    }
    const clock = vi.spyOn(issuer.options, "credentialClock");
    const expiryHook = vi.mocked(resolveCredentialExpiry);
    const resolveExpiry = expiryHook.getMockImplementation();
    if (!resolveExpiry) {
      throw new Error("Missing expiry hook");
    }
    let sampledNearDeadline = false;
    expiryHook.mockImplementationOnce(async (input) => {
      const expiration = await resolveExpiry(input);
      clock.mockImplementationOnce(async () => {
        sampledNearDeadline = true;
        await delay(20);
        return cap - 1;
      });
      return expiration;
    });

    const configuredDeferral = issuer.options.deferredIssuance;
    let response: Response;
    try {
      if (flow === "immediate without deferral") {
        issuer.options.deferredIssuance = undefined;
      }
      response = transactionId
        ? await pollDeferredCredential(accessToken, keyPair, transactionId)
        : await requestCredential(accessToken, keyPair, selector);
    } finally {
      issuer.options.deferredIssuance = configuredDeferral;
    }
    expect(sampledNearDeadline).toBe(true);
    expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual([]);
    expect(
      await db
        .select()
        .from(oidc4vciApprovals)
        .where(isNotNull(oidc4vciApprovals.leaseOwner))
        .all()
    ).toEqual([]);
    if (flow === "immediate without deferral") {
      expect(response.status).toBe(503);
      expect(response.headers.get("retry-after")).toBe("1");
      expect(await response.json()).toMatchObject({ error: "server_error" });
    } else {
      expect(response.status).toBe(202);
      const body = await response.json();
      expect(body).toMatchObject({
        transaction_id: expect.any(String),
        interval: 5,
      });
      if (transactionId) {
        expect(body).toMatchObject({
          error: "issuance_pending",
          transaction_id: transactionId,
        });
      }
      transactionId = body.transaction_id;
    }

    const retry = transactionId
      ? await pollDeferredCredential(accessToken, keyPair, transactionId)
      : await requestCredential(accessToken, keyPair, selector);
    expect(retry.status).toBe(200);
    expect(await retry.json()).toMatchObject({
      credentials: [{ credential: expect.any(String) }],
    });
    expect(
      await db.select().from(oidc4vciIssuedCredentials).all()
    ).toMatchObject([{ status: 0 }]);
  });

  it("refuses issuance in the final partial UTC day of the evidence", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const startOfFinalDay = new Date().setUTCHours(24, 0, 0, 0);
      await seedChipEvidence(
        new Date(startOfFinalDay + MS_PER_DAY / 2).toISOString()
      );
      const keyPair = await createTestDpopKeyPair();
      const accessToken = await walletToken(await registerWallet(), keyPair);
      const bind = humanityQueries.bindCredentialEvidence;
      vi.spyOn(
        humanityQueries,
        "bindCredentialEvidence"
      ).mockImplementationOnce(async (input) => {
        const bound = await bind(input);
        expect(bound).toBe(true);
        vi.spyOn(db, "get").mockResolvedValueOnce({
          now: new Date(startOfFinalDay).toISOString(),
        });
        return bound;
      });
      const response = await requestCredential(accessToken, keyPair);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({
        error: "credential_request_denied",
      });
      expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual(
        []
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("uses the database clock to refuse expired evidence when the app clock lags", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(Date.now() - 60_000);
      await seedChipEvidence(new Date(Date.now() + 30_000).toISOString());
      const keyPair = await createTestDpopKeyPair();
      const accessToken = await walletToken(await registerWallet(), keyPair);
      const response = await requestCredential(accessToken, keyPair);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({
        error: "credential_request_denied",
      });
      expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual(
        []
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    { deferred: false, timing: "after binding" },
    { deferred: true, timing: "after binding" },
    { deferred: false, timing: "during signing" },
    { deferred: true, timing: "during signing" },
  ])(
    "refuses issuance when evidence expires $timing (deferred=$deferred)",
    async ({ deferred, timing }) => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const deadline = new Date(new Date().setUTCHours(24, 0, 0, 0));
        const appNow = Date.now() - 60_000;
        vi.setSystemTime(appNow);
        await seedChipEvidence();
        await seedHumanity(deadline.toISOString());
        const configurationId = deferred
          ? DEFERRED_CONFIGURATION_ID
          : CREDENTIAL_CONFIGURATION_ID;
        const keyPair = await createTestDpopKeyPair();
        const accessToken = await walletToken(
          await registerWallet(),
          keyPair,
          undefined,
          configurationId
        );
        const pendingResponse = deferred
          ? await requestCredential(accessToken, keyPair, {
              credential_configuration_id: configurationId,
            })
          : null;
        const transaction = pendingResponse
          ? ((await pendingResponse.json()) as { transaction_id: string })
          : null;
        if (pendingResponse) {
          expect(pendingResponse.status).toBe(202);
          expect(transaction?.transaction_id).toEqual(expect.any(String));
        }

        let signed = false;
        if (timing === "after binding") {
          const bind = humanityQueries.bindCredentialEvidence;
          vi.spyOn(
            humanityQueries,
            "bindCredentialEvidence"
          ).mockImplementationOnce(async (input) => {
            const bound = await bind(input);
            expect(bound).toBe(true);
            vi.spyOn(db, "get").mockResolvedValueOnce({
              now: deadline.toISOString(),
            });
            return bound;
          });
        } else {
          const sign = crypto.subtle.sign.bind(crypto.subtle);
          vi.spyOn(crypto.subtle, "sign").mockImplementation(
            async (alg, key, data) => {
              const signature = await sign(alg, key, data);
              if (
                key.type === "private" &&
                decodeProtectedHeader(`${new TextDecoder().decode(data)}.`)
                  .typ === "dc+sd-jwt"
              ) {
                signed = true;
                vi.spyOn(db, "get").mockResolvedValueOnce({
                  now: new Date(deadline.getTime() + 1).toISOString(),
                });
              }
              return signature;
            }
          );
        }

        const response = transaction
          ? await pollDeferredCredential(
              accessToken,
              keyPair,
              transaction.transaction_id
            )
          : await requestCredential(accessToken, keyPair, {
              credential_configuration_id: configurationId,
            });
        if (timing === "during signing") {
          expect(signed).toBe(true);
          expect(Date.now()).toBe(appNow);
        }
        expect(response.status).toBe(400);
        expect(response.headers.get("cache-control")).toBe("no-store");
        expect(await response.json()).toMatchObject({
          error: "credential_request_denied",
        });
        expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual(
          []
        );
      } finally {
        vi.useRealTimers();
      }
    }
  );

  it.each([
    "stale transition",
    "supersession",
    "deadline revision",
    "expiry without a sweep",
  ])(
    "refuses issuance when %s occurs between claims and status allocation",
    async (change) => {
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const { expiresAt } = await seedChipEvidence(
          change === "expiry without a sweep"
            ? new Date(Date.now() + 60_000).toISOString()
            : undefined
        );
        const keyPair = await createTestDpopKeyPair();
        const accessToken = await walletToken(await registerWallet(), keyPair);
        const loadReadModel = verificationReadModel.loadVerificationReadModel;
        vi.spyOn(
          verificationReadModel,
          "loadVerificationReadModel"
        ).mockImplementationOnce(async (id, activeHumanity) => {
          const model = await loadReadModel(id, activeHumanity);
          expect(model.compliance.identity.verified).toBe(true);
          if (change === "stale transition") {
            expect(
              await markDueIdentitiesStale({ now: expiresAt })
            ).toMatchObject({
              staleTransitionsCreated: 1,
            });
          } else if (change === "supersession") {
            const replacement = await seedChipEvidence();
            expect(replacement.expiresAt).toBe(expiresAt);
            expect(
              await recordValidityTransition({
                eventKind: "superseded",
                source: "system",
                userId,
                verificationId: replacement.verificationId,
              })
            ).toMatchObject({ event: { eventKind: "superseded" } });
          } else if (change === "deadline revision") {
            await upsertIdentityBundle({
              userId,
              verificationExpiresAt: new Date(
                Date.parse(expiresAt) + 1000
              ).toISOString(),
            });
          } else {
            vi.spyOn(db, "get").mockResolvedValue({ now: expiresAt });
          }
          return model;
        });

        const response = await requestCredential(accessToken, keyPair);
        expect(response.status).toBe(400);
        expect(await response.json()).toMatchObject({
          error: "credential_request_denied",
        });
        expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual(
          []
        );
      } finally {
        vi.useRealTimers();
      }
    }
  );

  it("denies issuance when the humanity evidence is revised before the expiry hook", async () => {
    await seedChipEvidence();
    const evidence = await seedHumanity();
    const keyPair = await createTestDpopKeyPair();
    const accessToken = await walletToken(await registerWallet(), keyPair);
    const expiryHook = vi.mocked(resolveCredentialExpiry);
    const resolveExpiry = expiryHook.getMockImplementation();
    if (!resolveExpiry) {
      throw new Error("Missing expiry hook");
    }
    expiryHook.mockImplementationOnce(async (input) => {
      await db
        .update(humanityCredentials)
        .set({
          updatedAt: new Date(Date.parse(evidence.updatedAt) + 1).toISOString(),
        })
        .where(eq(humanityCredentials.id, evidence.id))
        .run();
      return await resolveExpiry(input);
    });

    const response = await requestCredential(accessToken, keyPair);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({
      error: "credential_request_denied",
    });
    expect(await db.select().from(oidc4vciIssuedCredentials).all()).toEqual([]);
  });

  it("blocks finalization when humanity is detached after evidence binding", async () => {
    await seedChipEvidence();
    await seedHumanity();
    const keyPair = await createTestDpopKeyPair();
    const accessToken = await walletToken(await registerWallet(), keyPair);
    const expiryHook = vi.mocked(resolveCredentialExpiry);
    const resolveExpiry = expiryHook.getMockImplementation();
    if (!resolveExpiry) {
      throw new Error("Missing expiry hook");
    }
    expiryHook.mockImplementationOnce(async (input) => {
      const expiry = await resolveExpiry(input);
      const response = await detachWorldId();
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ detached: true });
      return expiry;
    });

    const response = await requestCredential(accessToken, keyPair);
    expect(response.status).toBe(202);
    const pending = await response.json();
    expect(pending).toMatchObject({ transaction_id: expect.any(String) });
    expect(pending).not.toHaveProperty("credentials");
    expect(
      await db.select().from(oidc4vciIssuedCredentials).all()
    ).toMatchObject([{ status: 1, revokedAt: expect.any(Date) }]);
  });

  it("revokes the credential status when the validity sweep finds expired humanity evidence", async () => {
    await seedChipEvidence();
    const expiresAt = new Date(Date.now() + MS_PER_DAY).toISOString();
    await seedHumanity(expiresAt);
    const issued = await issueToWallet(await registerWallet());
    expect(disclosedClaims(issued.credential).humanity_proven).toBe(true);
    expect(issued.credentialClaims.exp).toBe(
      new Date(expiresAt).setUTCHours(0, 0, 0, 0) / 1000
    );
    expect(await publishedStatus(issued.credentialClaims)).toBe(0);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date(expiresAt));
      expect(await markDueIdentitiesStale()).toMatchObject({
        staleTransitionsCreated: 0,
      });
      expect(await publishedStatus(issued.credentialClaims)).toBe(1);
      expect((await getIdentityBundleByUserId(userId))?.validityStatus).toBe(
        "verified"
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps a document-only credential valid when humanity is detached", async () => {
    const { expiresAt } = await seedChipEvidence();
    await seedHumanity(new Date(Date.now() + MS_PER_DAY).toISOString());
    const legacy = await seedLegacyStatus();
    const wallet = await registerWallet();
    const withHumanity = await issueToWallet(wallet);
    const withoutHumanity = await issueToWallet(wallet, ["chip_verified"]);
    expect(disclosedClaims(withHumanity.credential).humanity_proven).toBe(true);
    expect(disclosedClaims(withoutHumanity.credential)).toEqual({
      chip_verified: true,
    });
    expect(withoutHumanity.credentialClaims.exp).toBe(
      new Date(expiresAt).setUTCHours(0, 0, 0, 0) / 1000
    );
    expect((await detachWorldId()).status).toBe(200);
    expect(await publishedStatus(withHumanity.credentialClaims)).toBe(1);
    expect(await publishedStatus(withoutHumanity.credentialClaims)).toBe(0);
    expect(
      await db.query.oidc4vciIssuedCredentials.findFirst({
        where: eq(oidc4vciIssuedCredentials.id, legacy.id),
      })
    ).toMatchObject({ status: 1 });
  });

  it("preserves documentary strength and revokes a verification result that relied on humanity", async () => {
    const { id: humanityId } = await seedHumanity();
    const verificationId = crypto.randomUUID();
    await createVerification({
      id: verificationId,
      userId,
      method: "ocr",
      status: "verified",
      verifiedAt: new Date().toISOString(),
    });
    await upsertIdentityBundle({
      userId,
      effectiveVerificationId: verificationId,
      validityStatus: "verified",
      verificationExpiresAt: new Date(Date.now() + MS_PER_DAY).toISOString(),
    });
    await db.insert(verificationChecks).values(
      VERIFICATION_CHECK_TYPES.map((checkType) => ({
        userId,
        verificationId,
        checkType,
        passed: true,
        source: checkType === "sybil_resistant" ? "humanity_signal" : "proof",
        evidenceRef:
          checkType === "sybil_resistant" ? humanityId : verificationId,
      }))
    );

    const wallet = await registerWallet();
    const strength = await issueToWallet(wallet, ["verification_level"]);
    const verification = await issueToWallet(wallet, ["verified"]);
    expect(disclosedClaims(strength.credential)).toEqual({
      verification_level: "documentary_full",
    });
    expect(disclosedClaims(verification.credential)).toEqual({
      verified: true,
    });

    await detachHumanityCredential({ userId, provider: "world_id_orb" });
    const { compliance } =
      await verificationReadModel.loadVerificationReadModel(userId);
    expect(compliance.identity).toMatchObject({
      strength: "documentary_full",
      verified: false,
    });
    expect(await publishedStatus(strength.credentialClaims)).toBe(0);
    expect(await publishedStatus(verification.credentialClaims)).toBe(1);
  });

  it.each(["identity revocation", "humanity detachment"])(
    "%s revokes evidence-bound credentials in every issuance state",
    async (operation) => {
      await seedChipEvidence();
      const evidence = await seedHumanity();
      const states = [
        OIDC4VCI_ALLOCATED_STATUS,
        OIDC4VCI_PROVISIONAL_STATUS,
        OIDC4VCI_PREPARED_STATUS,
        OIDC4VCI_VALID_STATUS,
      ];
      await db
        .insert(oidc4vciIssuedCredentials)
        .values(
          states.map((status, statusListIndex) => ({
            userId,
            credentialConfigurationId: CREDENTIAL_CONFIGURATION_ID,
            format: "dc+sd-jwt",
            statusListId: "evidence-bound",
            statusListIndex,
            status,
            humanityEvidenceId: evidence.id,
          }))
        )
        .run();

      if (operation === "identity revocation") {
        await revokeIdentity(userId, "admin", "fraud", "admin");
      } else {
        expect((await detachWorldId()).status).toBe(200);
      }

      const credentials = await db
        .select()
        .from(oidc4vciIssuedCredentials)
        .all();
      expect(credentials).toHaveLength(states.length);
      expect(credentials).toMatchObject(
        states.map(() => ({
          status: OIDC4VCI_REVOKED_STATUS,
          revokedAt: expect.any(Date),
        }))
      );
    }
  );

  it("cannot publish a prepared credential after identity revocation", async () => {
    await seedChipEvidence();
    const keyPair = await createTestDpopKeyPair();
    const accessToken = await walletToken(await registerWallet(), keyPair);
    const transaction = db.transaction.bind(db);
    let revoked = false;

    vi.spyOn(db, "transaction").mockImplementation(async (run, config) => {
      const result = await transaction(run, config);
      if (
        !revoked &&
        (await db.query.oidc4vciIssuedCredentials.findFirst({
          where: and(
            eq(oidc4vciIssuedCredentials.userId, userId),
            eq(oidc4vciIssuedCredentials.status, OIDC4VCI_PREPARED_STATUS)
          ),
        }))
      ) {
        revoked = true;
        await revokeIdentity(userId, "admin", "fraud", "admin");
      }
      return result;
    });

    const response = await requestCredential(accessToken, keyPair);
    expect(revoked).toBe(true);
    expect(await response.json()).not.toHaveProperty("credentials");
    expect(
      await db.select().from(oidc4vciIssuedCredentials).all()
    ).toMatchObject([
      { status: OIDC4VCI_REVOKED_STATUS, revokedAt: expect.any(Date) },
    ]);
  });

  it("revokes a humanity-backed credential as part of identity revocation", async () => {
    await seedChipEvidence();
    await seedHumanity();
    const legacy = await seedLegacyStatus();
    const issued = await issueToWallet(await registerWallet());
    expect(await publishedStatus(issued.credentialClaims)).toBe(0);

    const result = await revokeIdentity(userId, "admin", "fraud", "admin");
    expect(result.scheduledDeliveries).toBe(0);
    expect(await publishedStatus(issued.credentialClaims)).toBe(1);
    expect(
      await db.query.oidc4vciIssuedCredentials.findFirst({
        where: eq(oidc4vciIssuedCredentials.id, legacy.id),
      })
    ).toMatchObject({ status: 1 });
  });

  it("publishes the issued credential as revoked after the freshness sweep", async () => {
    const { expiresAt, issued } = await issueBeforeChipExpiry();
    expect(await publishedStatus(issued.credentialClaims)).toBe(0);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date(expiresAt));
      expect(await markDueIdentitiesStale()).toMatchObject({
        staleTransitionsCreated: 1,
      });
      expect(await publishedStatus(issued.credentialClaims)).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("revokes the prior credential on chip renewal before the freshness sweep", async () => {
    const { expiresAt, issued, verificationId, wallet } =
      await issueBeforeChipExpiry();
    expect(await publishedStatus(issued.credentialClaims)).toBe(0);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date(expiresAt));
      expect((await getIdentityBundleByUserId(userId))?.validityStatus).toBe(
        "verified"
      );
      const caller = passportChipRouter.createCaller({
        req: new Request("http://localhost/api/trpc"),
        session: {
          user: { id: userId },
          session: { id: "test-session" },
        } as Session,
        requestId: "test-request",
        flowId: null,
        flowIdSource: "none",
      });
      const session = await caller.createSession();
      vi.mocked(verifyZkPassportProofs).mockResolvedValueOnce({
        verified: true,
        evidence: recordProofVerification(
          { library: "@aztec-foundation/bb.js", version: "6.0.0" },
          []
        ),
        chipNullifier: "test-wallet-chip",
        chipNullifierType: undefined,
        queryResultErrors: undefined,
        verificationTimeMs: 1,
      });
      const renewed = await caller.submitResult({
        verificationSessionId: session.verificationSessionId,
        requestId: "renewal-request",
        proofs: [{ proof: "test-proof" }],
        result: {
          bind: { custom_data: session.proofBinding },
          nationality: { disclose: { result: "USA" } },
        },
      });
      expect(renewed.verificationId).not.toBe(verificationId);
      const events = await db
        .select({ kind: identityValidityEvents.eventKind })
        .from(identityValidityEvents)
        .where(eq(identityValidityEvents.userId, userId))
        .all();
      expect(events).toEqual([{ kind: "superseded" }]);
      expect(await publishedStatus(issued.credentialClaims)).toBe(1);
      const replacement = await issueToWallet(wallet);
      expect(await publishedStatus(replacement.credentialClaims)).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("issues a credential without a subject to a registered wallet", async () => {
    const clientId = await registerWallet();
    const client = await db
      .select({ subjectType: oauthClients.subjectType })
      .from(oauthClients)
      .where(eq(oauthClients.clientId, clientId))
      .get();
    expect(client?.subjectType).toBe("pairwise");

    await seedChipEvidence();
    expect(await db.select().from(pairwiseSubjects).all()).toEqual([]);
    const issued = await issueToWallet(clientId);
    expect(await db.select().from(pairwiseSubjects).all()).toMatchObject([
      {
        sector: "wallet.example",
        sub: issued.tokenClaims.sub,
        subjectId: userId,
      },
    ]);

    expect(issued.tokenClaims.sub).toEqual(expect.any(String));
    expect(issued.tokenClaims.sub).not.toBe(userId);
    expect(issued.tokenClaims.ba_sub).toEqual(expect.any(String));
    expect(issued.status).toBe(200);
    expect(issued.credentialClaims).not.toHaveProperty("sub");
    expect(issued.credential).not.toContain(userId);
    expect(issued.credential).not.toContain(String(issued.tokenClaims.sub));
    // The plugin resolved the real user: the issued record is theirs.
    expect(issued.records).toEqual([{ userId }]);
  });
});
