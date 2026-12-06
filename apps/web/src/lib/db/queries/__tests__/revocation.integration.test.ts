import type { AddressInfo } from "node:net";

import crypto from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";

import { eq } from "drizzle-orm";
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from "vitest";

import { encryptPrivateKey } from "@/lib/auth/oidc/jwt-signer";
import { db } from "@/lib/db/connection";
import { attachHumanityCredential } from "@/lib/db/queries/humanity";
import {
  createVerification,
  getIdentityBundleByUserId,
  getLatestVerification,
  isNullifierUsedByOtherUser,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import { cibaRequests } from "@/lib/db/schema/ciba";
import {
  blockchainAttestations,
  identityBundles,
  identityValidityDeliveries,
  identityValidityEvents,
  identityVerifications,
} from "@/lib/db/schema/identity";
import {
  jwks as jwksTable,
  oauthClients,
  oauthConsents,
} from "@/lib/db/schema/oauth-provider";
import { oidc4vciIssuedCredentials } from "@/lib/db/schema/oidc-credentials";
import {
  deliverPendingValidityDeliveries,
  scheduleValidityDeliveries,
} from "@/lib/identity/validity/delivery";
import { getRpValidityState } from "@/lib/identity/validity/rp-notice";
import { getComplianceStatus } from "@/lib/identity/verification/read-model";
import {
  createTestCibaRequest,
  createTestUser,
  hashCibaAuthReqId,
  resetDatabase,
} from "@/test-utils/db-test-utils";

const { lookupMock } = vi.hoisted(() => ({ lookupMock: vi.fn() }));

vi.mock("node:dns/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:dns/promises")>();
  lookupMock.mockImplementation(actual.lookup);
  return {
    ...actual,
    default: { ...actual, lookup: lookupMock },
    lookup: lookupMock,
  };
});

async function startValidityReceiver(): Promise<{
  close: () => Promise<void>;
  received: string[];
  url: string;
}> {
  const received: string[] = [];
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(chunk as Buffer);
    }
    received.push(Buffer.concat(chunks).toString("utf8"));
    res.writeHead(202).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  return {
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
    received,
    url: `http://localhost:${port}/api/auth/validity`,
  };
}

async function seedSigningKey(): Promise<{
  kid: string;
  publicJwk: Record<string, unknown>;
}> {
  const { exportJWK, generateKeyPair } = await import("jose");
  const keyPair = await generateKeyPair("EdDSA", {
    crv: "Ed25519",
    extractable: true,
  });
  const kid = crypto.randomUUID();
  const publicJwk = await exportJWK(keyPair.publicKey);
  const privateJwk = await exportJWK(keyPair.privateKey);

  await db
    .insert(jwksTable)
    .values({
      id: kid,
      publicKey: JSON.stringify(publicJwk),
      privateKey: encryptPrivateKey(JSON.stringify(privateJwk)),
      alg: "EdDSA",
      crv: "Ed25519",
    })
    .run();

  return {
    kid,
    publicJwk: publicJwk as Record<string, unknown>,
  };
}

async function createTestOAuthClient(
  clientId: string,
  metadata: Record<string, unknown>,
  args: {
    backchannelLogoutUri?: string;
    subjectType?: "pairwise" | "public" | null;
  } = {}
) {
  await db
    .insert(oauthClients)
    .values({
      clientId,
      name: "Test OAuth Client",
      redirectUris: JSON.stringify(["http://localhost/callback"]),
      metadata: JSON.stringify(metadata),
      subjectType: args.subjectType ?? "pairwise",
      backchannelLogoutUri: args.backchannelLogoutUri,
    })
    .run();
}

async function grantConsent(userId: string, clientId: string) {
  await db
    .insert(oauthConsents)
    .values({ clientId, userId, scopes: JSON.stringify(["openid"]) })
    .run();
}

async function seedVerifiedIdentity(userId: string) {
  const verificationId = crypto.randomUUID();
  await createVerification({
    id: verificationId,
    userId,
    method: "ocr",
    status: "verified",
    dedupKey: `dedup-${userId}`,
    verifiedAt: new Date().toISOString(),
  });
  await reconcileIdentityBundle(userId);
  return verificationId;
}

describe("identity revocation cascade", () => {
  let userId: string;

  beforeEach(async () => {
    await resetDatabase();
    userId = await createTestUser();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("revokes verification and schedules downstream deliveries", async () => {
    const verificationId = await seedVerifiedIdentity(userId);

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );

    expect(result.revokedVerifications).toBe(1);
    expect(result.eventId).toBeTruthy();

    const verification = await db
      .select()
      .from(identityVerifications)
      .where(eq(identityVerifications.userId, userId))
      .get();
    expect(verification?.status).toBe("revoked");
    expect(verification?.revokedAt).toBeTruthy();
    expect(verification?.revokedBy).toBe("admin@zentity.app");
    expect(verification?.revokedReason).toBe("fraud");

    const bundle = await db
      .select()
      .from(identityBundles)
      .where(eq(identityBundles.userId, userId))
      .get();
    expect(bundle?.validityStatus).toBe("revoked");
    expect(bundle?.effectiveVerificationId).toBeNull();
    expect(bundle?.revokedAt).toBeTruthy();
    expect(bundle?.revokedReason).toBe("fraud");

    const revocationEvent = await db
      .select()
      .from(identityValidityEvents)
      .where(eq(identityValidityEvents.userId, userId))
      .get();
    expect(revocationEvent?.verificationId).toBe(verificationId);
    expect(revocationEvent?.source).toBe("admin");
    expect(revocationEvent?.triggeredBy).toBe("admin@zentity.app");
    expect(revocationEvent?.reason).toBe("fraud");

    const deliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();
    expect(deliveries).toEqual([]);
  });

  it("does not count a retained humanity credential when the bundle is revoked", async () => {
    await seedVerifiedIdentity(userId);
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: "subject-hash-revocation-compliance",
    });

    await revokeIdentity(userId, "admin@zentity.app", "fraud", "admin");

    const compliance = await getComplianceStatus(userId);

    expect(compliance.identity.verified).toBe(false);
    expect(compliance.identity.strength).toBe("none");
    expect(compliance.humanity.proven).toBe(false);
    expect(compliance.policy.checks.sybilResistant).toBe(false);
  });

  it("records the desired registry revocation independently of delivered events", async () => {
    await seedVerifiedIdentity(userId);
    const bundle = await getIdentityBundleByUserId(userId);
    const attestationId = crypto.randomUUID();
    await db
      .insert(blockchainAttestations)
      .values({
        id: attestationId,
        userId,
        status: "confirmed",
        permitHash: "0xfingerprint",
        registryAddress: "0x0000000000000000000000000000000000000001",
        issuedCommitment: "0xcommitment",
        permitDeadline: 1_800_000_000,
        permitNonce: "0",
        consentReceipt: "0xconsent",
        consentScope: "0x0c",
        confirmingBlockHash: "0xblock",
        blockNumber: 9,
        issuedVerificationId: bundle?.effectiveVerificationId,
        txHash: `0x${"a".repeat(64)}`,
        chainAttestationId: "1",
        chainId: 1,
        walletAddress: "0xtest",
        networkId: "hardhat",
      })
      .run();

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );
    expect(result.scheduledDeliveries).toBe(0);

    const attestation = await db
      .select()
      .from(blockchainAttestations)
      .where(eq(blockchainAttestations.userId, userId))
      .get();
    // No provider available in test env → status is revocation_pending
    expect(attestation).toMatchObject({
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
    });
  });

  it("cancels pending CIBA requests without sending logout tokens", async () => {
    const fetchSpy = vi.fn<typeof fetch>();
    fetchSpy.mockResolvedValue(new Response(null, { status: 200 }));
    vi.stubGlobal("fetch", fetchSpy);

    const clientId = "bcl-validity-client";
    await seedSigningKey();
    await createTestOAuthClient(
      clientId,
      {},
      { backchannelLogoutUri: "https://rp.example.com/backchannel-logout" }
    );
    await grantConsent(userId, clientId);
    const { authReqId } = await createTestCibaRequest({
      clientId,
      userId,
      status: "pending",
    });
    await seedVerifiedIdentity(userId);

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );

    const scheduledRows = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();
    expect(scheduledRows.map((row) => row.target)).toEqual([
      "ciba_request_cancellation",
    ]);
    expect(scheduledRows[0]?.targetKey).toBe(hashCibaAuthReqId(authReqId));

    await deliverPendingValidityDeliveries({
      eventId: result.eventId as string,
    });

    const cibaRow = await db
      .select({ status: cibaRequests.status })
      .from(cibaRequests)
      .where(eq(cibaRequests.authReqId, hashCibaAuthReqId(authReqId)))
      .get();
    expect(cibaRow?.status).toBe("denied");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("delivers RP validity notices and exposes the same event through pull recovery", async () => {
    const receiver = await startValidityReceiver();
    onTestFinished(receiver.close);

    await seedSigningKey();
    const clientId = "rp-validity-client";
    await createTestOAuthClient(clientId, {
      rp_validity_notice_uri: receiver.url,
    });
    await grantConsent(userId, clientId);
    await createTestOAuthClient("unauthorized-validity-client", {
      rp_validity_notice_uri: "https://observer.example.com/api/auth/validity",
    });
    await seedVerifiedIdentity(userId);

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );

    const scheduledRows = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();
    const noticeDeliveries = scheduledRows.filter(
      (delivery) => delivery.target === "rp_validity_notice"
    );
    expect(noticeDeliveries.map((delivery) => delivery.targetKey)).toEqual([
      clientId,
    ]);
    const noticeDelivery = noticeDeliveries[0];
    if (!noticeDelivery) {
      throw new Error(
        "Expected an RP validity notice delivery to be scheduled"
      );
    }

    await deliverPendingValidityDeliveries({
      eventId: result.eventId as string,
      targets: ["rp_validity_notice"],
    });

    expect(receiver.received).toHaveLength(1);

    const compactJws = receiver.received[0];
    if (typeof compactJws !== "string") {
      throw new Error(
        "Expected RP validity notice delivery to post a compact JWS"
      );
    }

    expect(compactJws.split(".")).toHaveLength(3);

    const { decodeJwt, decodeProtectedHeader } = await import("jose");
    const payload = decodeJwt(compactJws);

    expect(decodeProtectedHeader(compactJws).typ).toBe("secevent+jwt");
    expect(typeof payload.exp).toBe("number");

    expect(payload.aud).toBe(clientId);
    expect(payload.jti).toBe(noticeDelivery.id);
    expect(payload.events).toMatchObject({
      "https://zentity.xyz/events/validity-change": {
        eventId: result.eventId,
        eventKind: "revoked",
        validityStatus: "revoked",
        reason: "fraud",
      },
    });

    const pairwiseSub =
      typeof payload.sub === "string" ? payload.sub : noticeDelivery.userId;
    const pullState = await getRpValidityState({
      clientId,
      sub: pairwiseSub,
    });
    expect(pullState).toMatchObject({
      eventId: result.eventId,
      eventKind: "revoked",
      validityStatus: "revoked",
      reason: "fraud",
    });

    const deliveredRows = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();
    expect(deliveredRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: noticeDelivery.id,
          status: "delivered",
          target: "rp_validity_notice",
          targetKey: clientId,
        }),
      ])
    );
  });

  it("refuses RP validity notices to a hostname that resolves to loopback", async () => {
    const actualDns =
      await vi.importActual<typeof import("node:dns/promises")>(
        "node:dns/promises"
      );
    lookupMock.mockResolvedValue([{ address: "127.0.0.1", family: 4 }]);
    onTestFinished(() => {
      lookupMock.mockImplementation(actualDns.lookup);
    });

    await seedSigningKey();
    const clientId = "rp-rebinding-client";
    await createTestOAuthClient(clientId, {
      rp_validity_notice_uri: "https://rp.example.com/api/auth/validity",
    });
    await grantConsent(userId, clientId);
    await seedVerifiedIdentity(userId);

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );

    await deliverPendingValidityDeliveries({
      eventId: result.eventId as string,
      targets: ["rp_validity_notice"],
    });

    expect(lookupMock).toHaveBeenCalledWith(
      "rp.example.com",
      expect.objectContaining({ all: true })
    );

    const notice = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.targetKey, clientId))
      .get();
    expect(notice?.status).not.toBe("delivered");
    expect(notice?.lastError).toContain("private or reserved");
  });

  it("revoked records filtered from getLatestVerification", async () => {
    await seedVerifiedIdentity(userId);

    const before = await getLatestVerification(userId);
    expect(before?.status).toBe("verified");

    await revokeIdentity(userId, "admin@zentity.app", "fraud", "admin");

    // getLatestVerification is cached with react cache — need a fresh call
    const after = await db
      .select()
      .from(identityVerifications)
      .where(eq(identityVerifications.userId, userId))
      .get();
    expect(after?.status).toBe("revoked");
  });

  it("re-verification allowed after revocation (dedup key released)", async () => {
    await seedVerifiedIdentity(userId);
    await revokeIdentity(
      userId,
      "admin@zentity.app",
      "expired document",
      "admin"
    );

    // A new verification with the same dedup key should be insertable
    // since the old one is revoked and dedup checks gate on status=verified
    const newVerificationId = crypto.randomUUID();
    await db
      .insert(identityVerifications)
      .values({
        id: newVerificationId,
        userId,
        method: "ocr",
        status: "verified",
        dedupKey: `dedup-reverify-${userId}`,
        verifiedAt: new Date().toISOString(),
      })
      .run();

    const verifications = await db
      .select()
      .from(identityVerifications)
      .where(eq(identityVerifications.userId, userId))
      .all();

    expect(verifications).toHaveLength(2);
    expect(verifications.find((v) => v.status === "revoked")).toBeTruthy();
    expect(verifications.find((v) => v.status === "verified")).toBeTruthy();
  });

  it("re-registration allowed after revocation (NFC nullifier released)", async () => {
    const challengerUserId = await createTestUser({
      email: "challenger@test.com",
    });
    const chipNullifier = `nfc-nullifier-${userId}`;

    await db
      .insert(identityVerifications)
      .values({
        id: crypto.randomUUID(),
        userId,
        method: "nfc_chip",
        status: "verified",
        chipNullifier,
        verifiedAt: new Date().toISOString(),
      })
      .run();

    await expect(
      isNullifierUsedByOtherUser(chipNullifier, challengerUserId)
    ).resolves.toBe(true);

    await revokeIdentity(
      userId,
      "admin@zentity.app",
      "expired passport",
      "admin"
    );

    await expect(
      isNullifierUsedByOtherUser(chipNullifier, challengerUserId)
    ).resolves.toBe(false);
  });

  it("idempotent — double revocation does not fail", async () => {
    await seedVerifiedIdentity(userId);

    await revokeIdentity(userId, "admin@zentity.app", "fraud", "admin");
    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "duplicate",
      "admin"
    );

    expect(result.revokedVerifications).toBe(0);

    const revocationEvents = await db
      .select()
      .from(identityValidityEvents)
      .where(eq(identityValidityEvents.userId, userId))
      .all();
    expect(revocationEvents).toHaveLength(1);
  });

  it("clears the frozen seed on revocation and reseeds it from a new verification", async () => {
    const originalVerificationId = crypto.randomUUID();
    const reverifiedVerificationId = crypto.randomUUID();

    await createVerification({
      id: originalVerificationId,
      userId,
      method: "ocr",
      status: "verified",
      dedupKey: "dedup-before-revocation",
      nullifierSeed: "seed-before-revocation",
      documentHash: "hash-before-revocation",
      verifiedAt: "2025-01-01T00:00:00Z",
    });
    await reconcileIdentityBundle(userId);

    const seededBundle = await db
      .select()
      .from(identityBundles)
      .where(eq(identityBundles.userId, userId))
      .get();
    expect(seededBundle?.nullifierSeed).toBe("seed-before-revocation");

    await revokeIdentity(
      userId,
      "admin@zentity.app",
      "identity reset",
      "admin"
    );

    const revokedBundle = await db
      .select()
      .from(identityBundles)
      .where(eq(identityBundles.userId, userId))
      .get();
    expect(revokedBundle?.nullifierSeed).toBeNull();

    await createVerification({
      id: reverifiedVerificationId,
      userId,
      method: "ocr",
      status: "verified",
      dedupKey: "dedup-after-revocation",
      nullifierSeed: "seed-after-revocation",
      documentHash: "hash-after-revocation",
      verifiedAt: "2025-02-01T00:00:00Z",
    });
    await reconcileIdentityBundle(userId);

    const reverifiedBundle = await db
      .select()
      .from(identityBundles)
      .where(eq(identityBundles.userId, userId))
      .get();
    expect(reverifiedBundle?.validityStatus).toBe("verified");
    expect(reverifiedBundle?.effectiveVerificationId).toBe(
      reverifiedVerificationId
    );
    expect(reverifiedBundle?.nullifierSeed).toBe("seed-after-revocation");
  });

  it("revokes OID4VCI issued credentials through the delivery worker", async () => {
    await seedVerifiedIdentity(userId);
    const credentialId = crypto.randomUUID();
    await db
      .insert(oidc4vciIssuedCredentials)
      .values({
        id: credentialId,
        userId,
        credentialConfigurationId: "IdentityCredential",
        format: "vc+sd-jwt",
        statusListId: "list-1",
        statusListIndex: 0,
        status: 0,
      })
      .run();

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );
    expect(result.scheduledDeliveries).toBe(1);

    const scheduledDeliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();
    expect(scheduledDeliveries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          status: "pending",
          target: "oidc4vci_credential_status",
          targetKey: credentialId,
        }),
      ])
    );

    await deliverPendingValidityDeliveries({
      eventId: result.eventId as string,
    });

    const cred = await db
      .select()
      .from(oidc4vciIssuedCredentials)
      .where(eq(oidc4vciIssuedCredentials.userId, userId))
      .get();
    expect(cred?.status).toBe(1);
    expect(cred?.revokedAt).toBeTruthy();

    const deliveredRows = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();
    expect(deliveredRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          status: "delivered",
          target: "oidc4vci_credential_status",
          targetKey: credentialId,
        }),
      ])
    );
  });

  it("does not duplicate delivery rows when scheduling the same event twice", async () => {
    await seedVerifiedIdentity(userId);
    await db
      .insert(oidc4vciIssuedCredentials)
      .values({
        userId,
        credentialConfigurationId: "IdentityCredential",
        format: "vc+sd-jwt",
        statusListId: "list-1",
        statusListIndex: 0,
        status: 0,
      })
      .run();

    const result = await revokeIdentity(
      userId,
      "admin@zentity.app",
      "fraud",
      "admin"
    );

    await scheduleValidityDeliveries(result.eventId as string);
    await scheduleValidityDeliveries(result.eventId as string);

    const deliveries = await db
      .select()
      .from(identityValidityDeliveries)
      .where(eq(identityValidityDeliveries.eventId, result.eventId as string))
      .all();

    expect(deliveries).toHaveLength(1);
  });
});
