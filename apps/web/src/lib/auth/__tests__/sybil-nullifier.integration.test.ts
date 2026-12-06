import crypto from "node:crypto";

import { decodeJwt } from "jose";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { GET as authRouteGet } from "@/app/api/auth/[...all]/route";
import { env } from "@/env";
import { introspectZentityAccessToken } from "@/lib/auth/oidc/resource-principal";
import { db } from "@/lib/db/connection";
import {
  attachHumanityCredential,
  detachHumanityCredential,
} from "@/lib/db/queries/humanity";
import {
  createVerification,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import { blockchainAttestations } from "@/lib/db/schema/identity";
import { oauthClients } from "@/lib/db/schema/oauth-provider";
import { ingestChainValidityEvents } from "@/lib/identity/validity/chain-ingest";
import { assertNoInternalIdentifiersInClaims } from "@/test-utils/claims-test-utils";
import {
  createTestCibaRequest,
  createTestUser,
  resetDatabase,
  TEST_CIBA_CLIENT_SECRET,
  testCibaClientCredentials,
} from "@/test-utils/db-test-utils";
import {
  buildDpopProof,
  postTokenWithDpop,
} from "@/test-utils/dpop-test-utils";

const CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";
const PRIMARY_CLIENT_ID = "sybil-client-primary";
const SECONDARY_CLIENT_ID = "sybil-client-secondary";
const USERINFO_URL = "http://localhost:3000/api/auth/oauth2/userinfo";
const chain = vi.hoisted(() => ({
  id: "hardhat",
  enabled: true,
  chainId: 31_337,
  contracts: { identityRegistry: "0x0000000000000000000000000000000000000001" },
}));
const registry = vi.hoisted(() => ({
  getBlockNumber: vi.fn(),
  getLogs: vi.fn(),
  readContract: vi.fn(),
  getBlock: vi.fn(),
}));
vi.mock(import("@/lib/blockchain/networks"), async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getNetworkById: (id) => {
      const config = actual.getNetworkById(id);
      return config && id === chain.id ? { ...config, ...chain } : config;
    },
    createNetworkPublicClient: vi.fn().mockReturnValue(registry),
  };
});

/**
 * The claims Zentity reads for an opaque token, which only it can resolve:
 * the provider re-derives them at introspection.
 */
async function tokenClaims(accessToken: string) {
  return (await introspectZentityAccessToken(accessToken)).payload;
}

async function createTestClient(clientId: string) {
  await db
    .insert(oauthClients)
    .values({
      clientId,
      name: clientId,
      redirectUris: JSON.stringify(["http://localhost/callback"]),
      grantTypes: JSON.stringify(["authorization_code", CIBA_GRANT_TYPE]),
      ...testCibaClientCredentials,
    })
    .run();
}

async function createNfcVerification(
  userId: string,
  chipNullifier: string,
  nullifierSeed: string
): Promise<void> {
  const now = new Date().toISOString();

  await createVerification({
    id: crypto.randomUUID(),
    userId,
    method: "nfc_chip",
    status: "verified",
    chipNullifier,
    nullifierSeed,
    verifiedAt: now,
  });
  await reconcileIdentityBundle(userId);
}

async function issueSybilToken(
  clientId: string,
  userId: string,
  resources?: string[]
) {
  const { authReqId } = await createTestCibaRequest({
    clientId,
    userId,
    ...(resources ? { resources: JSON.stringify(resources) } : {}),
    scope: "openid proof:sybil",
    status: "approved",
  });

  const response = await postTokenWithDpop({
    grant_type: CIBA_GRANT_TYPE,
    client_secret: TEST_CIBA_CLIENT_SECRET,
    auth_req_id: authReqId,
    client_id: clientId,
  });

  if (response.status !== 200) {
    throw new Error(
      `Expected token exchange to succeed, received ${response.status}`
    );
  }

  const accessToken = response.json.access_token;
  if (typeof accessToken !== "string") {
    throw new Error("Expected CIBA token response to include an access token");
  }

  return {
    accessToken,
    dpopKeyPair: response.dpopKeyPair,
  };
}

async function issueHumanityRpUniqueToken(clientId: string, userId: string) {
  const { authReqId } = await createTestCibaRequest({
    clientId,
    userId,
    scope: "openid proof:humanity:rp_unique",
    status: "approved",
  });

  const response = await postTokenWithDpop({
    grant_type: CIBA_GRANT_TYPE,
    client_secret: TEST_CIBA_CLIENT_SECRET,
    auth_req_id: authReqId,
    client_id: clientId,
  });

  if (response.status !== 200) {
    throw new Error(
      `Expected token exchange to succeed, received ${response.status}`
    );
  }

  const accessToken = response.json.access_token;
  if (typeof accessToken !== "string") {
    throw new Error("Expected CIBA token response to include an access token");
  }

  return {
    accessToken,
    dpopKeyPair: response.dpopKeyPair,
  };
}

describe("sybil nullifier disclosure", () => {
  let chipNullifier: string;
  let nullifierSeed: string;
  let userId: string;

  beforeEach(async () => {
    await resetDatabase();
    await createTestClient(PRIMARY_CLIENT_ID);
    await createTestClient(SECONDARY_CLIENT_ID);

    userId = await createTestUser();
    chipNullifier = `nfc-nullifier-${crypto.randomUUID()}`;
    nullifierSeed = `nfc-seed-${crypto.randomUUID()}`;

    await createNfcVerification(userId, chipNullifier, nullifierSeed);
  });

  it("derives a stable per-RP nullifier from NFC identifiers without leaking the raw value", async () => {
    const firstPrimaryToken = await issueSybilToken(PRIMARY_CLIENT_ID, userId);
    const secondPrimaryToken = await issueSybilToken(PRIMARY_CLIENT_ID, userId);
    const secondaryToken = await issueSybilToken(SECONDARY_CLIENT_ID, userId);

    const firstPrimaryClaims = await tokenClaims(firstPrimaryToken.accessToken);
    const secondPrimaryClaims = await tokenClaims(
      secondPrimaryToken.accessToken
    );
    const secondaryClaims = await tokenClaims(secondaryToken.accessToken);

    expect(typeof firstPrimaryClaims.sybil_nullifier).toBe("string");
    expect(firstPrimaryClaims.sybil_nullifier).toBe(
      secondPrimaryClaims.sybil_nullifier
    );
    expect(firstPrimaryClaims.sybil_nullifier).not.toBe(
      secondaryClaims.sybil_nullifier
    );

    await assertNoInternalIdentifiersInClaims(firstPrimaryClaims, userId);
    await assertNoInternalIdentifiersInClaims(secondPrimaryClaims, userId);
    await assertNoInternalIdentifiersInClaims(secondaryClaims, userId);

    const userinfoProof = await buildDpopProof(
      firstPrimaryToken.dpopKeyPair,
      "GET",
      USERINFO_URL
    );
    const userinfoResponse = await authRouteGet(
      new Request(USERINFO_URL, {
        method: "GET",
        headers: {
          authorization: `DPoP ${firstPrimaryToken.accessToken}`,
          DPoP: userinfoProof,
        },
      })
    );
    const userinfoBody = await userinfoResponse.text();

    expect(userinfoBody).not.toContain(chipNullifier);
    expect(userinfoBody).not.toContain(nullifierSeed);
    expect(userinfoBody).not.toContain("sybil_nullifier");
  });

  // R13: a per-RP handle in a JWT would reach the token's audience, which
  // could then join it across every client that sends it tokens.
  it("keeps the per-RP nullifier out of a JWT for an outside audience", async () => {
    const jwt = await issueSybilToken(PRIMARY_CLIENT_ID, userId, [
      env.MCP_PUBLIC_URL,
    ]);
    const opaque = await issueSybilToken(PRIMARY_CLIENT_ID, userId);

    expect(jwt.accessToken.split(".")).toHaveLength(3);
    expect(decodeJwt(jwt.accessToken)).not.toHaveProperty("sybil_nullifier");
    expect(
      (await tokenClaims(jwt.accessToken)).sybil_nullifier
    ).toBeUndefined();
    expect((await tokenClaims(opaque.accessToken)).sybil_nullifier).toEqual(
      expect.any(String)
    );
  });

  it("does not rotate the per-RP nullifier after a later credential is added", async () => {
    const firstPrimaryToken = await issueSybilToken(PRIMARY_CLIENT_ID, userId);
    const firstPrimaryClaims = await tokenClaims(firstPrimaryToken.accessToken);

    await createVerification({
      id: crypto.randomUUID(),
      userId,
      method: "ocr",
      status: "verified",
      dedupKey: `ocr-dedup-${crypto.randomUUID()}`,
      nullifierSeed: `ocr-seed-${crypto.randomUUID()}`,
      documentHash: `hash-${crypto.randomUUID()}`,
      verifiedAt: new Date(Date.now() + 60_000).toISOString(),
    });
    await reconcileIdentityBundle(userId);

    const secondPrimaryToken = await issueSybilToken(PRIMARY_CLIENT_ID, userId);
    const secondPrimaryClaims = await tokenClaims(
      secondPrimaryToken.accessToken
    );

    expect(firstPrimaryClaims.sybil_nullifier).toBe(
      secondPrimaryClaims.sybil_nullifier
    );
  });

  it("issues a fresh per-RP nullifier after revocation and re-verification", async () => {
    const preRevocationToken = await issueSybilToken(PRIMARY_CLIENT_ID, userId);
    const preRevocationClaims = await tokenClaims(
      preRevocationToken.accessToken
    );

    await revokeIdentity(
      userId,
      "admin@zentity.app",
      "identity reset",
      "admin"
    );

    const replacementChipNullifier = `nfc-nullifier-${crypto.randomUUID()}`;
    const replacementSeed = `nfc-seed-${crypto.randomUUID()}`;
    await createNfcVerification(
      userId,
      replacementChipNullifier,
      replacementSeed
    );

    const postRevocationToken = await issueSybilToken(
      PRIMARY_CLIENT_ID,
      userId
    );
    const postRevocationClaims = await tokenClaims(
      postRevocationToken.accessToken
    );

    expect(typeof postRevocationClaims.sybil_nullifier).toBe("string");
    expect(postRevocationClaims.sybil_nullifier).not.toBe(
      preRevocationClaims.sybil_nullifier
    );
    await assertNoInternalIdentifiersInClaims(postRevocationClaims, userId);
  });

  it("derives a stable per-RP humanity pseudonym without userinfo disclosure", async () => {
    const subjectHash = `world-subject-${crypto.randomUUID()}`;
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: subjectHash,
    });

    const firstPrimaryToken = await issueHumanityRpUniqueToken(
      PRIMARY_CLIENT_ID,
      userId
    );
    const secondPrimaryToken = await issueHumanityRpUniqueToken(
      PRIMARY_CLIENT_ID,
      userId
    );
    const secondaryToken = await issueHumanityRpUniqueToken(
      SECONDARY_CLIENT_ID,
      userId
    );

    const firstPrimaryClaims = await tokenClaims(firstPrimaryToken.accessToken);
    const secondPrimaryClaims = await tokenClaims(
      secondPrimaryToken.accessToken
    );
    const secondaryClaims = await tokenClaims(secondaryToken.accessToken);

    expect(typeof firstPrimaryClaims.rp_unique_humanity_id).toBe("string");
    expect(firstPrimaryClaims.rp_unique_humanity_id).toBe(
      secondPrimaryClaims.rp_unique_humanity_id
    );
    expect(firstPrimaryClaims.rp_unique_humanity_id).not.toBe(
      secondaryClaims.rp_unique_humanity_id
    );
    expect(firstPrimaryClaims.rp_unique_humanity_id).not.toBe(subjectHash);
    await assertNoInternalIdentifiersInClaims(firstPrimaryClaims, userId);
    await assertNoInternalIdentifiersInClaims(secondPrimaryClaims, userId);
    await assertNoInternalIdentifiersInClaims(secondaryClaims, userId);

    const userinfoProof = await buildDpopProof(
      firstPrimaryToken.dpopKeyPair,
      "GET",
      USERINFO_URL
    );
    const userinfoResponse = await authRouteGet(
      new Request(USERINFO_URL, {
        method: "GET",
        headers: {
          authorization: `DPoP ${firstPrimaryToken.accessToken}`,
          DPoP: userinfoProof,
        },
      })
    );
    const userinfoBody = await userinfoResponse.text();

    expect(userinfoBody).not.toContain(subjectHash);
    expect(userinfoBody).not.toContain("rp_unique_humanity_id");
  });

  it("omits humanity claims after the credential is detached", async () => {
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: `world-subject-${crypto.randomUUID()}`,
    });

    const linkedToken = await issueHumanityRpUniqueToken(
      PRIMARY_CLIENT_ID,
      userId
    );
    const linkedClaims = await tokenClaims(linkedToken.accessToken);
    expect(typeof linkedClaims.rp_unique_humanity_id).toBe("string");

    await detachHumanityCredential({ userId, provider: "world_id_orb" });

    const detachedToken = await issueHumanityRpUniqueToken(
      PRIMARY_CLIENT_ID,
      userId
    );
    const detachedClaims = await tokenClaims(detachedToken.accessToken);

    expect(detachedClaims.rp_unique_humanity_id).toBeUndefined();
  });

  it("omits the humanity claim from an existing opaque token after chain revocation", async () => {
    await attachHumanityCredential({
      userId,
      provider: "world_id_orb",
      providerSubjectKind: "nullifier",
      providerSubjectHash: `world-subject-${crypto.randomUUID()}`,
    });
    const { accessToken } = await issueHumanityRpUniqueToken(
      PRIMARY_CLIENT_ID,
      userId
    );
    expect(await tokenClaims(accessToken)).toHaveProperty(
      "rp_unique_humanity_id",
      expect.any(String)
    );

    const bundle = await reconcileIdentityBundle(userId);
    const wallet = "0x0000000000000000000000000000000000000003";
    const commitment = `0x${"a".repeat(64)}`;
    await db
      .insert(blockchainAttestations)
      .values({
        userId,
        walletAddress: wallet,
        networkId: chain.id,
        chainId: chain.chainId,
        registryAddress: chain.contracts.identityRegistry,
        issuedVerificationId: bundle.effectiveVerificationId,
        issuedCommitment: commitment,
        chainAttestationId: "7",
        txHash: `0x${"d".repeat(64)}`,
        status: "confirmed",
        permitHash: "0xfingerprint",
        permitDeadline: 1_800_000_000,
        permitNonce: "0",
        consentReceipt: "0xconsent",
        consentScope: "0x0c",
        confirmingBlockHash: "0xblock",
        blockNumber: 9,
      })
      .run();
    registry.getBlockNumber.mockResolvedValue(10n);
    const blockHash = `0x${"b".repeat(64)}`;
    registry.getBlock.mockResolvedValue({
      hash: blockHash,
      number: 10n,
      timestamp: 1_800_000_000n,
      parentHash: `0x${"e".repeat(64)}`,
    });
    registry.getLogs.mockResolvedValueOnce([]).mockResolvedValueOnce([
      {
        args: { user: wallet },
        address: chain.contracts.identityRegistry,
        blockNumber: 10n,
        blockHash,
        removed: false,
        logIndex: 1,
        transactionHash: `0x${"c".repeat(64)}`,
      },
    ]);
    registry.readContract.mockImplementation(({ functionName }) =>
      Promise.resolve(functionName === "proofSetHashes" ? commitment : 7n)
    );
    await expect(
      ingestChainValidityEvents({ networkId: chain.id, fromBlock: 10 })
    ).resolves.toMatchObject({ transitionsCreated: 1 });
    expect(await tokenClaims(accessToken)).not.toHaveProperty(
      "rp_unique_humanity_id"
    );
  });
});
