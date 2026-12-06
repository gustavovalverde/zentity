import crypto from "node:crypto";

import { identityRegistryAbi } from "@zentity/contracts";
import { eq, sql } from "drizzle-orm";
import { encodeFunctionData, zeroHash } from "viem";
import { beforeEach, describe, expect, it, vi } from "vitest";

const {
  mockGetBlock,
  mockGetBlockNumber,
  mockGetLogs,
  mockReadContract,
  mockGetTransaction,
} = vi.hoisted(() => ({
  mockGetBlock: vi.fn(),
  mockGetBlockNumber: vi.fn(),
  mockGetLogs: vi.fn(),
  mockReadContract: vi.fn(),
  mockGetTransaction: vi.fn(),
}));

vi.mock("viem", async () => {
  const actual = await vi.importActual<typeof import("viem")>("viem");

  return {
    ...actual,
    createPublicClient: vi.fn(() => ({
      getBlock: mockGetBlock,
      getBlockNumber: mockGetBlockNumber,
      getLogs: mockGetLogs,
      readContract: mockReadContract,
      getTransaction: mockGetTransaction,
    })),
    http: vi.fn((url: string) => url),
  };
});

const { mockNetwork } = vi.hoisted(() => ({
  mockNetwork: {
    id: "confidential_sepolia",
    name: "Zama Confidential Sepolia",
    chainId: 11_155_111,
    rpcUrl: "https://sepolia.example",
    registrarPrivateKey: "0xregistrar",
    type: "confidential",
    features: ["encrypted"],
    contracts: {
      identityRegistry: "0x0000000000000000000000000000000000000001",
    },
    enabled: true,
  },
}));

vi.mock("@/lib/blockchain/networks", async () => {
  const actual = await vi.importActual<
    typeof import("@/lib/blockchain/networks")
  >("@/lib/blockchain/networks");

  return {
    ...actual,
    getBaseSepoliaMirrorConfig: () => null,
    getNetworkById: () => mockNetwork,
  };
});

import { db } from "@/lib/db/connection";
import {
  createVerification,
  reconcileIdentityBundle,
} from "@/lib/db/queries/identity";
import { walletAddresses } from "@/lib/db/schema/auth";
import {
  blockchainAttestations,
  identityBundles,
  identityValidityEvents,
} from "@/lib/db/schema/identity";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

import { ingestChainValidityEvents } from "../chain-ingest";
import { recordChainAttestationConfirmed } from "../transition";

const WALLET_ADDRESS = "0x0000000000000000000000000000000000000003";
const REVOCATION_TX =
  "0x00000000000000000000000000000000000000000000000000000000000000aa";
const ISSUED_COMMITMENT = `0x${"a".repeat(64)}`;
const ATTESTATION_TX =
  "0x00000000000000000000000000000000000000000000000000000000000000bb";

const SECOND_COMMITMENT = `0x${"b".repeat(64)}` as const;

async function seedIdentity(
  userId: string,
  verifiedAt = "2026-04-22T12:00:00Z"
) {
  const verificationId = crypto.randomUUID();
  await createVerification({
    id: verificationId,
    userId,
    method: "ocr",
    status: "verified",
    dedupKey: crypto.randomUUID(),
    verifiedAt,
  });
  await reconcileIdentityBundle(userId);
  return verificationId;
}

async function seedIssuance(
  userId: string,
  verificationId: string,
  commitment: string,
  chainAttestationId?: string
) {
  return await db
    .insert(blockchainAttestations)
    .values({
      userId,
      walletAddress: WALLET_ADDRESS,
      networkId: mockNetwork.id,
      chainId: 11_155_111,
      issuedVerificationId: verificationId,
      issuedCommitment: commitment,
      ...(chainAttestationId
        ? { chainAttestationId, status: "confirmed" as const }
        : { status: "submitted" as const }),
    })
    .returning()
    .get();
}

function seedLink(userId: string) {
  return db
    .insert(walletAddresses)
    .values({ userId, address: WALLET_ADDRESS, chainId: 11_155_111 })
    .run();
}

function setAttestationTransaction(commitment: `0x${string}`) {
  mockGetTransaction.mockResolvedValue({
    from: WALLET_ADDRESS,
    to: mockNetwork.contracts.identityRegistry,
    input: encodeFunctionData({
      abi: identityRegistryAbi,
      functionName: "attestWithPermit",
      args: [
        {
          proofSetHash: commitment,
          policyVersion: 1,
          deadline: 1_800_000_000n,
          v: 27,
          r: zeroHash,
          s: zeroHash,
        },
        0,
        zeroHash,
        zeroHash,
        0,
        0n,
        {
          complianceLevel: zeroHash,
          isBlacklisted: zeroHash,
          inputProof: "0x01",
        },
      ],
    }),
  });
}

function log(transactionHash: `0x${string}`, logIndex: number) {
  return {
    args: { user: WALLET_ADDRESS },
    blockNumber: 10n,
    logIndex,
    transactionHash,
  };
}

beforeEach(async () => {
  vi.clearAllMocks();
  await resetDatabase();
  mockGetBlockNumber.mockResolvedValue(10n);
  mockReadContract.mockImplementation(async ({ functionName }) =>
    functionName === "proofSetHashes" ? ISSUED_COMMITMENT : 30n
  );
  mockGetBlock.mockResolvedValue({ hash: zeroHash });
});

describe("ingestChainValidityEvents", () => {
  it("revokes the historical owner when a wallet moves between accounts", async () => {
    const oldUserId = await createTestUser();
    const newUserId = await createTestUser();
    const oldIssuance = await seedIssuance(
      oldUserId,
      await seedIdentity(oldUserId),
      ISSUED_COMMITMENT,
      "30"
    );
    const newIssuance = await seedIssuance(
      newUserId,
      await seedIdentity(newUserId),
      SECOND_COMMITMENT,
      "31"
    );
    await seedLink(newUserId);
    mockGetLogs
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([log(REVOCATION_TX, 1)]);

    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({ transitionsCreated: 1 });
    expect(mockReadContract).toHaveBeenCalledWith(
      expect.objectContaining({
        functionName: "proofSetHashes",
        blockNumber: 9n,
      })
    );
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, oldIssuance.id))
        .get()
    ).resolves.toMatchObject({ status: "revoked" });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, newIssuance.id))
        .get()
    ).resolves.toMatchObject({ status: "confirmed" });
    await expect(
      db
        .select()
        .from(identityBundles)
        .where(eq(identityBundles.userId, newUserId))
        .get()
    ).resolves.toMatchObject({ validityStatus: "verified" });
    await expect(
      db
        .select()
        .from(identityValidityEvents)
        .where(eq(identityValidityEvents.sourceEventId, `${REVOCATION_TX}:1`))
        .get()
    ).resolves.toMatchObject({ userId: oldUserId });
  });

  it("resolves a same-block revocation before the next attestation", async () => {
    const oldUserId = await createTestUser();
    const newUserId = await createTestUser();
    await seedIssuance(
      oldUserId,
      await seedIdentity(oldUserId),
      ISSUED_COMMITMENT,
      "30"
    );
    const newIssuance = await seedIssuance(
      newUserId,
      await seedIdentity(newUserId),
      SECOND_COMMITMENT
    );
    await seedLink(newUserId);
    setAttestationTransaction(SECOND_COMMITMENT);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 2)])
      .mockResolvedValueOnce([log(REVOCATION_TX, 1)]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      transitionsCreated: 1,
      attestationsConfirmed: 1,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, newIssuance.id))
        .get()
    ).resolves.toMatchObject({ status: "confirmed", chainAttestationId: "31" });
  });

  it("does not claim an attestation from a different commitment", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    setAttestationTransaction(SECOND_COMMITMENT);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 1)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      attestationsConfirmed: 0,
      skippedUnknownAttestation: 1,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({ status: "submitted" });
  });

  it("rejects an unsupported chain before reading any block", async () => {
    mockNetwork.chainId = 1;
    try {
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id })
      ).rejects.toThrow("Unsupported chain ID: 1");
      expect(mockGetBlockNumber).not.toHaveBeenCalled();
    } finally {
      mockNetwork.chainId = 11_155_111;
    }
  });

  it("treats a replayed revocation as a duplicate", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    await db
      .insert(identityValidityEvents)
      .values({
        id: crypto.randomUUID(),
        userId,
        eventKind: "revoked",
        validityStatus: "revoked",
        source: "chain",
        sourceNetwork: mockNetwork.id,
        sourceEventId: `${REVOCATION_TX}:1`,
      })
      .run();
    mockGetLogs
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([log(REVOCATION_TX, 1)]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({ skippedDuplicate: 1 });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({ status: "confirmed" });
  });
});

describe("recordChainAttestationConfirmed", () => {
  it("retries confirmation after the validity event write fails", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(userId);
    const issuance = await seedIssuance(
      userId,
      verificationId,
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    const args = {
      attestation: issuance,
      commitment: ISSUED_COMMITMENT,
      chainAttestationId: "31",
      blockNumber: 10,
      txHash: ATTESTATION_TX,
    };
    await db.run(sql`CREATE TRIGGER reject_confirmation
      BEFORE INSERT ON identity_validity_events
      WHEN NEW.source = 'chain'
      BEGIN SELECT RAISE(ABORT, 'event write failed'); END`);
    try {
      await expect(recordChainAttestationConfirmed(args)).rejects.toThrow(
        'insert into "identity_validity_events"'
      );
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({
        status: "submitted",
        chainAttestationId: null,
      });
    } finally {
      await db.run(sql`DROP TRIGGER reject_confirmation`);
    }

    await expect(recordChainAttestationConfirmed(args)).resolves.toEqual({
      status: "confirmed",
      eventCreated: true,
    });
  });

  it("records the issued verification after re-verification and deduplicates confirmation", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(userId);
    const issuance = await seedIssuance(
      userId,
      verificationId,
      ISSUED_COMMITMENT
    );
    const currentVerificationId = await seedIdentity(
      userId,
      "2026-10-22T12:00:00Z"
    );
    await seedLink(userId);
    await expect(
      db
        .select()
        .from(identityBundles)
        .where(eq(identityBundles.userId, userId))
        .get()
    ).resolves.toMatchObject({
      effectiveVerificationId: currentVerificationId,
    });
    const args = {
      attestation: issuance,
      commitment: ISSUED_COMMITMENT,
      chainAttestationId: "31",
      blockNumber: 10,
      txHash: ATTESTATION_TX,
    };
    await expect(recordChainAttestationConfirmed(args)).resolves.toEqual({
      status: "confirmed",
      eventCreated: true,
    });
    await expect(recordChainAttestationConfirmed(args)).resolves.toEqual({
      status: "confirmed",
      eventCreated: false,
    });
    await expect(
      db
        .select()
        .from(identityValidityEvents)
        .where(
          eq(identityValidityEvents.sourceEventId, `attestation:${issuance.id}`)
        )
        .get()
    ).resolves.toMatchObject({ verificationId });
  });
});
