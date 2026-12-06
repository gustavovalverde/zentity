import crypto from "node:crypto";

import { identityRegistryAbi } from "@zentity/contracts";
import { eq, sql } from "drizzle-orm";
import {
  encodeFunctionData,
  keccak256,
  pad,
  toEventSelector,
  zeroHash,
} from "viem";
import { beforeEach, describe, expect, it, vi } from "vitest";

const {
  mockGetBlock,
  mockGetCode,
  mockRequest,
  mockGetBlockNumber,
  mockGetLogs,
  mockReadContract,
  mockGetTransaction,
  mockGetTransactionReceipt,
  mockGetContractEvents,
} = vi.hoisted(() => ({
  mockGetBlock: vi.fn(),
  mockGetCode: vi.fn(),
  mockRequest: vi.fn(),
  mockGetBlockNumber: vi.fn(),
  mockGetLogs: vi.fn(),
  mockReadContract: vi.fn(),
  mockGetTransaction: vi.fn(),
  mockGetTransactionReceipt: vi.fn(),
  mockGetContractEvents: vi.fn(),
}));

vi.mock("viem", async () => {
  const actual = await vi.importActual<typeof import("viem")>("viem");

  return {
    ...actual,
    createPublicClient: vi.fn(() => ({
      getBlock: mockGetBlock,
      getCode: mockGetCode,
      request: mockRequest,
      getBlockNumber: mockGetBlockNumber,
      getLogs: mockGetLogs,
      readContract: mockReadContract,
      getTransaction: mockGetTransaction,
      getTransactionReceipt: mockGetTransactionReceipt,
      getContractEvents: mockGetContractEvents,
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
    getNetworkById: () => mockNetwork,
  };
});

import { hashPermitSignature } from "@/lib/blockchain/attestation/signature";
import { db } from "@/lib/db/connection";
import {
  getCurrentBlockchainAttestations,
  recordAttestationSubmissionHint,
} from "@/lib/db/queries/attestation";
import {
  createVerification,
  deleteIdentityData,
  reconcileIdentityBundle,
} from "@/lib/db/queries/identity";
import { listIdentityValiditySourceCursors } from "@/lib/db/queries/identity-validity";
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
const REVOCATION_EVENT_ID = `${mockNetwork.chainId}:${mockNetwork.contracts.identityRegistry}:${REVOCATION_TX}:1`;
const ISSUED_COMMITMENT = `0x${"a".repeat(64)}` as const;
const ATTESTATION_TX =
  "0x00000000000000000000000000000000000000000000000000000000000000bb";

function permitSignatureHash(commitment: string) {
  return hashPermitSignature({ v: 27, r: commitment, s: zeroHash });
}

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
  const issuance = await db
    .insert(blockchainAttestations)
    .values({
      userId,
      walletAddress: WALLET_ADDRESS,
      networkId: mockNetwork.id,
      chainId: 11_155_111,
      registryAddress: mockNetwork.contracts.identityRegistry,
      issuedVerificationId: verificationId,
      issuedCommitment: commitment,
      permitDeadline: 1_800_000_000,
      permitNonce: "0",
      permitSignatureHash: permitSignatureHash(commitment),
      calldataDigest: chainAttestationId
        ? zeroHash
        : keccak256(attestationInput(commitment as `0x${string}`)),
      ...(chainAttestationId
        ? {
            chainAttestationId,
            status: "confirmed" as const,
            blockNumber: 8,
            confirmingBlockHash: GRANDPARENT_HASH,
            txHash: `0x${crypto.randomBytes(32).toString("hex")}`,
          }
        : { status: "pending" as const }),
    })
    .returning()
    .get();
  return issuance;
}

function seedLink(userId: string) {
  return db
    .insert(walletAddresses)
    .values({ userId, address: WALLET_ADDRESS, chainId: 11_155_111 })
    .run();
}

function attestationInput(commitment: `0x${string}`, attributeMask = 12) {
  return encodeFunctionData({
    abi: identityRegistryAbi,
    functionName: "attestWithPermit",
    args: [
      {
        proofSetHash: commitment,
        policyVersion: 1,
        deadline: 1_800_000_000n,
        v: 27,
        r: commitment,
        s: zeroHash,
      },
      27,
      `0x${"1".repeat(64)}`,
      `0x${"2".repeat(64)}`,
      attributeMask,
      1_800_000_000n,
      {
        complianceLevel: zeroHash,
        isBlacklisted: zeroHash,
        inputProof: "0x01",
      },
    ],
  });
}

function setAttestationTransaction(
  commitment: `0x${string}`,
  attributeMask = 12
) {
  mockGetTransaction.mockResolvedValue({
    from: WALLET_ADDRESS,
    to: mockNetwork.contracts.identityRegistry,
    input: attestationInput(commitment, attributeMask),
  });
}

const BLOCK_HASH = `0x${"1".repeat(64)}` as const;
const PARENT_HASH = `0x${"2".repeat(64)}` as const;
const GRANDPARENT_HASH = `0x${"3".repeat(64)}` as const;

function log(transactionHash: `0x${string}`, logIndex: number) {
  return {
    args: { user: WALLET_ADDRESS },
    blockHash: BLOCK_HASH as `0x${string}`,
    blockNumber: 10n,
    logIndex,
    transactionHash,
    removed: false,
  };
}

function scannedAttestationLogs(): Promise<ReturnType<typeof log>[]> {
  return mockGetLogs.mock.results.at(-2)?.value;
}

beforeEach(async () => {
  vi.clearAllMocks();
  await resetDatabase();
  mockGetBlockNumber.mockResolvedValue(10n);
  mockGetCode.mockResolvedValue(undefined);
  mockReadContract.mockImplementation(({ functionName }) => {
    if (functionName === "proofSetHashes") {
      return ISSUED_COMMITMENT;
    }
    return functionName === "latestAttestationId" ? 31n : 30n;
  });
  mockGetBlock.mockImplementation(async ({ blockHash, blockNumber } = {}) => ({
    number: blockNumber ?? (await mockGetBlockNumber()),
    hash: blockHash ?? BLOCK_HASH,
    timestamp: 1_799_999_999n,
    parentHash: blockHash === PARENT_HASH ? GRANDPARENT_HASH : PARENT_HASH,
  }));
  mockGetContractEvents.mockImplementation(async ({ blockHash }) =>
    (await scannedAttestationLogs()).filter(
      (event) => event.blockHash === blockHash
    )
  );
  mockGetTransactionReceipt.mockImplementation(async ({ hash }) => {
    const event = (await scannedAttestationLogs()).find(
      (candidate) => candidate.transactionHash === hash
    );
    return (
      event && {
        ...event,
        status: "success",
        from: WALLET_ADDRESS,
        logs: [
          {
            ...event,
            address: mockNetwork.contracts.identityRegistry,
            topics: [
              toEventSelector("IdentityAttested(address)"),
              pad(WALLET_ADDRESS),
            ],
            data: "0x",
          },
        ],
      }
    );
  });
});

async function scanRevocation(tx: `0x${string}` = REVOCATION_TX) {
  mockGetLogs.mockResolvedValueOnce([]).mockResolvedValueOnce([log(tx, 1)]);
  return await ingestChainValidityEvents({
    networkId: mockNetwork.id,
    fromBlock: 10,
  });
}

describe("ingestChainValidityEvents", () => {
  it("applies a finalized external revocation to the issuing registry's row", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    await expect(scanRevocation()).resolves.toMatchObject({
      transitionsCreated: 1,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({ status: "revoked" });
  });

  it.each([
    { currentRevoked: false },
    { currentRevoked: true },
    { currentRevoked: true, sourceAlreadyRevoked: true },
  ])(
    "updates only the historical issuance desired states (%j)",
    async ({ currentRevoked, sourceAlreadyRevoked }) => {
      const userId = await createTestUser();
      const oldVerification = await seedIdentity(userId);
      const source = await seedIssuance(
        userId,
        oldVerification,
        ISSUED_COMMITMENT,
        "30"
      );
      const sibling = await seedIssuance(
        userId,
        oldVerification,
        `0x${"c".repeat(64)}`,
        "31"
      );
      const currentVerification = await seedIdentity(
        userId,
        "2026-04-25T00:00:00Z"
      );
      const current = await seedIssuance(
        userId,
        currentVerification,
        SECOND_COMMITMENT,
        "32"
      );
      if (currentRevoked) {
        mockReadContract.mockImplementation(({ functionName }) =>
          functionName === "proofSetHashes" ? SECOND_COMMITMENT : 32n
        );
        await expect(scanRevocation(ATTESTATION_TX)).resolves.toMatchObject({
          transitionsCreated: 1,
        });
        mockReadContract.mockImplementation(({ functionName }) =>
          functionName === "proofSetHashes" ? ISSUED_COMMITMENT : 30n
        );
      }
      if (sourceAlreadyRevoked) {
        await db
          .update(blockchainAttestations)
          .set({ status: "revoked" })
          .where(eq(blockchainAttestations.id, source.id))
          .run();
      }
      const snapshot = await db.select().from(identityBundles).get();
      expect(snapshot?.effectiveVerificationId).toBe(
        currentRevoked ? null : currentVerification
      );

      await scanRevocation();

      await expect(db.select().from(identityBundles).get()).resolves.toEqual(
        snapshot
      );
      const event = await db
        .select()
        .from(identityValidityEvents)
        .where(eq(identityValidityEvents.sourceEventId, REVOCATION_EVENT_ID))
        .get();
      expect(event?.verificationId).toBe(oldVerification);
      const rows = await db.select().from(blockchainAttestations).all();
      expect(rows.find(({ id }) => id === source.id)?.status).toBe("revoked");
      expect(rows.find(({ id }) => id === sibling.id)?.status).toBe(
        "revocation_pending"
      );
      expect(rows.find(({ id }) => id === current.id)?.status).toBe(
        currentRevoked ? "revoked" : "confirmed"
      );
    }
  );

  it("skips a revocation with no identifiable registry issuance", async () => {
    const userId = await createTestUser();
    await seedIssuance(userId, await seedIdentity(userId), ISSUED_COMMITMENT);
    mockReadContract.mockResolvedValue(29n);
    mockGetTransaction.mockResolvedValue({
      from: WALLET_ADDRESS,
      to: "0x0000000000000000000000000000000000000022",
      input: "0x",
    });
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
      .mockResolvedValueOnce([log(REVOCATION_TX, 1)]);

    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      skippedUnknownSubject: 1,
      cursorAdvancedTo: 10,
    });
  });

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
        functionName: "currentAttestationId",
        blockHash: PARENT_HASH,
        requireCanonical: true,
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
        .where(eq(identityValidityEvents.sourceEventId, REVOCATION_EVENT_ID))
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

  it("binds a hashless permit to the receipt block's ID even if the height resolves elsewhere", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    setAttestationTransaction(ISSUED_COMMITMENT);
    mockReadContract.mockResolvedValue(7n);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 1)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({ attestationsConfirmed: 1 });
    expect(mockReadContract).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ blockHash: BLOCK_HASH, requireCanonical: true })
    );
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      status: "confirmed",
      chainAttestationId: "7",
      txHash: ATTESTATION_TX,
    });
  });

  it("rejects a revocation on an orphaned child block even when its parent is canonical", async () => {
    mockGetLogs
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([log(REVOCATION_TX, 1)]);
    mockReadContract.mockImplementation(({ blockHash }) => {
      if (blockHash === BLOCK_HASH) {
        throw new Error("Block is not canonical");
      }
      return 30n;
    });

    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).rejects.toThrow("Block is not canonical");
    expect(mockReadContract).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ blockHash: BLOCK_HASH, requireCanonical: true })
    );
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
    ).resolves.toMatchObject({ status: "pending" });
  });

  it.each(["speed-up", "lost report", "duplicate broadcast"] as const)(
    "confirms the consuming permit for a %s",
    async (scenario) => {
      const userId = await createTestUser();
      const verificationId = await seedIdentity(userId);
      const issuance = await seedIssuance(
        userId,
        verificationId,
        ISSUED_COMMITMENT
      );
      await seedLink(userId);
      if (scenario !== "lost report") {
        await recordAttestationSubmissionHint(issuance.id, ATTESTATION_TX);
      }
      const mined = log(`0x${"c".repeat(64)}`, 1);
      mockReadContract.mockResolvedValue(8n);
      setAttestationTransaction(ISSUED_COMMITMENT);
      // A replacement may make the original hash unindexable. A reverting
      // second broadcast emits no event, even when it follows the successful call.
      mockGetTransaction.mockImplementation(({ hash }) => {
        if (hash !== mined.transactionHash) {
          throw new Error(
            "Unindexed or reverted transaction must not be queried"
          );
        }
        return {
          from: WALLET_ADDRESS,
          to: mockNetwork.contracts.identityRegistry,
          input: attestationInput(ISSUED_COMMITMENT),
        };
      });
      mockGetLogs.mockResolvedValueOnce([mined]).mockResolvedValueOnce([]);
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
      ).resolves.toMatchObject({ attestationsConfirmed: 1 });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({
        status: "confirmed",
        txHash: mined.transactionHash,
        chainAttestationId: "8",
        confirmingBlockHash: BLOCK_HASH,
        submissionHash: scenario === "lost report" ? null : ATTESTATION_TX,
      });
      expect(mockGetTransactionReceipt).toHaveBeenCalledExactlyOnceWith({
        hash: mined.transactionHash,
      });
    }
  );

  it("binds a wrapped consumption from the registry event and refuses its consent", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    mockGetTransaction.mockResolvedValue({
      from: "0x0000000000000000000000000000000000000010",
      to: "0x0000000000000000000000000000000000000020",
      input: "0x",
    });
    mockReadContract.mockImplementation(({ functionName }) =>
      functionName === "proofSetHashes" ? ISSUED_COMMITMENT : 31n
    );
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({ attestationsMarkedForRevocation: 1 });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      status: "calldata_mismatch",
      chainAttestationId: "31",
      consentReceipt: null,
    });
  });

  it("binds an earlier forwarded issuance overwritten within its transaction", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    const events = [log(ATTESTATION_TX, 0), log(ATTESTATION_TX, 1)];
    mockGetTransaction.mockResolvedValue({ input: "0x" });
    mockReadContract.mockImplementation(({ functionName }) =>
      functionName === "proofSetHashes" ? SECOND_COMMITMENT : 31n
    );
    mockGetLogs.mockResolvedValueOnce(events).mockResolvedValueOnce([]);
    mockGetTransactionReceipt.mockResolvedValue({
      ...events[0],
      status: "success",
      logs: events.map((event) => ({
        ...event,
        address: mockNetwork.contracts.identityRegistry,
        topics: [
          toEventSelector("IdentityAttested(address)"),
          pad(WALLET_ADDRESS),
        ],
        data: "0x",
      })),
    });
    mockRequest.mockResolvedValue({
      from: "0x0000000000000000000000000000000000000100",
      to: WALLET_ADDRESS,
      input: "0x",
      calls: [ISSUED_COMMITMENT, SECOND_COMMITMENT].map((commitment) => ({
        from: WALLET_ADDRESS,
        to: mockNetwork.contracts.identityRegistry,
        input: attestationInput(commitment),
      })),
    });
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      attestationsMarkedForRevocation: 1,
      skippedUnknownAttestation: 1,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      status: "calldata_mismatch",
      chainAttestationId: "30",
    });
  });

  it("supersedes a confirmed issuance when a different registry ID becomes active", async () => {
    const userId = await createTestUser();
    const previous = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    setAttestationTransaction(SECOND_COMMITMENT);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
      .mockResolvedValueOnce([]);
    await ingestChainValidityEvents({
      networkId: mockNetwork.id,
      fromBlock: 10,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, previous.id))
        .get()
    ).resolves.toMatchObject({ status: "superseded" });
  });

  it("binds a consumed permit with different consent and marks it for revocation", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    setAttestationTransaction(ISSUED_COMMITMENT, 8);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      attestationsConfirmed: 0,
      attestationsMarkedForRevocation: 1,
      skippedUnknownAttestation: 0,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      status: "calldata_mismatch",
      chainAttestationId: "31",
      txHash: ATTESTATION_TX,
      consentReceipt: null,
    });
  });

  it.each(["cancelled", "reverted", "unreported"])(
    "expires a %s permit after its canonical deadline",
    async (scenario) => {
      const userId = await createTestUser();
      const issuance = await seedIssuance(
        userId,
        await seedIdentity(userId),
        ISSUED_COMMITMENT
      );
      if (scenario !== "unreported") {
        await recordAttestationSubmissionHint(issuance.id, ATTESTATION_TX);
      }
      mockGetBlock.mockResolvedValue({
        number: 10n,
        hash: BLOCK_HASH,
        timestamp: 1_800_000_000n,
      });
      mockGetLogs.mockResolvedValue([]);
      await ingestChainValidityEvents({
        networkId: mockNetwork.id,
        fromBlock: 10,
      });
      const row = () =>
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get();
      await expect(row()).resolves.toMatchObject({
        status: scenario === "unreported" ? "pending" : "submitted",
      });
      mockGetBlockNumber.mockResolvedValue(11n);
      mockGetBlock.mockResolvedValue({
        number: 11n,
        hash: BLOCK_HASH,
        timestamp: 1_800_000_001n,
      });
      await ingestChainValidityEvents({ networkId: mockNetwork.id });
      await expect(row()).resolves.toMatchObject({
        status: "expired",
        txHash: null,
        chainAttestationId: null,
      });
      expect(mockGetTransactionReceipt).not.toHaveBeenCalled();
    }
  );

  it("halts instead of moving a finalized cursor when its hash changes during the scan", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    setAttestationTransaction(ISSUED_COMMITMENT);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      attestationsConfirmed: 1,
      cursorAdvancedTo: 10,
    });
    let cursorChecks = 0;
    mockGetBlock.mockImplementation(({ blockNumber }) => {
      if (blockNumber === 10n) {
        cursorChecks += 1;
        return {
          hash: cursorChecks === 1 ? BLOCK_HASH : PARENT_HASH,
          number: 10n,
          timestamp: 1_800_000_001n,
        };
      }
      return { hash: GRANDPARENT_HASH, number: 11n, timestamp: 1_800_000_001n };
    });
    mockGetLogs.mockResolvedValueOnce([]).mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id })
    ).rejects.toThrow("Finalized registry cursor hash changed");
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      status: "confirmed",
      confirmingBlockHash: BLOCK_HASH,
    });
  });

  it("ignores an unfinalized confirmation, revocation, and deadline across alternative heads", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(userId);
    const issued = await seedIssuance(
      userId,
      verificationId,
      ISSUED_COMMITMENT,
      "30"
    );
    const open = await seedIssuance(userId, verificationId, SECOND_COMMITMENT);
    await seedLink(userId);
    setAttestationTransaction(SECOND_COMMITMENT);
    let finalized = 9n;
    let latestHash = PARENT_HASH;
    mockGetBlock.mockImplementation(({ blockNumber, blockTag }) => {
      const height =
        blockNumber ?? (blockTag === "finalized" ? finalized : 10n);
      return {
        number: height,
        hash: height === 9n ? GRANDPARENT_HASH : latestHash,
        timestamp: height === 9n ? 1_799_999_999n : 1_800_000_001n,
        parentHash: GRANDPARENT_HASH,
      };
    });
    mockGetLogs.mockImplementation(({ toBlock, event }) => {
      if (toBlock < 10n) {
        return [];
      }
      return event.name === "IdentityRevoked"
        ? [{ ...log(REVOCATION_TX, 0), blockHash: latestHash }]
        : [];
    });
    const read = (id: string) =>
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, id))
        .get();
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 9 })
    ).resolves.toMatchObject({ cursorAdvancedTo: 9, eventsSeen: 0 });
    latestHash = BLOCK_HASH;
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id })
    ).resolves.toMatchObject({ cursorAdvancedTo: 9, eventsSeen: 0 });
    latestHash = PARENT_HASH;
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id })
    ).resolves.toMatchObject({ cursorAdvancedTo: 9, eventsSeen: 0 });
    await expect(read(issued.id)).resolves.toMatchObject({
      status: "confirmed",
    });
    await expect(read(open.id)).resolves.toMatchObject({ status: "pending" });

    finalized = 10n;
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id })
    ).resolves.toMatchObject({ transitionsCreated: 1, cursorAdvancedTo: 10 });
    await expect(read(issued.id)).resolves.toMatchObject({ status: "revoked" });
    await expect(read(open.id)).resolves.toMatchObject({ status: "expired" });
  });

  it("keeps consent for two finalized issuances of the same verification", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(userId);
    await seedLink(userId);
    const first = await seedIssuance(userId, verificationId, ISSUED_COMMITMENT);
    const otherRegistry = "0x0000000000000000000000000000000000000005";
    const second = await seedIssuance(
      userId,
      verificationId,
      SECOND_COMMITMENT
    );
    const original = mockNetwork.contracts.identityRegistry;
    try {
      await db
        .update(blockchainAttestations)
        .set({
          registryAddress: otherRegistry,
          calldataDigest: keccak256(attestationInput(SECOND_COMMITMENT, 8)),
        })
        .where(eq(blockchainAttestations.id, second.id))
        .run();
      setAttestationTransaction(ISSUED_COMMITMENT);
      mockGetLogs
        .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([]);
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
      ).resolves.toMatchObject({ attestationsConfirmed: 1 });
      mockNetwork.contracts.identityRegistry = otherRegistry;
      setAttestationTransaction(SECOND_COMMITMENT, 8);
      mockGetLogs
        .mockResolvedValueOnce([log(REVOCATION_TX, 0)])
        .mockResolvedValueOnce([]);
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
      ).resolves.toMatchObject({ attestationsConfirmed: 1 });
    } finally {
      mockNetwork.contracts.identityRegistry = original;
    }

    const rows = await db.select().from(blockchainAttestations).all();
    expect(rows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: first.id,
          consentScope: "0x0c",
          consentReceipt: expect.any(String),
        }),
        expect.objectContaining({
          id: second.id,
          consentScope: "0x08",
          consentReceipt: expect.any(String),
        }),
      ])
    );
  });

  it("expires an open permit through its issuing registry after the configured address changes", async () => {
    const userId = await createTestUser();
    const permit = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    const original = mockNetwork.contracts.identityRegistry;
    mockNetwork.contracts.identityRegistry =
      "0x0000000000000000000000000000000000000005";
    try {
      mockGetBlock.mockResolvedValue({
        hash: BLOCK_HASH,
        number: 10n,
        timestamp: 1_800_000_001n,
      });
      mockGetLogs.mockResolvedValue([]);
      await ingestChainValidityEvents({
        networkId: mockNetwork.id,
        fromBlock: 10,
      });
      expect(mockGetLogs).toHaveBeenCalledWith(
        expect.objectContaining({ address: original })
      );
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, permit.id))
          .get()
      ).resolves.toMatchObject({ status: "expired" });
    } finally {
      mockNetwork.contracts.identityRegistry = original;
    }
  });

  it("revokes a permit consumed after its owner deleted the account", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await deleteIdentityData(userId);
    setAttestationTransaction(ISSUED_COMMITMENT);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      attestationsConfirmed: 0,
      skippedUnknownAttestation: 0,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      userId: null,
      status: "revocation_pending",
      chainAttestationId: "31",
      txHash: null,
      blockNumber: 10,
      permitDeadline: null,
      permitSignatureHash: null,
      consentReceipt: null,
    });
  });

  it("continues ingestion on a registry when a retired registry is unavailable", async () => {
    const userId = await createTestUser();
    const initialAddress = mockNetwork.contracts.identityRegistry;
    const retiredAddress = "0x0000000000000000000000000000000000000005";
    mockNetwork.contracts.identityRegistry = retiredAddress;
    await seedIssuance(userId, await seedIdentity(userId), SECOND_COMMITMENT);
    mockNetwork.contracts.identityRegistry = initialAddress;
    const current = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    setAttestationTransaction(ISSUED_COMMITMENT);
    try {
      mockGetLogs.mockImplementation(({ address, event }) => {
        if (address === retiredAddress) {
          return Promise.reject(new Error("retired registry unavailable"));
        }
        return Promise.resolve(
          event.name === "IdentityAttested" ? [log(ATTESTATION_TX, 0)] : []
        );
      });
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
      ).resolves.toMatchObject({ attestationsConfirmed: 1 });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, current.id))
          .get()
      ).resolves.toMatchObject({ status: "confirmed" });
      await expect(listIdentityValiditySourceCursors()).resolves.toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            network: expect.stringContaining(retiredAddress),
            scanFailedAt: expect.any(String),
          }),
          expect.objectContaining({
            network: expect.stringContaining(initialAddress),
            lastSeenBlockHash: BLOCK_HASH,
            scanFailedAt: null,
          }),
        ])
      );
    } finally {
      mockGetLogs.mockReset();
    }
  });

  it("expires a retired registry permit when the configured registry scan fails", async () => {
    const userId = await createTestUser();
    const permit = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    const original = mockNetwork.contracts.identityRegistry;
    mockNetwork.contracts.identityRegistry =
      "0x0000000000000000000000000000000000000005";
    try {
      mockGetBlock.mockResolvedValue({
        hash: BLOCK_HASH,
        number: 10n,
        timestamp: 1_800_000_001n,
      });
      mockGetLogs.mockImplementation(({ address }) =>
        address === original
          ? Promise.resolve([])
          : Promise.reject(new Error("configured registry unavailable"))
      );
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id })
      ).rejects.toThrow("configured registry unavailable");
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, permit.id))
          .get()
      ).resolves.toMatchObject({ status: "expired" });
    } finally {
      mockNetwork.contracts.identityRegistry = original;
      mockGetLogs.mockReset();
    }
  });

  it.each([
    "registryAddress",
    "issuedCommitment",
    "issuedVerificationId",
    "permitDeadline",
    "permitSignatureHash",
  ] as const)("requires %s on a confirmed issuance", async (field) => {
    const userId = await createTestUser();
    const row = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    await expect(
      db
        .update(blockchainAttestations)
        .set({ [field]: null })
        .where(eq(blockchainAttestations.id, row.id))
        .run()
    ).rejects.toThrow();
  });

  it("rejects a confirmed row with an incomplete receipt", async () => {
    const userId = await createTestUser();
    const row = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await expect(
      db
        .update(blockchainAttestations)
        .set({
          status: "confirmed",
          chainAttestationId: "7",
          txHash: ATTESTATION_TX,
        })
        .where(eq(blockchainAttestations.id, row.id))
        .run()
    ).rejects.toThrow();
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

  it("displays only issuances from the configured registry", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(userId);
    await seedIssuance(userId, verificationId, ISSUED_COMMITMENT, "320");
    const issuingRegistry = mockNetwork.contracts.identityRegistry;
    mockNetwork.contracts.identityRegistry =
      "0x0000000000000000000000000000000000000002";
    try {
      await expect(
        getCurrentBlockchainAttestations(userId, [mockNetwork.id])
      ).resolves.toEqual([]);
      const active = await seedIssuance(
        userId,
        verificationId,
        SECOND_COMMITMENT,
        "1"
      );
      await expect(
        getCurrentBlockchainAttestations(userId, [mockNetwork.id])
      ).resolves.toMatchObject([{ id: active.id }]);
    } finally {
      mockNetwork.contracts.identityRegistry = issuingRegistry;
    }
  });

  it("starts a separate cursor for a replacement registry and leaves old issuances untouched", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    mockGetLogs.mockResolvedValueOnce([]).mockResolvedValueOnce([]);
    await ingestChainValidityEvents({
      networkId: mockNetwork.id,
      fromBlock: 10,
    });
    const issuingRegistry = mockNetwork.contracts.identityRegistry;
    mockNetwork.contracts.identityRegistry =
      "0x0000000000000000000000000000000000000009";
    try {
      mockGetLogs
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([log(REVOCATION_TX, 1)]);
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id })
      ).resolves.toMatchObject({
        eventsSeen: 1,
        skippedUnknownSubject: 1,
        transitionsCreated: 0,
      });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({
        status: "confirmed",
        registryAddress: issuingRegistry,
      });
    } finally {
      mockNetwork.contracts.identityRegistry = issuingRegistry;
    }
  });

  it("applies a finalized revocation on a retired registry with a confirmed issuance", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    const original = mockNetwork.contracts.identityRegistry;
    mockNetwork.contracts.identityRegistry =
      "0x0000000000000000000000000000000000000005";
    try {
      mockGetLogs.mockImplementation(({ address, event }) =>
        Promise.resolve(
          address === original && event.name === "IdentityRevoked"
            ? [log(REVOCATION_TX, 1)]
            : []
        )
      );
      await ingestChainValidityEvents({ networkId: mockNetwork.id });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({ status: "revoked" });
    } finally {
      mockNetwork.contracts.identityRegistry = original;
      mockGetLogs.mockReset();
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
        sourceEventId: REVOCATION_EVENT_ID,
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

describe("atomic chain confirmation", () => {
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
      blockHash: BLOCK_HASH,
      calldataDigest: keccak256(attestationInput(ISSUED_COMMITMENT)),
      permit: {
        deadline: 1_800_000_000,
        permitSignatureHash: permitSignatureHash(ISSUED_COMMITMENT),
      },
      consent: null,
      chainAttestationId: "31",
      blockNumber: 10,
      txHash: ATTESTATION_TX,
    };
    await db.run(sql`CREATE TRIGGER reject_confirmation
      BEFORE INSERT ON identity_validity_events
      WHEN NEW.source = 'chain'
      BEGIN SELECT RAISE(ABORT, 'event write failed'); END`);
    try {
      await expect(
        db.transaction((tx) => recordChainAttestationConfirmed(args, tx))
      ).rejects.toThrow('insert into "identity_validity_events"');
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({
        status: "pending",
        chainAttestationId: null,
      });
    } finally {
      await db.run(sql`DROP TRIGGER reject_confirmation`);
    }

    await expect(
      db.transaction((tx) => recordChainAttestationConfirmed(args, tx))
    ).resolves.toEqual({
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
      blockHash: BLOCK_HASH,
      calldataDigest: keccak256(attestationInput(ISSUED_COMMITMENT)),
      permit: {
        deadline: 1_800_000_000,
        permitSignatureHash: permitSignatureHash(ISSUED_COMMITMENT),
      },
      consent: null,
      chainAttestationId: "31",
      blockNumber: 10,
      txHash: ATTESTATION_TX,
    };
    await expect(
      db.transaction((tx) => recordChainAttestationConfirmed(args, tx))
    ).resolves.toEqual({
      status: "confirmed",
      eventCreated: true,
    });
    await expect(
      db.transaction((tx) => recordChainAttestationConfirmed(args, tx))
    ).resolves.toEqual({
      status: "unmatched",
      eventCreated: false,
    });
    await expect(
      db
        .select()
        .from(identityValidityEvents)
        .where(
          eq(
            identityValidityEvents.sourceEventId,
            `attestation:${issuance.id}:${BLOCK_HASH}`
          )
        )
        .get()
    ).resolves.toMatchObject({ verificationId });
  });
});
