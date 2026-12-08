import crypto from "node:crypto";

import { eq, sql } from "drizzle-orm";
import { keccak256 } from "viem";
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

function permitHash(commitment: string) {
  return keccak256(commitment as `0x${string}`);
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
      permitHash: permitHash(commitment),
      consentReceipt: "0xsignedconsent",
      consentScope: "0x0c",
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

let observedPermitHash = permitHash(ISSUED_COMMITMENT);

function setAttestationPermit(commitment: `0x${string}`) {
  observedPermitHash = permitHash(commitment);
}

const BLOCK_HASH = `0x${"1".repeat(64)}` as const;
const PARENT_HASH = `0x${"2".repeat(64)}` as const;
const GRANDPARENT_HASH = `0x${"3".repeat(64)}` as const;

function log(
  transactionHash: `0x${string}`,
  logIndex: number,
  attestationId = 31n,
  digest = observedPermitHash
) {
  return {
    args: { user: WALLET_ADDRESS, attestationId, permitHash: digest },
    address: mockNetwork.contracts.identityRegistry,
    blockHash: BLOCK_HASH as `0x${string}`,
    blockNumber: 10n,
    logIndex,
    transactionHash,
    removed: false,
  };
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
  observedPermitHash = permitHash(ISSUED_COMMITMENT);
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
        "confirmed"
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
    mockGetLogs
      .mockResolvedValueOnce([
        log(ATTESTATION_TX, 0, 31n, permitHash(SECOND_COMMITMENT)),
      ])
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
    setAttestationPermit(SECOND_COMMITMENT);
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

  it("binds a hashless permit to the attestation ID emitted by the registry", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0, 92n)])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({ attestationsConfirmed: 1 });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({ status: "confirmed", chainAttestationId: "92" });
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

  it("does not bind a different permit for a known commitment", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    setAttestationPermit(SECOND_COMMITMENT);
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
      const mined = log(`0x${"c".repeat(64)}`, 1, 8n);
      mockReadContract.mockResolvedValue(8n);
      setAttestationPermit(ISSUED_COMMITMENT);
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
      expect(mockGetTransactionReceipt).not.toHaveBeenCalled();
    }
  );

  it("confirms a delegated wallet from its event without inspecting sender code or transaction shape", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    mockGetCode.mockResolvedValue(
      "0xef01001234567890123456789012345678901234567890"
    );
    mockGetLogs
      .mockResolvedValueOnce([log(ATTESTATION_TX, 0, 31n)])
      .mockResolvedValueOnce([]);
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
      chainAttestationId: "31",
      consentReceipt: "0xsignedconsent",
    });
    expect(mockGetCode).not.toHaveBeenCalled();
    expect(mockGetTransaction).not.toHaveBeenCalled();
  });

  it("binds an overwritten forwarded issuance without trace support", async () => {
    const userId = await createTestUser();
    const issuance = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    mockRequest.mockRejectedValue(new Error("method not found"));
    mockGetLogs
      .mockResolvedValueOnce([
        log(ATTESTATION_TX, 0, 30n),
        log(ATTESTATION_TX, 1, 31n, permitHash(SECOND_COMMITMENT)),
      ])
      .mockResolvedValueOnce([]);
    await expect(
      ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
    ).resolves.toMatchObject({
      attestationsConfirmed: 1,
      skippedUnknownAttestation: 1,
      cursorAdvancedTo: 10,
    });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, issuance.id))
        .get()
    ).resolves.toMatchObject({
      status: "superseded",
      chainAttestationId: "30",
      consentReceipt: "0xsignedconsent",
    });
    expect(mockRequest).not.toHaveBeenCalled();
  });

  it("supersedes a confirmed issuance when a different registry ID becomes active", async () => {
    const userId = await createTestUser();
    const previous = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT,
      "30"
    );
    setAttestationPermit(SECOND_COMMITMENT);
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
        status: "pending",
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
    setAttestationPermit(ISSUED_COMMITMENT);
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
    setAttestationPermit(SECOND_COMMITMENT);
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
          consentScope: "0x08",
        })
        .where(eq(blockchainAttestations.id, second.id))
        .run();
      setAttestationPermit(ISSUED_COMMITMENT);
      mockGetLogs
        .mockResolvedValueOnce([log(ATTESTATION_TX, 0)])
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([]);
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
      ).resolves.toMatchObject({ attestationsConfirmed: 1 });
      mockNetwork.contracts.identityRegistry = otherRegistry;
      setAttestationPermit(SECOND_COMMITMENT);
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
    setAttestationPermit(ISSUED_COMMITMENT);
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
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
      chainAttestationId: "31",
      txHash: null,
      blockNumber: 10,
      permitDeadline: null,
      permitHash: null,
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
    setAttestationPermit(ISSUED_COMMITMENT);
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
    "permitHash",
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

  it("rejects the retired submitted status at the database boundary", async () => {
    const userId = await createTestUser();
    const row = await seedIssuance(
      userId,
      await seedIdentity(userId),
      ISSUED_COMMITMENT
    );
    await expect(
      db
        .update(blockchainAttestations)
        .set({ status: sql`'submitted'` })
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
            ? [{ ...log(REVOCATION_TX, 1), address: original }]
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
  it("records stale evidence when registry confirmation arrives after expiry", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(
      userId,
      "2000-01-01T00:00:00.000Z"
    );
    const issuance = await seedIssuance(
      userId,
      verificationId,
      ISSUED_COMMITMENT
    );
    await seedLink(userId);
    await db.transaction((tx) =>
      recordChainAttestationConfirmed(
        {
          attestation: issuance,
          blockHash: BLOCK_HASH,
          permitHash: permitHash(ISSUED_COMMITMENT),
          chainAttestationId: "31",
          blockNumber: 10,
          txHash: ATTESTATION_TX,
        },
        tx
      )
    );
    await expect(
      db
        .select()
        .from(identityValidityEvents)
        .where(eq(identityValidityEvents.source, "chain"))
        .all()
    ).resolves.toMatchObject([{ validityStatus: "stale" }]);
  });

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
      blockHash: BLOCK_HASH,
      permitHash: permitHash(ISSUED_COMMITMENT),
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
      blockHash: BLOCK_HASH,
      permitHash: permitHash(ISSUED_COMMITMENT),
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
