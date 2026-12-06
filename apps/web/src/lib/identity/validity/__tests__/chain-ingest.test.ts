import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import { identityRegistryAbi } from "@zentity/contracts";
import { eq, sql } from "drizzle-orm";
import { encodeFunctionData, pad, toEventSelector, zeroHash } from "viem";
import { beforeEach, describe, expect, it, vi } from "vitest";

const {
  mockGetBlock,
  mockGetBlockNumber,
  mockGetLogs,
  mockReadContract,
  mockGetTransaction,
  mockGetTransactionReceipt,
  mockGetContractEvents,
} = vi.hoisted(() => ({
  mockGetBlock: vi.fn(),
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

const { mockNetwork, mockMirrorConfig } = vi.hoisted(() => ({
  mockMirrorConfig: vi.fn(),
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
    getBaseSepoliaMirrorConfig: mockMirrorConfig,
    getNetworkById: () => mockNetwork,
  };
});

import { db } from "@/lib/db/connection";
import {
  bindAttestationReceipt,
  getCurrentBlockchainAttestations,
  updateBlockchainAttestationSubmitted,
} from "@/lib/db/queries/attestation";
import {
  createVerification,
  reconcileIdentityBundle,
} from "@/lib/db/queries/identity";
import { walletAddresses } from "@/lib/db/schema/auth";
import {
  attestationReconciliationResolutions,
  blockchainAttestations,
  heldChainRevocations,
  identityBundles,
  identityValidityDeliveries,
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
      ...(chainAttestationId
        ? {
            chainAttestationId,
            status: "confirmed" as const,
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

function setAttestationTransaction(commitment: `0x${string}`, nonce = 4) {
  mockGetTransaction.mockResolvedValue({
    from: WALLET_ADDRESS,
    nonce,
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
  mockMirrorConfig.mockReturnValue(null);
  await resetDatabase();
  mockGetBlockNumber.mockResolvedValue(10n);
  mockReadContract.mockImplementation(({ functionName }) => {
    if (functionName === "proofSetHashes") {
      return ISSUED_COMMITMENT;
    }
    return functionName === "latestAttestationId" ? 31n : 30n;
  });
  mockGetBlock.mockImplementation(async ({ blockHash }) => ({
    hash: blockHash ?? BLOCK_HASH,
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
  it("schedules mirror revocation for the issuing registry's external revocation", async () => {
    mockMirrorConfig.mockReturnValue({ enabled: true });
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
      db.select().from(identityValidityDeliveries).all()
    ).resolves.toContainEqual(
      expect.objectContaining({
        target: "mirror_revocation_write",
        targetKey: issuance.id,
      })
    );
  });

  it.each([
    { replay: false, currentRevoked: false },
    { replay: true, currentRevoked: false },
    { replay: false, currentRevoked: true },
    { replay: true, currentRevoked: true },
    { replay: false, currentRevoked: true, sourceAlreadyRevoked: true },
  ])(
    "queues only historical issuance deliveries (%j)",
    async ({ replay, currentRevoked, sourceAlreadyRevoked }) => {
      mockMirrorConfig.mockReturnValue({ enabled: true });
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
        "sibling",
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

      if (replay) {
        await db
          .update(blockchainAttestations)
          .set({ status: "pending", txHash: null, chainAttestationId: null })
          .where(eq(blockchainAttestations.id, source.id))
          .run();
        await expect(scanRevocation()).resolves.toMatchObject({
          heldRevocations: 1,
        });
        await db.transaction(async (tx) => {
          const pending = await tx
            .select()
            .from(blockchainAttestations)
            .where(eq(blockchainAttestations.id, source.id))
            .get();
          if (!pending) {
            throw new Error("Missing permit");
          }
          expect(
            await bindAttestationReceipt(
              pending,
              {
                txHash: ATTESTATION_TX,
                chainAttestationId: "30",
                commitment: ISSUED_COMMITMENT,
                blockNumber: 9,
              },
              { status: "confirmed", reconciliationReason: null },
              tx
            )
          ).toBeTruthy();
        });
        await db.run(sql`CREATE TRIGGER reject_historical_delivery
          BEFORE INSERT ON identity_validity_deliveries
          BEGIN SELECT RAISE(ABORT, 'delivery write failed'); END`);
        try {
          await expect(
            ingestChainValidityEvents({ networkId: mockNetwork.id })
          ).rejects.toThrow('insert into "identity_validity_deliveries"');
          await expect(
            db.select().from(heldChainRevocations).get()
          ).resolves.toMatchObject({ id: REVOCATION_EVENT_ID });
          await expect(
            db
              .select()
              .from(blockchainAttestations)
              .where(eq(blockchainAttestations.id, source.id))
              .get()
          ).resolves.toMatchObject({ status: "confirmed" });
        } finally {
          await db.run(sql`DROP TRIGGER reject_historical_delivery`);
        }
        await ingestChainValidityEvents({ networkId: mockNetwork.id });
      } else {
        await scanRevocation();
      }

      await expect(
        db.select().from(heldChainRevocations).all()
      ).resolves.toEqual([]);
      await expect(db.select().from(identityBundles).get()).resolves.toEqual(
        snapshot
      );
      const event = await db
        .select()
        .from(identityValidityEvents)
        .where(eq(identityValidityEvents.sourceEventId, REVOCATION_EVENT_ID))
        .get();
      expect(event?.verificationId).toBe(oldVerification);
      const deliveries = await db
        .select()
        .from(identityValidityDeliveries)
        .where(eq(identityValidityDeliveries.eventId, event?.id ?? ""))
        .all();
      expect(
        deliveries.map(({ target, targetKey }) => [target, targetKey])
      ).toEqual(
        expect.arrayContaining([
          ["mirror_revocation_write", source.id],
          ["blockchain_attestation_revocation", sibling.id],
        ])
      );
      expect(
        deliveries.every(
          ({ target, targetKey }) =>
            targetKey !== current.id &&
            (target === "mirror_revocation_write" ||
              target === "blockchain_attestation_revocation")
        )
      ).toBe(true);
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
      heldRevocations: 0,
      skippedUnknownSubject: 1,
      cursorAdvancedTo: 10,
    });
    await expect(
      db.select().from(heldChainRevocations).get()
    ).resolves.toBeUndefined();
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
        functionName: "proofSetHashes",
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

  it.each([
    { commitment: ISSUED_COMMITMENT, nonce: 4, accepted: true },
    { commitment: ISSUED_COMMITMENT, nonce: 5, accepted: false },
    { commitment: SECOND_COMMITMENT, nonce: 4, accepted: false },
  ])(
    "reconciles a mined replacement only for the reserved nonce and commitment ($nonce, $accepted)",
    async ({ commitment, nonce, accepted }) => {
      const userId = await createTestUser();
      const issuance = await seedIssuance(
        userId,
        await seedIdentity(userId),
        ISSUED_COMMITMENT
      );
      await seedLink(userId);
      await db
        .update(blockchainAttestations)
        .set({ status: "pending" })
        .where(eq(blockchainAttestations.id, issuance.id))
        .run();
      await expect(
        updateBlockchainAttestationSubmitted(issuance.id, ATTESTATION_TX, db, {
          from: WALLET_ADDRESS,
          nonce: 4,
        })
      ).resolves.toBe(true);
      const replacement = log(`0x${"c".repeat(64)}`, 1);
      mockReadContract.mockResolvedValue(8n);
      setAttestationTransaction(commitment, nonce);
      mockGetLogs
        .mockResolvedValueOnce([replacement])
        .mockResolvedValueOnce([]);
      await expect(
        ingestChainValidityEvents({ networkId: mockNetwork.id, fromBlock: 10 })
      ).resolves.toMatchObject({
        attestationsConfirmed: accepted ? 1 : 0,
      });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({
        status: accepted ? "confirmed" : "submitted",
        txHash: accepted ? replacement.transactionHash : ATTESTATION_TX,
        chainAttestationId: accepted ? "8" : null,
        reconciliationReason: accepted ? null : "receipt_unmatched",
      });
      const audit = await db
        .select()
        .from(attestationReconciliationResolutions)
        .all();
      expect(audit).toEqual(
        accepted
          ? [
              expect.objectContaining({
                kind: "transaction_replacement",
                txHash: replacement.transactionHash,
                replacedTxHash: ATTESTATION_TX,
                chainAttestationId: "8",
              }),
            ]
          : []
      );
      expect(mockGetTransactionReceipt).toHaveBeenCalledExactlyOnceWith({
        hash: replacement.transactionHash,
      });
    }
  );

  it.each([true, false])(
    "checks a submitted receipt before applying an observed revocation (receipt present: %s)",
    async (hasReceipt) => {
      const userId = await createTestUser();
      const issuance = await seedIssuance(
        userId,
        await seedIdentity(userId),
        ISSUED_COMMITMENT
      );
      await db
        .update(blockchainAttestations)
        .set({ txHash: ATTESTATION_TX, status: "submitted" })
        .where(eq(blockchainAttestations.id, issuance.id))
        .run();
      mockReadContract.mockImplementation(({ functionName }) =>
        functionName === "proofSetHashes" ? ISSUED_COMMITMENT : 31n
      );
      if (hasReceipt) {
        const issuedLog = {
          ...log(ATTESTATION_TX, 0),
          blockNumber: 9n,
          blockHash: PARENT_HASH,
        };
        mockGetContractEvents.mockResolvedValueOnce([issuedLog]);
        mockGetTransactionReceipt.mockResolvedValueOnce({
          ...issuedLog,
          from: WALLET_ADDRESS,
          status: "success",
          logs: [
            {
              ...issuedLog,
              address: mockNetwork.contracts.identityRegistry,
              topics: [
                toEventSelector("IdentityAttested(address)"),
                pad(WALLET_ADDRESS),
              ],
              data: "0x",
            },
          ],
        });
        setAttestationTransaction(ISSUED_COMMITMENT);
      }
      await expect(scanRevocation()).resolves.toMatchObject({
        transitionsCreated: hasReceipt ? 1 : 0,
        heldRevocations: hasReceipt ? 0 : 1,
      });
      await expect(
        db
          .select()
          .from(blockchainAttestations)
          .where(eq(blockchainAttestations.id, issuance.id))
          .get()
      ).resolves.toMatchObject({
        chainAttestationId: hasReceipt ? "31" : null,
        reconciliationReason: hasReceipt ? null : "receipt_unmatched",
        status: hasReceipt ? "revoked" : "submitted",
      });
    }
  );

  it("lists a held revocation of a hashless issuance for operator resolution", async () => {
    const userId = await createTestUser();
    const verificationId = await seedIdentity(userId);
    const issuance = await seedIssuance(
      userId,
      verificationId,
      ISSUED_COMMITMENT
    );
    await expect(scanRevocation()).resolves.toMatchObject({
      heldRevocations: 1,
      transitionsCreated: 0,
    });
    const { adminRouter } = await import("@/lib/trpc/routers/admin");
    const operator = adminRouter.createCaller({
      req: new Request("http://localhost/api/trpc"),
      authenticatedWith: "session_cookie",
      requestId: "operator-test",
      flowId: null,
      flowIdSource: "none",
      session: {
        user: { id: await createTestUser(), role: "admin" },
        session: { id: "operator-session" },
      } as unknown as Session,
    });
    await expect(
      operator.listAttestationReconciliationHolds({ kind: "issuances" })
    ).resolves.toMatchObject({
      entries: [{ id: issuance.id, reason: "receipt_unmatched", txHash: null }],
    });
    await expect(
      operator.listAttestationReconciliationHolds({ kind: "chain_revocations" })
    ).resolves.toMatchObject({ entries: [{ id: REVOCATION_EVENT_ID }] });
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
        status: "pending",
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
