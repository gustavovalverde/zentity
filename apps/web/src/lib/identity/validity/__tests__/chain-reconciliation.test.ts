import type { RegistrarClient } from "@/lib/blockchain/attestation/registrar-transaction";

import {
  compliantErc20Abi,
  identityRegistryAbi,
  identityRegistryMirrorAbi,
} from "@zentity/contracts";
import { eq, isNull } from "drizzle-orm";
import {
  ContractFunctionRevertedError,
  decodeFunctionData,
  encodeAbiParameters,
  encodeErrorResult,
  encodeFunctionData,
  InternalRpcError,
  keccak256,
  maxUint64,
  parseTransaction,
  RpcRequestError,
  stringToHex,
  TransactionNotFoundError,
  TransactionReceiptNotFoundError,
  zeroHash,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { observeFinalizedHead } from "@/lib/blockchain/attestation/finalized-head";
// biome-ignore lint/performance/noNamespaceImport: Vitest spies on live exports.
import * as registrarModule from "@/lib/blockchain/attestation/registrar-transaction";
import {
  reconcileRegistrarAccount,
  submitRegistrarCall,
} from "@/lib/blockchain/attestation/registrar-transaction";
// biome-ignore lint/performance/noNamespaceImport: Vitest spies on live exports.
import * as networks from "@/lib/blockchain/networks";
import { db } from "@/lib/db/connection";
import {
  createMintReservation,
  getCurrentMirrorComplianceLevel,
  listActiveIssuanceRegistries,
} from "@/lib/db/queries/attestation";
import {
  createVerification,
  deleteIdentityData,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import {
  blockchainAttestations,
  identityBundles,
  registrarMintReservations,
  registrarTransactions,
} from "@/lib/db/schema/identity";
import { verificationChecks } from "@/lib/db/schema/privacy";
import { logger } from "@/lib/logging/logger";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

import {
  reconcileChainState,
  reconcileMirrorAccount,
  reconcileRegistryAccount,
} from "../chain-reconciliation";
import { recordValidityTransition } from "../transition";

const registry = "0x0000000000000000000000000000000000000001" as const;
const sourceHead = {
  networkId: "confidential_sepolia",
  registryAddress: registry,
  chainId: 11_155_111,
  height: 10n,
};
const wallet = "0x0000000000000000000000000000000000000003";
const registrar = privateKeyToAccount(`0x${"1".repeat(64)}`);
const commitment = `0x${"a".repeat(64)}` as const;
const hash = `0x${"b".repeat(64)}` as const;

async function seedConfirmedAttestation(withDocument = false) {
  const userId = await createTestUser();
  const verificationId = crypto.randomUUID();
  await createVerification({
    id: verificationId,
    userId,
    method: "ocr",
    status: "verified",
    verifiedAt: new Date().toISOString(),
  });
  await reconcileIdentityBundle(userId);
  if (withDocument) {
    await db
      .insert(verificationChecks)
      .values({
        id: crypto.randomUUID(),
        verificationId,
        userId,
        checkType: "document",
        passed: true,
        source: "test",
      })
      .run();
  }
  const issuance = await db
    .insert(blockchainAttestations)
    .values({
      userId,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      walletAddress: wallet,
      registryAddress: registry,
      issuedVerificationId: verificationId,
      issuedCommitment: commitment,
      status: "confirmed",
      chainAttestationId: "7",
      blockNumber: 8,
      confirmingBlockHash: hash,
      txHash: hash,
      permitNonce: "0",
      permitHash: crypto.randomUUID(),
      permitDeadline: 1_800_000_000,
      consentReceipt: "0xconsent",
      consentScope: "0x0c",
    })
    .returning()
    .get();
  return { attestationId: issuance.id, userId, verificationId };
}

async function queueTestMint() {
  const mint = await createMintReservation({
    userId: await createTestUser(),
    chainId: 11_155_111,
    networkId: "confidential_sepolia",
    walletAddress: wallet,
    tokenAddress: registry,
    amount: "10",
  });
  if (!mint) {
    throw new Error("Missing test mint reservation");
  }
  return mint;
}

function registrarHarness(chainId: number) {
  let finalizedNonce = 0;
  let pendingNonce = 0;
  const signed: { nonce: number; data: `0x${string}`; maxFeePerGas: bigint }[] =
    [];
  const defaults: Record<string, unknown> = {
    processedMints: zeroHash,
    totalSupply: 0n,
  };
  const readContract = vi
    .fn()
    .mockImplementation(({ functionName }) => defaults[functionName]);
  const accepted = new Set<string>();
  const send = vi.fn().mockImplementation(({ serializedTransaction }) => {
    pendingNonce = Math.max(
      pendingNonce,
      (parseTransaction(serializedTransaction).nonce ?? 0) + 1
    );
    accepted.add(keccak256(serializedTransaction));
    return Promise.resolve(hash);
  });
  const sign = vi
    .fn()
    .mockImplementation(
      (
        request: Parameters<typeof registrar.signTransaction>[0] &
          (typeof signed)[number]
      ) => {
        signed.push(request);
        return registrar.signTransaction(request);
      }
    );
  const client = {
    account: { address: registrar.address, signTransaction: sign },
    chain: { id: chainId },
    readContract,
    getTransactionReceipt: vi
      .fn()
      .mockImplementation(({ hash: transactionHash }) =>
        Promise.resolve({
          status: "success",
          transactionHash,
          blockNumber: 10n,
          blockHash: hash,
        })
      ),
    getBlock: vi.fn().mockResolvedValue({ number: 10n, hash }),
    simulateContract: vi.fn().mockResolvedValue({ result: true }),
    getTransaction: vi
      .fn()
      .mockImplementation(({ hash: transactionHash }) =>
        accepted.has(transactionHash)
          ? Promise.resolve({ hash: transactionHash })
          : Promise.reject(
              new TransactionNotFoundError({ hash: transactionHash })
            )
      ),
    getTransactionCount: vi
      .fn()
      .mockImplementation(({ blockTag }) =>
        Promise.resolve(blockTag === "pending" ? pendingNonce : finalizedNonce)
      ),
    prepareTransactionRequest: vi.fn().mockImplementation((call) =>
      Promise.resolve({
        ...call,
        nonce: pendingNonce,
        gas: 50_000n,
        maxFeePerGas: 2n,
        maxPriorityFeePerGas: 1n,
      })
    ),
    sendRawTransaction: send,
  } as unknown as RegistrarClient;
  return {
    client,
    readContract,
    send,
    signed,
    setNonces: (finalized: number, pending: number) => {
      finalizedNonce = finalized;
      pendingNonce = pending;
    },
    forgetPending: () => {
      accepted.clear();
      pendingNonce = finalizedNonce;
    },
    finalize: () => {
      finalizedNonce = pendingNonce;
    },
  };
}

describe("registrar state reconciliation", () => {
  beforeEach(resetDatabase);

  it("refuses a positive mirror write when the verification deadline passes before signing", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation(true);
    const rpc = registrarHarness(84_532);
    rpc.readContract.mockResolvedValue(0n);
    const prepare = rpc.client.prepareTransactionRequest;
    rpc.client.prepareTransactionRequest = async (...args) => {
      await db
        .update(identityBundles)
        .set({ verificationExpiresAt: "2000-01-01T00:00:00.000Z" })
        .where(eq(identityBundles.userId, userId))
        .run();
      return prepare(...args);
    };
    await expect(
      reconcileMirrorAccount(
        rpc.client,
        registry,
        { hash, number: 15n },
        wallet,
        [{ id: attestationId, version: 0 }],
        [sourceHead]
      )
    ).rejects.toThrow("Desired mirror state changed before reservation");
    expect(rpc.signed).toHaveLength(0);
    expect(rpc.send).not.toHaveBeenCalled();
  });

  it("makes no mirror write for an issuance on a disabled source", async () => {
    await seedConfirmedAttestation(true);
    const rpc = registrarHarness(84_532);
    rpc.readContract.mockResolvedValue(7n);
    const mirror = vi
      .spyOn(networks, "getBaseSepoliaMirrorConfig")
      .mockReturnValue({
        rpcUrl: "http://localhost",
        registrarPrivateKey: registrar.address,
        contracts: { identityRegistryMirror: registry },
      } as NonNullable<ReturnType<typeof networks.getBaseSepoliaMirrorConfig>>);
    const enabled = vi
      .spyOn(networks, "getEnabledNetworks")
      .mockReturnValue([]);
    const client = vi
      .spyOn(registrarModule, "createRegistrarClient")
      .mockReturnValue(rpc.client);
    try {
      await reconcileChainState();
      expect(rpc.signed).toHaveLength(0);
      expect(rpc.send).not.toHaveBeenCalled();
    } finally {
      client.mockRestore();
      enabled.mockRestore();
      mirror.mockRestore();
    }
  });

  it.each(["finalized", "dropped"] as const)(
    "reconciles an existing %s Base reservation after the last source is retired",
    async (outcome) => {
      const rpc = registrarHarness(84_532);
      await submitRegistrarCall(rpc.client, wallet, 10n, {
        to: registry,
        data: encodeFunctionData({
          abi: identityRegistryMirrorAbi,
          functionName: "revokeAttestationForGeneration",
          args: [wallet, 1n],
        }),
      });
      const reservation = await db.select().from(registrarTransactions).get();
      expect(reservation?.settledAt).toBeNull();
      if (outcome === "finalized") {
        rpc.finalize();
      } else {
        rpc.forgetPending();
      }

      const mirror = vi
        .spyOn(networks, "getBaseSepoliaMirrorConfig")
        .mockReturnValue({
          rpcUrl: "http://localhost",
          registrarPrivateKey: registrar.address,
          contracts: { identityRegistryMirror: registry },
        } as NonNullable<
          ReturnType<typeof networks.getBaseSepoliaMirrorConfig>
        >);
      const enabled = vi
        .spyOn(networks, "getEnabledNetworks")
        .mockReturnValue([]);
      const client = vi
        .spyOn(registrarModule, "createRegistrarClient")
        .mockReturnValue(rpc.client);
      try {
        await reconcileChainState();
        expect(rpc.client.getTransactionCount).toHaveBeenCalledWith({
          address: registrar.address.toLowerCase(),
          blockNumber: 10n,
        });
        expect(rpc.signed).toHaveLength(1);
        expect(rpc.readContract).not.toHaveBeenCalled();
        const current = await db.select().from(registrarTransactions).get();
        if (outcome === "finalized") {
          expect(current?.settledAt).toEqual(expect.any(String));
          expect(rpc.send).toHaveBeenCalledOnce();
        } else {
          expect(current?.settledAt).toBeNull();
          expect(rpc.send).toHaveBeenCalledTimes(2);
          expect(rpc.send).toHaveBeenLastCalledWith({
            serializedTransaction: reservation?.variants[0]?.signedTransaction,
          });
        }
      } finally {
        client.mockRestore();
        enabled.mockRestore();
        mirror.mockRestore();
      }
    }
  );

  it("waits for in-flight compliance before reconciling revocation from the resulting mirror state", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation(true);
    const rpc = registrarHarness(84_532);
    let generation = 0n;
    let attested = false;
    let desired = true;
    rpc.readContract.mockImplementation(({ functionName }) => {
      if (functionName === "isAttested") {
        return attested;
      }
      return functionName === "currentLevel" ? 1 : generation;
    });
    const pass = () =>
      reconcileMirrorAccount(
        rpc.client,
        registry,
        { number: 10n, hash },
        wallet,
        desired
          ? [
              {
                id: attestationId,
                version: 0,
              },
            ]
          : [],
        [sourceHead]
      );
    await pass();
    expect(rpc.signed).toHaveLength(1);
    expect(
      decodeFunctionData({
        abi: identityRegistryMirrorAbi,
        data: rpc.signed[0]?.data ?? "0x",
      })
    ).toEqual({ functionName: "recordCompliance", args: [wallet, 1] });
    await revokeIdentity(userId, "admin", "fraud", "admin");
    desired = false;
    await pass();
    expect(rpc.send).toHaveBeenCalledTimes(1);
    expect(await db.select().from(registrarTransactions).all()).toMatchObject([
      { nonce: 0 },
    ]);

    attested = true;
    generation = 1n;
    rpc.finalize();
    await pass();
    expect(
      decodeFunctionData({
        abi: identityRegistryMirrorAbi,
        data: rpc.signed[1]?.data ?? "0x",
      })
    ).toEqual({
      functionName: "revokeAttestationForGeneration",
      args: [wallet, 1n],
    });

    expect(await db.select().from(registrarTransactions).all()).toContainEqual(
      expect.objectContaining({
        nonce: 1,
        mirrorIssuanceId: null,
        mirrorSourceHeights: [{ chainId: 11_155_111, height: 10 }],
      })
    );

    generation = 0n;
    attested = false;
    rpc.finalize();
    await pass();
    expect(rpc.send).toHaveBeenCalledTimes(2);
    expect(
      await db
        .select()
        .from(registrarTransactions)
        .where(isNull(registrarTransactions.settledAt))
        .all()
    ).toEqual([]);
  });

  it("restores desired compliance if the mirror falls out of sync after a completed write", async () => {
    const { attestationId } = await seedConfirmedAttestation(true);
    await db
      .update(blockchainAttestations)
      .set({ mirrorGeneration: "7" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const rpc = registrarHarness(84_532);
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "currentComplianceGeneration" ? 7n : 1
    );
    const pass = () =>
      reconcileMirrorAccount(
        rpc.client,
        registry,
        { number: 10n, hash },
        wallet,
        [{ id: attestationId, version: 0 }],
        [sourceHead]
      );
    await pass();
    expect(rpc.send).not.toHaveBeenCalled();
    rpc.readContract.mockReturnValue(false);
    await pass();
    expect(rpc.send).toHaveBeenCalledOnce();
  });

  it("revokes a known active issuance even when its database status is already revoked", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await revokeIdentity(userId, "admin", "fraud", "admin");
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
    });
    await db
      .update(blockchainAttestations)
      .set({ status: "revoked" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const rpc = registrarHarness(11_155_111);
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "currentAttestationId" ? 7n : commitment
    );
    const pass = () =>
      reconcileRegistryAccount(
        rpc.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        }
      );
    await pass();
    expect(
      decodeFunctionData({
        abi: identityRegistryAbi,
        data: rpc.signed[0]?.data ?? "0x",
      })
    ).toEqual({
      functionName: "revokeIdentityForAttestation",
      args: [wallet, 7n],
    });
    await pass();
    expect(rpc.send).toHaveBeenCalledTimes(1);
    rpc.finalize();
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "currentAttestationId" ? 8n : commitment
    );
    await pass();
    expect(rpc.send).toHaveBeenCalledTimes(1);
  });

  it("retires a registry transaction by nonce and tries again when finalized state still differs", async () => {
    const { userId } = await seedConfirmedAttestation();
    await revokeIdentity(userId, "admin", "fraud", "admin");
    const rpc = registrarHarness(11_155_111);
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "currentAttestationId" ? 7n : commitment
    );
    const pass = () =>
      reconcileRegistryAccount(
        rpc.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        }
      );
    await pass();
    rpc.finalize();
    await pass();
    expect(rpc.signed.map(({ nonce }) => nonce)).toEqual([0, 1]);
  });

  it.each(["finalized", "dropped"] as const)(
    "recovers a %s registry reservation before a failed registry read",
    async (outcome) => {
      const { userId } = await seedConfirmedAttestation();
      await revokeIdentity(userId, "admin", "fraud", "admin");
      const rpc = registrarHarness(11_155_111);
      const pass = () =>
        reconcileRegistryAccount(
          rpc.client,
          { number: 10n, hash },
          {
            registryAddress: registry,
            walletAddress: wallet,
            networkId: "confidential_sepolia",
          }
        );
      rpc.readContract.mockReturnValue(7n);
      await pass();
      if (outcome === "finalized") {
        rpc.finalize();
      } else {
        rpc.forgetPending();
      }
      rpc.readContract.mockRejectedValue(new Error("registry unavailable"));
      await expect(pass()).rejects.toThrow("registry unavailable");
      const row = await db.select().from(registrarTransactions).get();
      if (outcome === "finalized") {
        expect(row?.settlementOutcome).toBe("success");
      } else {
        expect(rpc.send.mock.calls[1]).toEqual(rpc.send.mock.calls[0]);
      }
    }
  );

  it("refuses address-only registry revocation when the guarded call is unavailable", async () => {
    const { userId } = await seedConfirmedAttestation();
    await revokeIdentity(userId, "admin", "fraud", "admin");
    const rpc = registrarHarness(11_155_111);
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "currentAttestationId" ? 7n : commitment
    );
    vi.mocked(rpc.client.simulateContract).mockRejectedValueOnce(
      new ContractFunctionRevertedError({
        abi: identityRegistryAbi,
        functionName: "revokeIdentityForAttestation",
        data: "0x",
      })
    );
    await expect(
      reconcileRegistryAccount(
        rpc.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        }
      )
    ).rejects.toThrow();
    expect(rpc.send).not.toHaveBeenCalled();
  });

  it("revokes existing mirror compliance when the current verification has no valid evidence", async () => {
    const { attestationId } = await seedConfirmedAttestation();
    const rpc = registrarHarness(84_532);
    rpc.readContract.mockImplementation(({ functionName }) => {
      if (functionName === "currentComplianceGeneration") {
        return 7n;
      }
      return functionName === "isAttested" ? true : 3;
    });
    await reconcileMirrorAccount(
      rpc.client,
      registry,
      { number: 10n, hash },
      wallet,
      [{ id: attestationId, version: 0 }],
      [sourceHead]
    );
    expect(
      decodeFunctionData({
        abi: identityRegistryMirrorAbi,
        data: rpc.signed[0]?.data ?? "0x",
      })
    ).toEqual({
      functionName: "revokeAttestationForGeneration",
      args: [wallet, 7n],
    });
  });

  it("detaches a live attestation on account deletion for guarded revocation", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await deleteIdentityData(userId);
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      userId: null,
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
      chainAttestationId: "7",
      registryAddress: registry,
      issuedVerificationId: null,
      issuedCommitment: null,
      consentReceipt: null,
      consentScope: null,
    });
  });

  it("rejects a finalized snapshot below the chain high-water mark", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    const rpc = registrarHarness(11_155_111);
    await reconcileRegistryAccount(
      rpc.client,
      { number: 20n, hash },
      {
        registryAddress: registry,
        walletAddress: registrar.address,
        networkId: "confidential_sepolia",
      }
    );
    await deleteIdentityData(userId);
    rpc.readContract.mockResolvedValue(0n);
    await expect(
      reconcileRegistryAccount(
        rpc.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        }
      )
    ).rejects.toThrow();
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
    });
  });

  it("purges a detached issuance after ingestion records its successor with the mirror disabled", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await deleteIdentityData(userId);
    await db
      .update(blockchainAttestations)
      .set({ status: "superseded" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const rpc = registrarHarness(11_155_111);
    rpc.readContract.mockResolvedValue(8n);
    await reconcileRegistryAccount(
      rpc.client,
      { number: 10n, hash },
      {
        registryAddress: registry,
        walletAddress: wallet,
        networkId: "confidential_sepolia",
      }
    );
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toBeUndefined();
  });

  it("purges a superseded detached issuance while a receipt is unavailable", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    const rpc = registrarHarness(11_155_111);
    await submitRegistrarCall(rpc.client, wallet, 10n, {
      to: registry,
      data: "0x01",
    });
    rpc.finalize();
    await deleteIdentityData(userId);
    await db
      .update(blockchainAttestations)
      .set({ status: "superseded" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    rpc.readContract.mockResolvedValue(8n);
    const receipt = vi.mocked(rpc.client.getTransactionReceipt);
    receipt.mockRejectedValueOnce(new Error("receipt unavailable"));
    const pass = () =>
      reconcileRegistryAccount(
        rpc.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        }
      );
    const result = await pass().catch((error: unknown) => error);
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toBeUndefined();
    expect(result).toBeNull();
    expect(receipt).toHaveBeenCalledBefore(rpc.readContract);
    const pending = await db.select().from(registrarTransactions).get();
    expect(pending).toMatchObject({
      settledAt: null,
      recoveryRetryAfter: expect.any(Number),
    });
    expect(pending?.recoveryRetryAfter).toBeGreaterThan(Date.now());

    await pass();
    expect(receipt).toHaveBeenCalledOnce();
    expect(rpc.readContract).toHaveBeenCalledTimes(2);
    expect(rpc.signed).toHaveLength(1);

    await db.update(registrarTransactions).set({ recoveryRetryAfter: 0 }).run();
    await pass();
    expect(receipt).toHaveBeenCalledTimes(2);
    expect(await db.select().from(registrarTransactions).get()).toMatchObject({
      settlementOutcome: "success",
    });
  });

  it("purges a detached issuance after a successor generation owns the mirror", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await db
      .update(blockchainAttestations)
      .set({ mirrorGeneration: "7" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    await deleteIdentityData(userId);
    await db
      .update(blockchainAttestations)
      .set({ status: "superseded" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const { attestationId: successor } = await seedConfirmedAttestation(true);
    await db
      .update(blockchainAttestations)
      .set({ chainAttestationId: "8", mirrorGeneration: "8" })
      .where(eq(blockchainAttestations.id, successor))
      .run();
    const rpc = registrarHarness(11_155_111);
    rpc.readContract.mockResolvedValue(8n);
    await expect(
      reconcileRegistryAccount(
        rpc.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        },
        () => Promise.resolve({ generation: 8n, height: 10n })
      )
    ).resolves.toMatchObject({ id: successor });
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toBeUndefined();
    expect(rpc.send).not.toHaveBeenCalled();
  });

  it("refuses registry cleanup below the detached issuance’s own block", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await deleteIdentityData(userId);
    const rpc = registrarHarness(11_155_111);
    await expect(
      reconcileRegistryAccount(
        rpc.client,
        { number: 7n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        }
      )
    ).rejects.toThrow("predates an issuance");
    expect(rpc.readContract).not.toHaveBeenCalled();
    await expect(
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get()
    ).resolves.toMatchObject({
      blockNumber: 8,
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
    });
  });

  it("keeps a detached row until the finalized registry and mirror are both inactive", async () => {
    const { userId, attestationId } = await seedConfirmedAttestation();
    await deleteIdentityData(userId);
    const getRow = () =>
      db
        .select()
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, attestationId))
        .get();
    await db
      .update(blockchainAttestations)
      .set({ mirrorGeneration: "7" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    const mirror = registrarHarness(84_532);
    let observedGeneration = 7n;
    const chain = registrarHarness(11_155_111);
    chain.readContract.mockResolvedValue(7n);
    mirror.readContract.mockResolvedValue(7n);
    const reconcileRegistry = () =>
      reconcileRegistryAccount(
        chain.client,
        { number: 10n, hash },
        {
          registryAddress: registry,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
        },
        () => Promise.resolve({ generation: observedGeneration, height: 10n })
      );
    const reconcileMirror = () =>
      reconcileMirrorAccount(
        mirror.client,
        registry,
        { number: 10n, hash },
        wallet,
        [],
        [sourceHead]
      );
    await reconcileRegistry();
    await reconcileMirror();
    expect(chain.send).toHaveBeenCalledOnce();
    expect(mirror.send).toHaveBeenCalledOnce();
    await expect(getRow()).resolves.toMatchObject({
      status: "confirmed",
      revocationRequestedAt: expect.any(String),
    });
    chain.finalize();
    chain.readContract.mockResolvedValue(0n);
    await reconcileRegistry();
    await expect(getRow()).resolves.toMatchObject({ status: "confirmed" });
    await db
      .update(blockchainAttestations)
      .set({ status: "revoked" })
      .where(eq(blockchainAttestations.id, attestationId))
      .run();
    await reconcileMirror();
    await expect(getRow()).resolves.toMatchObject({ status: "revoked" });
    mirror.finalize();
    mirror.readContract.mockResolvedValue(0n);
    observedGeneration = 0n;
    await reconcileMirror();
    await reconcileRegistry();
    await expect(getRow()).resolves.toBeUndefined();
  });

  it("keeps a retired registry in the scan set until its finalized revocation is ingested", async () => {
    await seedConfirmedAttestation();
    const rpc = registrarHarness(11_155_111);
    rpc.readContract.mockResolvedValue(0n);
    await reconcileRegistryAccount(
      rpc.client,
      { number: 10n, hash },
      {
        networkId: "confidential_sepolia",
        registryAddress: registry,
        walletAddress: wallet,
      }
    );
    await expect(
      listActiveIssuanceRegistries("confidential_sepolia", 11_155_111)
    ).resolves.toEqual([{ registryAddress: registry }]);
    await expect(
      db.select().from(blockchainAttestations).all()
    ).resolves.toMatchObject([{ status: "confirmed" }]);
  });

  it.each(["source-floor", "source-version", "empty-source-floor"] as const)(
    "rechecks %s in the mirror reservation transaction after estimation",
    async (change) => {
      const { attestationId } = await seedConfirmedAttestation(true);
      const rpc = registrarHarness(84_532);
      const empty = change === "empty-source-floor";
      rpc.readContract.mockResolvedValue(empty ? 7n : 0n);
      await observeFinalizedHead(11_155_111, 10n);
      const estimate = rpc.client.prepareTransactionRequest;
      rpc.client.prepareTransactionRequest = async (...args) => {
        if (change === "source-version") {
          await db
            .update(blockchainAttestations)
            .set({ version: 1 })
            .where(eq(blockchainAttestations.id, attestationId))
            .run();
        } else {
          await observeFinalizedHead(11_155_111, 11n);
        }
        return estimate(...args);
      };
      await expect(
        reconcileMirrorAccount(
          rpc.client,
          registry,
          { number: 15n, hash },
          wallet,
          empty
            ? []
            : [
                {
                  id: attestationId,
                  version: 0,
                },
              ],
          [sourceHead]
        )
      ).rejects.toThrow();
      expect(rpc.signed).toHaveLength(0);
      expect(rpc.send).not.toHaveBeenCalled();
    }
  );

  it.each([
    "transport",
    "lagging finalized head",
    "fee cap",
    "SQLITE_BUSY",
    "SQLITE_CONSTRAINT_UNIQUE",
    "another call's settlement",
    "finalized height race",
    "signer",
    "unfinalized supply cap",
    "message-only revert",
  ] as const)("keeps an unsigned mint queued after %s", async (failure) => {
    const rpc = registrarHarness(11_155_111);
    const mint = await queueTestMint();
    const submit = () =>
      submitRegistrarCall(rpc.client, wallet, 10n, {
        to: registry,
        data: "0x",
        mintReservationId: mint.id,
      });
    const prepare = vi.mocked(rpc.client.prepareTransactionRequest);
    const original = prepare.getMockImplementation();
    if (failure === "lagging finalized head") {
      await observeFinalizedHead(11_155_111, 11n);
    } else if (failure === "fee cap") {
      prepare.mockImplementationOnce(
        async (request) =>
          ({
            ...(await original?.(request)),
            maxFeePerGas: 100_000_000_001n,
          }) as Awaited<
            ReturnType<RegistrarClient["prepareTransactionRequest"]>
          >
      );
    } else if (
      failure === "SQLITE_BUSY" ||
      failure === "SQLITE_CONSTRAINT_UNIQUE"
    ) {
      vi.spyOn(db, "transaction").mockRejectedValueOnce(
        Object.assign(new Error(failure), { code: failure })
      );
    } else if (failure === "another call's settlement") {
      await submitRegistrarCall(rpc.client, wallet, 10n, {
        to: registry,
        data: "0x01",
      });
      rpc.finalize();
      vi.mocked(rpc.client.getTransactionReceipt).mockRejectedValueOnce(
        new Error("could not settle a different call", {
          cause: {
            data: encodeErrorResult({
              abi: compliantErc20Abi,
              errorName: "InvalidMintId",
            }),
          },
        })
      );
    } else if (failure === "finalized height race") {
      prepare.mockImplementationOnce(async (request) => {
        await observeFinalizedHead(11_155_111, 11n);
        return (await original?.(request)) as Awaited<
          ReturnType<RegistrarClient["prepareTransactionRequest"]>
        >;
      });
    } else if (failure === "signer") {
      vi.mocked(rpc.client.account.signTransaction).mockRejectedValueOnce(
        new Error("signer unavailable")
      );
    } else if (failure === "unfinalized supply cap") {
      prepare.mockRejectedValueOnce(
        new InternalRpcError(
          new RpcRequestError({
            body: { method: "eth_estimateGas" },
            error: {
              code: -32_603,
              data: "0xe5cfe957",
              message: "execution reverted",
            },
            url: "http://127.0.0.1",
          })
        )
      );
    } else {
      prepare.mockRejectedValueOnce(
        new Error(failure === "transport" ? "HTTP 503" : "InvalidMintId")
      );
    }
    const recoveryFailed = failure === "another call's settlement";
    if (recoveryFailed) {
      await expect(submit()).resolves.toBeNull();
      expect(await db.select().from(registrarTransactions).get()).toMatchObject(
        {
          settledAt: null,
          recoveryRetryAfter: expect.any(Number),
        }
      );
    } else {
      await expect(submit()).rejects.toThrow();
    }
    expect(
      await db.select().from(registrarMintReservations).get()
    ).toMatchObject({
      status: "pending",
      failureReason: null,
      retryAfter: recoveryFailed ? null : expect.any(Number),
    });
    if (failure === "transport") {
      const prepared = prepare.mock.calls.length;
      await submit();
      expect(prepare).toHaveBeenCalledTimes(prepared);
    }
  });

  it("fails an unsigned mint on a decoded permanent token error", async () => {
    const rpc = registrarHarness(11_155_111);
    const mint = await queueTestMint();
    vi.mocked(rpc.client.prepareTransactionRequest).mockRejectedValueOnce(
      new Error("An internal error was received.", {
        cause: {
          data: encodeErrorResult({
            abi: compliantErc20Abi,
            errorName: "InvalidMintRecipient",
          }),
        },
      })
    );
    await expect(
      submitRegistrarCall(rpc.client, wallet, 10n, {
        to: registry,
        data: "0x",
        mintReservationId: mint.id,
      })
    ).rejects.toThrow();
    expect(
      await db.select().from(registrarMintReservations).get()
    ).toMatchObject({
      status: "failed",
      failureReason: expect.stringContaining("InvalidMintRecipient"),
    });
    expect(rpc.signed).toHaveLength(0);
  });

  it("counts signed mint requests once and preserves the slot for a transient failure", async () => {
    const rpc = registrarHarness(11_155_111);
    const input = {
      userId: await createTestUser(),
      chainId: 11_155_111,
      networkId: "confidential_sepolia",
      walletAddress: wallet,
      tokenAddress: registry,
      amount: "10",
    };
    const previous = await db
      .insert(registrarMintReservations)
      .values([
        { ...input, status: "succeeded" },
        { ...input, status: "succeeded" },
      ])
      .returning();
    for (const [nonce, row] of [
      previous[0],
      previous[0],
      previous[1],
    ].entries()) {
      await db.insert(registrarTransactions).values({
        chainId: input.chainId,
        registrar: registrar.address.toLowerCase(),
        walletAddress: wallet,
        nonce,
        mintReservationId: row?.id,
        variants: [],
        settledAt: new Date().toISOString(),
      });
    }
    rpc.setNonces(3, 3);
    const mint = await createMintReservation(input);
    if (!mint) {
      throw new Error("Multiple attempts consumed more than one mint slot");
    }
    vi.mocked(rpc.client.prepareTransactionRequest).mockRejectedValueOnce(
      new Error("HTTP 503")
    );
    await expect(
      submitRegistrarCall(rpc.client, wallet, 10n, {
        to: registry,
        data: "0x",
        mintReservationId: mint.id,
      })
    ).rejects.toThrow();
    expect((await createMintReservation(input))?.id).toBe(mint.id);
    await db
      .update(registrarMintReservations)
      .set({ retryAfter: 0 })
      .where(eq(registrarMintReservations.id, mint.id));
    await submitRegistrarCall(rpc.client, wallet, 11n, {
      to: registry,
      data: "0x",
      mintReservationId: mint.id,
    });
    expect(await db.select().from(registrarTransactions).all()).toHaveLength(4);
    await db
      .update(registrarMintReservations)
      .set({ status: "succeeded" })
      .where(eq(registrarMintReservations.id, mint.id));
    expect(await createMintReservation(input)).toBeNull();
  });

  it("ignores an external pending nonce and owns that nonce even if the external send drops", async () => {
    const rpc = registrarHarness(11_155_111);
    rpc.setNonces(8, 9);
    const call = { to: registry, data: "0x01" as const };
    await submitRegistrarCall(rpc.client, wallet, 10n, call);
    expect(rpc.client.prepareTransactionRequest).toHaveBeenCalledWith(
      expect.objectContaining({ nonce: 8 })
    );
    expect(rpc.signed.map(({ nonce }) => nonce)).toEqual([8]);
    rpc.forgetPending();
    await submitRegistrarCall(rpc.client, wallet, 11n, call);
    expect(rpc.send).toHaveBeenCalledTimes(2);
  });

  it("stops a registrar at an unowned gap and resumes after the missing external nonce finalizes", async () => {
    const rpc = registrarHarness(11_155_111);
    const other = "0x0000000000000000000000000000000000000005";
    const call = { to: registry, data: "0x01" as const };
    rpc.setNonces(9, 9);
    await submitRegistrarCall(rpc.client, wallet, 10n, call);
    rpc.setNonces(8, 10);
    const alert = vi.spyOn(logger, "error").mockImplementation(() => undefined);
    try {
      await submitRegistrarCall(rpc.client, other, 11n, call);
      expect(rpc.signed.map(({ nonce }) => nonce)).toEqual([9]);
      expect(alert).toHaveBeenCalledWith(
        expect.objectContaining({ finalizedNonce: 8 }),
        expect.stringContaining("unowned nonce gap")
      );
      rpc.setNonces(9, 10);
      await submitRegistrarCall(rpc.client, other, 12n, call);
      expect(rpc.signed.map(({ nonce }) => nonce)).toEqual([9, 10]);
    } finally {
      alert.mockRestore();
    }
  });

  it("rebroadcasts the lowest-fee signed variant with backoff when all variants were rejected", async () => {
    const rpc = registrarHarness(11_155_111);
    const call = { to: registry, data: "0x01" as const };
    vi.mocked(rpc.client.prepareTransactionRequest).mockResolvedValueOnce({
      ...call,
      nonce: 0,
      gas: 50_000n,
      maxFeePerGas: 80_000_000_000n,
      maxPriorityFeePerGas: 1n,
    } as Awaited<ReturnType<RegistrarClient["prepareTransactionRequest"]>>);
    const rejected = new Error("replacement transaction underpriced");
    rpc.send
      .mockRejectedValueOnce(rejected)
      .mockRejectedValueOnce(rejected)
      .mockRejectedValueOnce(rejected);
    await submitRegistrarCall(rpc.client, wallet, 10n, call);
    await submitRegistrarCall(rpc.client, wallet, 22n, call);
    const [original, bump] = rpc.send.mock.calls;
    expect(bump).not.toEqual(original);
    await submitRegistrarCall(rpc.client, wallet, 34n, call);
    expect(rpc.send.mock.calls.at(-1)).toEqual(original);
    await submitRegistrarCall(rpc.client, wallet, 35n, call);
    expect(rpc.send).toHaveBeenCalledTimes(3);
    await submitRegistrarCall(rpc.client, wallet, 46n, call);
    expect(rpc.send).toHaveBeenCalledTimes(4);
    expect(rpc.send.mock.calls.at(-1)).toEqual(original);
  });

  it("bumps the fee under the same reservation after the pending nonce stalls", async () => {
    const rpc = registrarHarness(11_155_111);
    const compare = () =>
      Promise.resolve({ to: registry, data: "0x01" as const });
    await reconcileRegistrarAccount(rpc.client, wallet, 10n, compare);
    await reconcileRegistrarAccount(rpc.client, wallet, 40n, compare);
    expect(rpc.signed).toMatchObject([
      { nonce: 0, data: "0x01", maxFeePerGas: 2n },
      { nonce: 0, data: "0x01", maxFeePerGas: 3n },
    ]);
    expect(await db.select().from(registrarTransactions).all()).toMatchObject([
      { nonce: 0 },
    ]);
  });

  it("rebroadcasts a saved replacement when only the original transaction reached the mempool", async () => {
    const rpc = registrarHarness(11_155_111);
    const call = () => Promise.resolve({ to: registry, data: "0x01" as const });
    await reconcileRegistrarAccount(rpc.client, wallet, 10n, call);
    rpc.send.mockRejectedValueOnce(
      new Error("replacement broadcast interrupted")
    );
    await expect(
      reconcileRegistrarAccount(rpc.client, wallet, 22n, call)
    ).resolves.toBeNull();
    await reconcileRegistrarAccount(rpc.client, wallet, 23n, call);
    expect(rpc.send).toHaveBeenCalledTimes(2);
    await db.update(registrarTransactions).set({ recoveryRetryAfter: 0 }).run();
    await reconcileRegistrarAccount(rpc.client, wallet, 23n, call);
    expect(rpc.send).toHaveBeenCalledTimes(3);
    expect(rpc.send.mock.calls[2]).toEqual(rpc.send.mock.calls[1]);
    expect(rpc.signed).toHaveLength(2);
  });

  it("refuses a replacement when the fee cap cannot meet its minimum increase", async () => {
    const rpc = registrarHarness(11_155_111);
    const call = () => Promise.resolve({ to: registry, data: "0x01" as const });
    vi.mocked(rpc.client.prepareTransactionRequest).mockResolvedValueOnce({
      nonce: 0,
      gas: 50_000n,
      maxFeePerGas: 99_000_000_000n,
      maxPriorityFeePerGas: 1n,
    } as Awaited<ReturnType<RegistrarClient["prepareTransactionRequest"]>>);
    await reconcileRegistrarAccount(rpc.client, wallet, 10n, call);
    await reconcileRegistrarAccount(rpc.client, wallet, 22n, call);
    expect(rpc.signed).toHaveLength(1);
  });

  it("recovers a dropped reservation and stops raising fees at the cap", async () => {
    const rpc = registrarHarness(11_155_111);
    const error = vi.spyOn(logger, "error");
    vi.mocked(rpc.client.prepareTransactionRequest).mockResolvedValueOnce({
      nonce: 0,
      gas: 50_000n,
      maxFeePerGas: 80_000_000_000n,
      maxPriorityFeePerGas: 1n,
    } as Awaited<ReturnType<RegistrarClient["prepareTransactionRequest"]>>);
    rpc.send.mockRejectedValueOnce(new Error("dropped before broadcast"));
    const call = () => Promise.resolve({ to: registry, data: "0x01" as const });
    await expect(
      reconcileRegistrarAccount(rpc.client, wallet, 10n, call)
    ).rejects.toThrow("dropped before broadcast");
    await reconcileRegistrarAccount(rpc.client, wallet, 11n, call);
    expect(rpc.send.mock.calls[0]).toEqual(rpc.send.mock.calls[1]);
    await reconcileRegistrarAccount(rpc.client, wallet, 22n, call);
    await reconcileRegistrarAccount(rpc.client, wallet, 34n, call);
    expect(rpc.signed.map(({ maxFeePerGas }) => maxFeePerGas)).toEqual([
      80_000_000_000n,
      100_000_000_000n,
    ]);
    expect(error).toHaveBeenCalledWith(
      expect.objectContaining({
        chainId: 11_155_111,
        walletAddress: wallet,
        nonce: 0,
      }),
      "Registrar reservation reached its fee cap"
    );
  });

  it("retains a rejected variant and can rebroadcast the accepted original", async () => {
    const rpc = registrarHarness(11_155_111);
    const call = () => Promise.resolve({ to: registry, data: "0x01" as const });
    await reconcileRegistrarAccount(rpc.client, wallet, 10n, call);
    rpc.send.mockRejectedValueOnce(
      new Error("replacement transaction underpriced")
    );
    await reconcileRegistrarAccount(rpc.client, wallet, 22n, call);
    rpc.forgetPending();
    await reconcileRegistrarAccount(rpc.client, wallet, 23n, call);
    expect(rpc.send.mock.calls.at(-1)).toEqual(rpc.send.mock.calls[0]);
    expect(await db.select().from(registrarTransactions).all()).toMatchObject([
      { variants: [{ status: "accepted" }, { status: "rejected" }] },
    ]);
  });

  it("settles a linked Base reservation whose nonce was consumed by an operator cancellation", async () => {
    const { attestationId } = await seedConfirmedAttestation(true);
    const rpc = registrarHarness(84_532);
    await submitRegistrarCall(rpc.client, wallet, 10n, {
      to: registry,
      data: encodeFunctionData({
        abi: identityRegistryMirrorAbi,
        functionName: "recordCompliance",
        args: [wallet, 1],
      }),
      mirrorIssuanceId: attestationId,
    });
    vi.mocked(rpc.client.getTransactionCount).mockResolvedValue(1);
    vi.mocked(rpc.client.getTransactionReceipt).mockImplementation(
      ({ hash: txHash }) =>
        Promise.reject(new TransactionReceiptNotFoundError({ hash: txHash }))
    );

    await reconcileMirrorAccount(
      rpc.client,
      registry,
      { number: 12n, hash },
      wallet,
      [],
      []
    );
    expect(await db.select().from(registrarTransactions).get()).toMatchObject({
      settledAt: expect.any(String),
      settlementOutcome: "externally_consumed",
    });
    expect(rpc.readContract).not.toHaveBeenCalled();
    expect(
      (await db.select().from(blockchainAttestations).get())?.mirrorGeneration
    ).toBeNull();

    rpc.readContract.mockResolvedValue(0n);
    await reconcileMirrorAccount(
      rpc.client,
      registry,
      { number: 12n, hash },
      wallet,
      [{ id: attestationId, version: 0 }],
      [sourceHead]
    );
    expect(rpc.signed.map(({ nonce }) => nonce)).toEqual([0, 1]);
  });

  it("releases an unprocessed retry when finalized supply cannot cover it", async () => {
    const rpc = registrarHarness(11_155_111);
    const input = {
      userId: await createTestUser(),
      walletAddress: wallet,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      tokenAddress: registry,
      amount: "2",
    };
    const mint = await createMintReservation(input);
    if (!mint) {
      throw new Error("Missing test mint reservation");
    }
    const call = {
      to: registry,
      data: "0x01" as const,
      mintReservationId: mint.id,
    };
    await submitRegistrarCall(rpc.client, wallet, 10n, call);
    vi.mocked(rpc.client.getTransactionCount).mockResolvedValue(1);
    vi.mocked(rpc.client.getTransactionReceipt).mockImplementation(
      ({ hash: txHash }) =>
        Promise.reject(new TransactionReceiptNotFoundError({ hash: txHash }))
    );
    await submitRegistrarCall(rpc.client, wallet, 11n, call);
    vi.mocked(rpc.client.prepareTransactionRequest).mockRejectedValue(
      new Error("execution reverted: TotalSupplyOverflow")
    );
    await expect(
      submitRegistrarCall(rpc.client, wallet, 12n, call)
    ).rejects.toThrow("TotalSupplyOverflow");
    expect((await createMintReservation({ ...input, amount: "1" }))?.id).toBe(
      mint.id
    );
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "totalSupply" ? maxUint64 - 1n : zeroHash
    );
    await db
      .update(registrarMintReservations)
      .set({ retryAfter: 0 })
      .where(eq(registrarMintReservations.id, mint.id));
    await submitRegistrarCall(rpc.client, wallet, 13n, call);
    expect(await db.select().from(registrarTransactions).get()).toMatchObject({
      settledAt: expect.any(String),
      settlementOutcome: "externally_consumed",
    });
    expect(
      await db.select().from(registrarMintReservations).get()
    ).toMatchObject({
      id: mint.id,
      status: "failed",
      failureReason: "Mint exceeds the finalized token supply cap.",
    });
    const retry = await createMintReservation({ ...input, amount: "1" });
    expect(retry?.id).not.toBe(mint.id);
    expect(retry?.amount).toBe("1");
    expect(rpc.signed).toHaveLength(1);
  });

  it.each([
    {
      processed: true,
      outcome: "succeeded",
      receipt: null,
      scenario: "an unrecorded fee replacement mints",
    },
    {
      processed: false,
      outcome: "pending",
      receipt: null,
      scenario: "the recorded receipt is missing",
    },
    {
      processed: true,
      outcome: "succeeded",
      receipt: "reverted",
      scenario: "a retry of an already processed mint reverts",
    },
  ] as const)(
    "reconciles by mint ID when $scenario",
    async ({ processed, outcome, receipt }) => {
      const rpc = registrarHarness(11_155_111);
      const request = {
        userId: await createTestUser(),
        walletAddress: wallet,
        networkId: "confidential_sepolia",
        chainId: 11_155_111,
        tokenAddress: registry,
        amount: "1",
      };
      const mint = await createMintReservation(request);
      if (!mint) {
        throw new Error("Missing test mint reservation");
      }
      const mintId = keccak256(stringToHex(mint.id));
      const call = {
        to: registry,
        data: encodeFunctionData({
          abi: compliantErc20Abi,
          functionName: "mint",
          args: [mintId, wallet, 1n],
        }),
        mintReservationId: mint.id,
      };
      await submitRegistrarCall(rpc.client, wallet, 10n, call);
      vi.mocked(rpc.client.getTransactionCount).mockResolvedValue(1);
      vi.mocked(rpc.client.getTransactionReceipt).mockImplementation(
        ({ hash: txHash }) =>
          receipt
            ? Promise.resolve({
                status: receipt,
                transactionHash: txHash,
                blockNumber: 12n,
                blockHash: hash,
              } as Awaited<
                ReturnType<RegistrarClient["getTransactionReceipt"]>
              >)
            : Promise.reject(
                new TransactionReceiptNotFoundError({ hash: txHash })
              )
      );
      const commitment = processed
        ? keccak256(
            encodeAbiParameters(
              [{ type: "address" }, { type: "uint256" }],
              [wallet, 1n]
            )
          )
        : zeroHash;
      rpc.readContract.mockImplementation(({ functionName }) =>
        functionName === "processedMints" ? commitment : 0n
      );
      await submitRegistrarCall(rpc.client, wallet, 12n, call);
      expect(await db.select().from(registrarTransactions).get()).toMatchObject(
        {
          settledAt: expect.any(String),
          settlementOutcome: receipt ?? "externally_consumed",
        }
      );
      expect(
        await db.select().from(registrarMintReservations).get()
      ).toMatchObject({
        id: mint.id,
        status: outcome,
        minedHash: null,
        failureReason: null,
      });
      expect(rpc.readContract).toHaveBeenLastCalledWith({
        address: registry,
        abi: compliantErc20Abi,
        functionName: "processedMints",
        args: [mintId],
        blockNumber: 12n,
      });
      if (!processed) {
        expect((await createMintReservation(request))?.id).toBe(mint.id);
      }
      await submitRegistrarCall(rpc.client, wallet, 13n, call);
      expect(rpc.signed.map(({ nonce }) => nonce)).toEqual(
        processed ? [0] : [0, 1]
      );
      expect(rpc.signed.every(({ data }) => data === call.data)).toBe(true);
    }
  );

  it("fails and alerts when a finalized mint ID has a different payload", async () => {
    const rpc = registrarHarness(11_155_111);
    const mint = await createMintReservation({
      userId: await createTestUser(),
      walletAddress: wallet,
      networkId: "confidential_sepolia",
      chainId: 11_155_111,
      tokenAddress: registry,
      amount: "1",
    });
    if (!mint) {
      throw new Error("Missing test mint reservation");
    }
    const call = {
      to: registry,
      data: "0x01" as const,
      mintReservationId: mint.id,
    };
    await submitRegistrarCall(rpc.client, wallet, 10n, call);
    rpc.finalize();
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "processedMints" ? hash : 0n
    );
    const alert = vi.spyOn(logger, "error").mockImplementation(() => undefined);
    try {
      await submitRegistrarCall(rpc.client, wallet, 12n, call);
      const current = await db.select().from(registrarMintReservations).get();
      expect(current).toMatchObject({
        status: "failed",
        minedHash: null,
        failureReason:
          "The finalized mint payload does not match the reservation.",
      });
      expect(alert).toHaveBeenCalledWith(
        expect.objectContaining({ mintReservationId: mint.id }),
        "Mint payload commitment mismatch"
      );
      await submitRegistrarCall(rpc.client, wallet, 13n, call);
      expect(rpc.signed).toHaveLength(1);
    } finally {
      alert.mockRestore();
    }
  });

  it.each(["success", "reverted"] as const)(
    "reconciles an original %s receipt after a fee bump",
    async (status) => {
      const rpc = registrarHarness(11_155_111);
      const userId = await createTestUser();
      const mint = await db
        .insert(registrarMintReservations)
        .values({
          userId,
          walletAddress: wallet,
          networkId: "confidential_sepolia",
          chainId: 11_155_111,
          tokenAddress: registry,
          amount: "1",
        })
        .returning()
        .get();
      const call = {
        to: registry,
        data: "0x01" as const,
        mintReservationId: mint.id,
      };
      await submitRegistrarCall(rpc.client, wallet, 10n, call);
      await submitRegistrarCall(rpc.client, wallet, 22n, call);
      const original = keccak256(
        rpc.send.mock.calls[0]?.[0].serializedTransaction
      );
      vi.mocked(rpc.client.getTransactionReceipt).mockImplementation(
        ({ hash: transactionHash }) =>
          transactionHash === original
            ? Promise.resolve({
                status,
                transactionHash: original,
                blockNumber: 23n,
                blockHash: hash,
              } as Awaited<
                ReturnType<RegistrarClient["getTransactionReceipt"]>
              >)
            : Promise.reject(
                new TransactionReceiptNotFoundError({ hash: transactionHash })
              )
      );
      rpc.finalize();
      const commitment = keccak256(
        encodeAbiParameters(
          [{ type: "address" }, { type: "uint256" }],
          [wallet, 1n]
        )
      );
      const observed = status === "success" ? commitment : zeroHash;
      rpc.readContract.mockImplementation(({ functionName }) =>
        functionName === "processedMints" ? observed : 0n
      );
      await submitRegistrarCall(rpc.client, wallet, 23n, call);
      await expect(
        db
          .select()
          .from(registrarMintReservations)
          .where(eq(registrarMintReservations.id, mint.id))
          .get()
      ).resolves.toMatchObject({
        status: status === "success" ? "succeeded" : "pending",
        minedHash: status === "success" ? original : null,
      });
      expect(rpc.signed).toHaveLength(2);
    }
  );

  it("reserves mint and registry writes in the same signer nonce sequence", async () => {
    const rpc = registrarHarness(11_155_111);
    const recipient = "0x0000000000000000000000000000000000000005";
    const mint = { to: registry, data: "0x01" as const };
    const revoke = { to: registry, data: "0x02" as const };
    await submitRegistrarCall(rpc.client, recipient, 10n, mint);
    await reconcileRegistrarAccount(rpc.client, recipient, 10n, () =>
      Promise.resolve(revoke)
    );
    await reconcileRegistrarAccount(rpc.client, wallet, 10n, () =>
      Promise.resolve(revoke)
    );
    expect(rpc.signed).toMatchObject([
      { nonce: 0, data: mint.data },
      { nonce: 1, data: revoke.data },
    ]);
  });

  it("derives the mirror compliance level from current verification checks", async () => {
    const { userId, verificationId } = await seedConfirmedAttestation();

    expect(await getCurrentMirrorComplianceLevel(userId)).toBeNull();

    await db
      .insert(verificationChecks)
      .values(
        [
          "document",
          "age",
          "liveness",
          "face_match",
          "nationality",
          "identity_binding",
          "sybil_resistant",
        ].map((checkType, index) => ({
          id: crypto.randomUUID(),
          userId,
          verificationId,
          checkType,
          passed: index < 4,
          source: "test",
        }))
      )
      .run();

    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(2);

    await recordValidityTransition({
      userId,
      verificationId,
      eventKind: "stale",
      source: "system",
      occurredAt: "2026-04-22T13:00:00Z",
      reason: "verification_freshness_expired",
      bundleSnapshot: {
        effectiveVerificationId: verificationId,
        freshnessCheckedAt: "2026-04-22T13:00:00Z",
        verificationExpiresAt: "2026-04-22T12:30:00Z",
        validityStatus: "stale",
        revokedAt: null,
        revokedBy: null,
        revokedReason: null,
      },
    });

    expect(await getCurrentMirrorComplianceLevel(userId)).toBeNull();
  });
});
