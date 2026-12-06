import type { RegistrarClient } from "@/lib/blockchain/attestation/registrar-transaction";

import {
  identityRegistryAbi,
  identityRegistryMirrorAbi,
} from "@zentity/contracts";
import { eq } from "drizzle-orm";
import {
  ContractFunctionRevertedError,
  decodeFunctionData,
  keccak256,
  parseTransaction,
  TransactionNotFoundError,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  reconcileRegistrarAccount,
  submitRegistrarCall,
} from "@/lib/blockchain/attestation/registrar-transaction";
import { db } from "@/lib/db/connection";
import { getCurrentMirrorComplianceLevel } from "@/lib/db/queries/attestation";
import {
  createVerification,
  deleteIdentityData,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import {
  blockchainAttestations,
  registrarTransactions,
} from "@/lib/db/schema/identity";
import { verificationChecks } from "@/lib/db/schema/privacy";
import { logger } from "@/lib/logging/logger";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

import {
  reconcileMirrorAccount,
  reconcileRegistryAccount,
} from "../chain-reconciliation";
import { recordValidityTransition } from "../transition";

const registry = "0x0000000000000000000000000000000000000001" as const;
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
      permitDeadline: 1_800_000_000,
      calldataDigest: hash,
    })
    .returning()
    .get();
  return { attestationId: issuance.id, userId, verificationId };
}

function registrarHarness(chainId: number) {
  let finalizedNonce = 0;
  let pendingNonce = 0;
  const signed: { nonce: number; data: `0x${string}`; maxFeePerGas: bigint }[] =
    [];
  const readContract = vi.fn();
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
    finalize: () => {
      finalizedNonce = pendingNonce;
    },
  };
}

describe("registrar state reconciliation", () => {
  beforeEach(resetDatabase);

  it("waits for in-flight compliance before reconciling revocation from the resulting mirror state", async () => {
    const { userId } = await seedConfirmedAttestation(true);
    const rpc = registrarHarness(84_532);
    let generation = 0n;
    let attested = false;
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
        wallet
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

    generation = 0n;
    attested = false;
    rpc.finalize();
    await pass();
    expect(rpc.send).toHaveBeenCalledTimes(2);
    expect(await db.select().from(registrarTransactions).all()).toEqual([]);
  });

  it("restores desired compliance if the mirror falls out of sync after a completed write", async () => {
    await seedConfirmedAttestation(true);
    const rpc = registrarHarness(84_532);
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "isAttested" ? true : 1
    );
    const pass = () =>
      reconcileMirrorAccount(
        rpc.client,
        registry,
        { number: 10n, hash },
        wallet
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
    ).resolves.toMatchObject({ status: "revocation_pending" });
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
    await seedConfirmedAttestation();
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
      wallet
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
      status: "revocation_pending",
      chainAttestationId: "7",
      registryAddress: registry,
      issuedVerificationId: null,
      issuedCommitment: null,
      calldataDigest: null,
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
    const mirror = registrarHarness(84_532);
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
        }
      );
    const reconcileMirror = () =>
      reconcileMirrorAccount(
        mirror.client,
        registry,
        { number: 10n, hash },
        wallet
      );
    await reconcileRegistry();
    await reconcileMirror();
    expect(chain.send).toHaveBeenCalledOnce();
    expect(mirror.send).toHaveBeenCalledOnce();
    await expect(getRow()).resolves.toMatchObject({
      status: "revocation_pending",
    });
    chain.finalize();
    chain.readContract.mockResolvedValue(0n);
    await reconcileRegistry();
    await reconcileMirror();
    await expect(getRow()).resolves.toMatchObject({ status: "revoked" });
    mirror.finalize();
    mirror.readContract.mockResolvedValue(0n);
    await reconcileMirror();
    await expect(getRow()).resolves.toBeUndefined();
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
    ).rejects.toThrow("replacement broadcast interrupted");
    await reconcileRegistrarAccount(rpc.client, wallet, 23n, call);
    expect(rpc.send).toHaveBeenCalledTimes(3);
    expect(rpc.send.mock.calls[2]).toEqual(rpc.send.mock.calls[1]);
    expect(rpc.signed).toHaveLength(2);
  });

  it("recovers a dropped reservation and stops raising fees at the cap", async () => {
    const rpc = registrarHarness(11_155_111);
    const error = vi.spyOn(logger, "error");
    vi.mocked(rpc.client.prepareTransactionRequest).mockResolvedValueOnce({
      nonce: 0,
      gas: 50_000n,
      maxFeePerGas: 90_000_000_000n,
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
      90_000_000_000n,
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
