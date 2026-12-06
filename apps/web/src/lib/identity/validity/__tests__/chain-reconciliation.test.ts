import type { RegistrarClient } from "@/lib/blockchain/attestation/registrar-transaction";

import {
  identityRegistryAbi,
  identityRegistryMirrorAbi,
} from "@zentity/contracts";
import { eq } from "drizzle-orm";
import { decodeFunctionData } from "viem";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { db } from "@/lib/db/connection";
import { getCurrentMirrorComplianceLevel } from "@/lib/db/queries/attestation";
import {
  createVerification,
  reconcileIdentityBundle,
  revokeIdentity,
} from "@/lib/db/queries/identity";
import {
  blockchainAttestations,
  registrarTransactions,
} from "@/lib/db/schema/identity";
import { verificationChecks } from "@/lib/db/schema/privacy";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";

import {
  reconcileMirrorAccount,
  reconcileRegistryAccount,
} from "../chain-reconciliation";
import { recordValidityTransition } from "../transition";

const registry = "0x0000000000000000000000000000000000000001";
const wallet = "0x0000000000000000000000000000000000000003";
const registrar = "0x0000000000000000000000000000000000000004";
const commitment = `0x${"a".repeat(64)}` as const;
const hash = `0x${"b".repeat(64)}` as const;

async function seedConfirmedAttestation() {
  const userId = await createTestUser();
  const verificationId = crypto.randomUUID();
  await createVerification({
    id: verificationId,
    userId,
    method: "ocr",
    status: "verified",
  });
  await reconcileIdentityBundle(userId);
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
      calldataDigest: hash,
    })
    .returning()
    .get();
  return { attestationId: issuance.id, userId, verificationId };
}

function registrarHarness(chainId: number) {
  let finalizedNonce = 0;
  let pendingNonce = 0;
  const signed: { nonce: number; data: `0x${string}` }[] = [];
  const readContract = vi.fn();
  const send = vi.fn().mockImplementation(() => {
    pendingNonce += 1;
    return Promise.resolve(hash);
  });
  const sign = vi
    .fn()
    .mockImplementation((request: (typeof signed)[number]) => {
      signed.push(request);
      return Promise.resolve(`0x${String(request.nonce).padStart(2, "0")}`);
    });
  const client = {
    account: { address: registrar, signTransaction: sign },
    chain: { id: chainId },
    readContract,
    simulateContract: vi.fn().mockResolvedValue({ result: true }),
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
    const { userId } = await seedConfirmedAttestation();
    const rpc = registrarHarness(84_532);
    let generation = 0n;
    let attested = false;
    rpc.readContract.mockImplementation(({ functionName }) => {
      if (functionName === "isAttested") {
        return attested;
      }
      return functionName === "currentLevel" ? 0 : generation;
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
    ).toEqual({ functionName: "recordCompliance", args: [wallet, 0] });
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
    await seedConfirmedAttestation();
    const rpc = registrarHarness(84_532);
    rpc.readContract.mockImplementation(({ functionName }) =>
      functionName === "isAttested" ? true : 0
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

  it("derives the mirror compliance level from current verification checks", async () => {
    const { userId, verificationId } = await seedConfirmedAttestation();

    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(0);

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

    expect(await getCurrentMirrorComplianceLevel(userId)).toBe(0);
  });
});
