import type { RegistrarClient } from "../registrar-transaction";

import { identityRegistryMirrorAbi } from "@zentity/contracts";
import { ContractFunctionRevertedError, decodeFunctionData } from "viem";
import { describe, expect, it, vi } from "vitest";

import { compareMirrorState } from "../mirror-writer";

const REGISTRY = "0x0000000000000000000000000000000000000001";
const WALLET = "0x0000000000000000000000000000000000000003";
const BLOCK = `0x${"a".repeat(64)}` as const;

describe("Base mirror desired state", () => {
  it("uses the finalized block and guards revocation by the observed generation", async () => {
    const readContract = vi.fn().mockResolvedValue(7n);
    const client = { readContract } as unknown as RegistrarClient;
    const call = await compareMirrorState(
      client,
      REGISTRY,
      WALLET,
      BLOCK,
      null
    );
    expect(readContract).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        blockHash: BLOCK,
        requireCanonical: true,
        functionName: "currentComplianceGeneration",
      })
    );
    expect(call?.to).toBe(REGISTRY);
    expect(
      call &&
        decodeFunctionData({ abi: identityRegistryMirrorAbi, data: call.data })
    ).toEqual({
      functionName: "revokeAttestationForGeneration",
      args: [WALLET, 7n],
    });
  });

  it("compares the old contract revision with its available view", async () => {
    const readContract = vi
      .fn()
      .mockRejectedValueOnce(
        new ContractFunctionRevertedError({
          abi: identityRegistryMirrorAbi,
          functionName: "currentComplianceGeneration",
          data: "0x",
        })
      )
      .mockResolvedValueOnce(true);
    const client = { readContract } as unknown as RegistrarClient;
    const call = await compareMirrorState(
      client,
      REGISTRY,
      WALLET,
      BLOCK,
      null
    );
    expect(
      call &&
        decodeFunctionData({ abi: identityRegistryMirrorAbi, data: call.data })
    ).toEqual({ functionName: "revokeAttestation", args: [WALLET] });
  });

  it("leaves a failed contract read retryable", async () => {
    const client = {
      readContract: vi.fn().mockRejectedValue(new Error("RPC unavailable")),
    } as unknown as RegistrarClient;
    await expect(
      compareMirrorState(client, REGISTRY, WALLET, BLOCK, null)
    ).rejects.toThrow("RPC unavailable");
  });
});
