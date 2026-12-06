import { identityRegistryMirrorAbi } from "@zentity/contracts";
import { ContractFunctionRevertedError, zeroHash } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { logger } from "@/lib/logging/logger";

import { writeMirrorRevocation } from "../mirror-writer";

const { client, getRevokedMirrorSource } = vi.hoisted(() => ({
  client: {
    readContract: vi.fn(),
    writeContract: vi.fn(),
    waitForTransactionReceipt: vi.fn(),
  },
  getRevokedMirrorSource: vi.fn(),
}));

vi.mock(import("viem"), async (importOriginal) => ({
  ...(await importOriginal()),
  createWalletClient: vi.fn().mockReturnValue({ extend: () => client }),
}));

vi.mock(import("@/lib/db/queries/attestation"), async (importOriginal) => ({
  ...(await importOriginal()),
  getRevokedMirrorSource,
}));

vi.mock(
  import("@/lib/blockchain/attestation/providers"),
  async (importOriginal) => ({
    ...(await importOriginal()),
    canCreateProvider: vi.fn().mockReturnValue(true),
    createProvider: vi.fn().mockReturnValue({
      getAttestationStatus: vi.fn().mockResolvedValue({ isAttested: false }),
    }),
  })
);

const MIRROR = "0x0000000000000000000000000000000000000001";
const REGISTRY = "0x0000000000000000000000000000000000000002";
const WALLET = "0x0000000000000000000000000000000000000003";

vi.mock(import("@/lib/blockchain/networks"), async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    getBaseSepoliaMirrorConfig: vi.fn(() => ({
      id: "base_sepolia" as const,
      enabled: true,
      type: "mirror" as const,
      chainId: 84_532,
      name: "Base Sepolia",
      explorer: "http://localhost",
      rpcUrl: "http://localhost:8545",
      contracts: { identityRegistryMirror: MIRROR },
      registrarPrivateKey: generatePrivateKey(),
    })),
    getNetworkById: (id) => {
      const network = actual.getNetworkById(id);
      return (
        network && { ...network, contracts: { identityRegistry: REGISTRY } }
      );
    },
  };
});

describe("Base mirror revocation", () => {
  beforeEach(() => {
    getRevokedMirrorSource.mockResolvedValue({
      id: "revoked-source",
      walletAddress: WALLET,
      chainId: 11_155_111,
      networkId: "confidential_sepolia",
      registryAddress: REGISTRY,
    });
    client.readContract.mockReset();
    client.writeContract.mockResolvedValue(zeroHash);
    client.waitForTransactionReceipt.mockResolvedValue({ status: "success" });
  });

  it("submits a guarded revoke with the observed generation", async () => {
    client.readContract.mockImplementation(({ functionName }) => {
      expect(functionName).toBe("currentComplianceGeneration");
      return Promise.resolve(21n);
    });
    await expect(
      writeMirrorRevocation("revoked-source")
    ).resolves.toMatchObject({ status: "submitted" });
    expect(client.writeContract).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        functionName: "revokeAttestationForGeneration",
        args: [WALLET, 21n],
      })
    );
  });

  it("logs the replacement race on the legacy mirror fallback", async () => {
    const warn = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    client.readContract.mockImplementation(({ functionName }) =>
      functionName === "currentComplianceGeneration"
        ? Promise.reject(
            new ContractFunctionRevertedError({
              abi: identityRegistryMirrorAbi,
              functionName,
              data: "0x",
            })
          )
        : Promise.resolve(21n)
    );
    await expect(
      writeMirrorRevocation("revoked-source")
    ).resolves.toMatchObject({ status: "submitted" });
    expect(client.writeContract).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        functionName: "revokeAttestation",
        args: [WALLET],
      })
    );
    expect(warn).toHaveBeenCalledWith(
      expect.objectContaining({ mirrorAttestationId: "21" }),
      expect.stringContaining("can revoke a replacement")
    );
  });

  it("leaves a failed capability read retryable", async () => {
    client.readContract.mockRejectedValue(new Error("RPC unavailable"));
    await expect(writeMirrorRevocation("revoked-source")).rejects.toThrow(
      "RPC unavailable"
    );
    expect(client.writeContract).not.toHaveBeenCalled();
  });
});
