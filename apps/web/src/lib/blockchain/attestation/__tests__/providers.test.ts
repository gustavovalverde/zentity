import { identityRegistryAbi } from "@zentity/contracts";
import {
  ContractFunctionRevertedError,
  type Log,
  pad,
  toEventSelector,
} from "viem";
import { generatePrivateKey } from "viem/accounts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { logger } from "@/lib/logging/logger";

import { AttestationEvidenceExpiryError } from "../permit-deadline";
import { AttestationProvider } from "../providers";

const { encrypt, getPublicBlock, readPublicContract } = vi.hoisted(() => ({
  encrypt: vi.fn(),
  getPublicBlock: vi.fn(),
  readPublicContract: vi.fn(),
}));
vi.mock("@/lib/blockchain/networks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/blockchain/networks")>()),
  createNetworkPublicClient: () => ({
    getBlock: getPublicBlock,
    readContract: readPublicContract,
  }),
}));
vi.mock("@zama-fhe/sdk", () => ({
  createConfig: vi.fn(),
  cleartext: vi.fn(),
  ZamaSDK: class {
    encrypt = encrypt;
    terminate() {
      return;
    }
  },
}));
vi.mock("@zama-fhe/sdk/node", () => ({ node: vi.fn() }));

const BLOCK_TIME = 1_800_000_000;
const MINUTE_MS = 60_000;
const WALLET = "0x0000000000000000000000000000000000000001";
const REGISTRY = "0x0000000000000000000000000000000000000002";
const COMMITMENT = `0x${"a".repeat(64)}` as const;
const BLOCK_HASH = `0x${"b".repeat(64)}` as const;

function setup() {
  const provider = new AttestationProvider({
    id: "confidential_sepolia",
    name: "Sepolia",
    chainId: 11_155_111,
    rpcUrl: "http://localhost:8545",
    registrarPrivateKey: generatePrivateKey(),
    type: "confidential",
    features: ["encrypted"],
    enabled: true,
    contracts: { identityRegistry: REGISTRY },
  });
  const wallet = provider.getWalletClient();
  vi.spyOn(provider, "getWalletClient").mockReturnValue(wallet);
  const readContract = vi.spyOn(wallet, "readContract").mockResolvedValue(0n);
  const getBlock = vi.spyOn(wallet, "getBlock").mockResolvedValue({
    timestamp: BigInt(BLOCK_TIME),
  } as Awaited<ReturnType<typeof wallet.getBlock>>);
  const signTypedData = vi.spyOn(wallet.account, "signTypedData");
  const clock = vi.spyOn(Date, "now").mockReturnValue(BLOCK_TIME * 1000);
  const signPermit = (expiry: number) =>
    provider.signPermit({
      userAddress: WALLET,
      policyVersion: 1,
      nonce: 7n,
      proofSetHash: COMMITMENT,
      identityData: { complianceLevel: 3, isBlacklisted: false },
      verificationExpiresAt: new Date(expiry).toISOString(),
    });
  return { clock, getBlock, provider, readContract, signPermit, signTypedData };
}

describe("AttestationProvider permit deadlines", () => {
  beforeEach(() => {
    encrypt.mockReset().mockResolvedValue({
      encryptedValues: [`0x${"1".repeat(64)}`, `0x${"2".repeat(64)}`],
      inputProof: "0x01",
    });
  });

  it("pins registry status and nonce to the same block and signs that nonce", async () => {
    const { provider, readContract, signTypedData } = setup();
    getPublicBlock.mockResolvedValue({
      hash: BLOCK_HASH,
      number: 42n,
      timestamp: BigInt(BLOCK_TIME),
    });
    const registryValues = {
      currentAttestationId: 0n,
      proofSetHashes: COMMITMENT,
      nonces: 7n,
      revisions: 3n,
      latestAttestationId: 31n,
    };
    readPublicContract.mockImplementation(
      ({ functionName }: { functionName: keyof typeof registryValues }) =>
        Promise.resolve(registryValues[functionName])
    );
    const status = await provider.getAttestationStatus(WALLET);
    expect(status).toMatchObject({
      isAttested: false,
      blockNumber: 42,
      nonce: 7n,
      revision: 3n,
      latestAttestationId: 31n,
    });
    expect(
      readPublicContract.mock.calls.map(([call]) => [
        call.functionName,
        call.blockHash,
        call.requireCanonical,
      ])
    ).toEqual([
      ["currentAttestationId", BLOCK_HASH, true],
      ["proofSetHashes", BLOCK_HASH, true],
      ["nonces", BLOCK_HASH, true],
      ["revisions", BLOCK_HASH, true],
      ["latestAttestationId", BLOCK_HASH, true],
    ]);

    await provider.signPermit({
      userAddress: WALLET,
      policyVersion: 1,
      nonce: status.nonce,
      proofSetHash: COMMITMENT,
      identityData: { complianceLevel: 3, isBlacklisted: false },
      verificationExpiresAt: new Date(
        BLOCK_TIME * 1000 + 10 * MINUTE_MS
      ).toISOString(),
    });
    expect(readContract).not.toHaveBeenCalled();
    expect(signTypedData).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        message: expect.objectContaining({ nonce: 7n }),
      })
    );
  });

  it("rejects a historical registry snapshot when the block stops being canonical", async () => {
    const { provider } = setup();
    getPublicBlock.mockResolvedValue({
      hash: BLOCK_HASH,
      number: 42n,
      timestamp: BigInt(BLOCK_TIME),
    });
    let canonical = true;
    readPublicContract.mockImplementation(
      ({ blockHash, functionName, requireCanonical }) => {
        if (blockHash === BLOCK_HASH && requireCanonical && !canonical) {
          return Promise.reject(new Error("Block is no longer canonical"));
        }
        if (functionName === "currentAttestationId") {
          canonical = false;
          return Promise.resolve(0n);
        }
        return Promise.resolve(
          functionName === "proofSetHashes" ? COMMITMENT : 8n
        );
      }
    );

    await expect(provider.getAttestationStatus(WALLET, 42n)).rejects.toThrow(
      "Block is no longer canonical"
    );
    expect(getPublicBlock).toHaveBeenCalledExactlyOnceWith({
      blockNumber: 42n,
    });
  });

  it.each([
    [10, 10 * 60],
    [90, 60 * 60],
  ])(
    "signs the earlier deadline when evidence expires in %s minutes",
    async (minutes, lifetimeSeconds) => {
      const { signPermit, signTypedData } = setup();
      const result = await signPermit(
        BLOCK_TIME * 1000 + minutes * MINUTE_MS + 999
      );
      expect(result.permit.deadline).toBe(BLOCK_TIME + lifetimeSeconds);
      expect(signTypedData).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          message: expect.objectContaining({
            deadline: BigInt(BLOCK_TIME + lifetimeSeconds),
          }),
        })
      );
    }
  );

  it("refuses to start encryption when evidence expires too soon", async () => {
    const { signPermit, signTypedData } = setup();
    await expect(
      signPermit(BLOCK_TIME * 1000 + MINUTE_MS)
    ).rejects.toBeInstanceOf(AttestationEvidenceExpiryError);
    expect(encrypt).not.toHaveBeenCalled();
    expect(signTypedData).not.toHaveBeenCalled();
  });

  it("rechecks the evidence window after encryption", async () => {
    const { clock, signPermit, signTypedData } = setup();
    encrypt.mockImplementationOnce(() => {
      clock.mockReturnValue(BLOCK_TIME * 1000 + 2 * MINUTE_MS);
      return Promise.resolve({
        encryptedValues: ["0x01", "0x02"],
        inputProof: "0x03",
      });
    });
    await expect(
      signPermit(BLOCK_TIME * 1000 + 6 * MINUTE_MS)
    ).rejects.toBeInstanceOf(AttestationEvidenceExpiryError);
    expect(signTypedData).not.toHaveBeenCalled();
  });

  it("uses the chain clock when it is ahead of the server", async () => {
    const { getBlock, signPermit, signTypedData } = setup();
    getBlock.mockResolvedValue({
      timestamp: BigInt(BLOCK_TIME + 6 * 60),
    } as Awaited<ReturnType<typeof getBlock>>);
    await expect(
      signPermit(BLOCK_TIME * 1000 + 10 * MINUTE_MS)
    ).rejects.toBeInstanceOf(AttestationEvidenceExpiryError);
    expect(signTypedData).not.toHaveBeenCalled();
  });
});

describe("AttestationProvider issuance receipts", () => {
  it("uses the receipt's log index to recover an ID replaced in the same block", async () => {
    const { provider, readContract } = setup();
    const wallet = provider.getWalletClient();
    const txHash = `0x${"b".repeat(64)}` as const;
    const blockHash = `0x${"c".repeat(64)}` as const;
    const receiptLog: Log<bigint, number, false> = {
      address: REGISTRY,
      blockHash,
      blockNumber: 54n,
      data: "0x",
      topics: [toEventSelector("IdentityAttested(address)"), pad(WALLET)],
      logIndex: 5,
      transactionHash: txHash,
      transactionIndex: 2,
      removed: false,
    };
    vi.spyOn(wallet, "getTransactionReceipt").mockResolvedValue({
      ...receiptLog,
      status: "success",
      from: WALLET,
      to: REGISTRY,
      contractAddress: null,
      cumulativeGasUsed: 200_000n,
      effectiveGasPrice: 1n,
      gasUsed: 100_000n,
      logs: [receiptLog, { ...receiptLog, address: WALLET, logIndex: 4 }],
      logsBloom: "0x",
      type: "eip1559",
    });
    const issuanceLog = {
      ...receiptLog,
      args: { user: WALLET },
      eventName: "IdentityAttested",
    };
    const getContractEvents = vi
      .spyOn(wallet, "getContractEvents")
      .mockResolvedValue([
        { ...issuanceLog, logIndex: 1, transactionHash: COMMITMENT },
        issuanceLog,
        { ...issuanceLog, logIndex: 9, transactionHash: COMMITMENT },
        { ...issuanceLog, logIndex: 13, transactionHash: COMMITMENT },
      ]);
    readContract.mockResolvedValue(9n);

    await expect(provider.checkTransaction(txHash)).resolves.toMatchObject({
      confirmed: true,
      blockNumber: 54,
      attestationId: 7n,
    });
    expect(readContract).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        address: REGISTRY,
        functionName: "latestAttestationId",
        blockHash,
        requireCanonical: true,
      })
    );
    expect(getContractEvents).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        address: REGISTRY,
        eventName: "IdentityAttested",
        blockHash,
      })
    );
  });
});

describe("AttestationProvider revocation", () => {
  function mockRevocationClient() {
    const { provider } = setup();
    const wallet = provider.getWalletClient();
    const simulate = vi
      .spyOn(wallet, "simulateContract")
      .mockResolvedValue({ result: false } as Awaited<
        ReturnType<typeof wallet.simulateContract>
      >);
    const write = vi
      .spyOn(wallet, "writeContract")
      .mockResolvedValue(COMMITMENT);
    const wait = vi
      .spyOn(wallet, "waitForTransactionReceipt")
      .mockResolvedValue({ status: "success" } as Awaited<
        ReturnType<typeof wallet.waitForTransactionReceipt>
      >);
    return { provider, simulate, wait, write };
  }

  it("uses the guarded write and completes when the transaction succeeds", async () => {
    const { provider, simulate, wait, write } = mockRevocationClient();
    const txHash = await provider.revokeAttestation(WALLET, 32n);
    expect(txHash).toBe(COMMITMENT);
    expect(simulate).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        functionName: "revokeIdentityForAttestation",
        args: [WALLET, 0n],
      })
    );
    expect(write).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        functionName: "revokeIdentityForAttestation",
        args: [WALLET, 32n],
      })
    );
    expect(wait).not.toHaveBeenCalled();
    await expect(provider.confirmRevocation(txHash)).resolves.toBeUndefined();
    expect(wait).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ hash: COMMITMENT })
    );
  });

  it("uses the older write when the registry lacks the guarded selector", async () => {
    const { provider, simulate, write } = mockRevocationClient();
    const warn = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    simulate.mockRejectedValue(
      new ContractFunctionRevertedError({
        abi: identityRegistryAbi,
        functionName: "revokeIdentityForAttestation",
        data: "0x",
      })
    );
    const txHash = await provider.revokeAttestation(WALLET, 32n);
    expect(txHash).toBe(COMMITMENT);
    expect(write).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        functionName: "revokeIdentityFor",
        args: [WALLET],
      })
    );
    expect(warn).toHaveBeenCalledWith(
      expect.objectContaining({ expectedAttestationId: "32" }),
      expect.stringContaining("can revoke a replacement")
    );
  });

  it("keeps a failed capability probe retryable", async () => {
    const { provider, simulate, write } = mockRevocationClient();
    simulate.mockRejectedValue(new Error("RPC unavailable"));
    await expect(provider.revokeAttestation(WALLET, 32n)).rejects.toThrow(
      "RPC unavailable"
    );
    expect(write).not.toHaveBeenCalled();
  });
});
