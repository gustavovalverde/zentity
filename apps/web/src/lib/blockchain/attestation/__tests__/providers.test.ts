import { generatePrivateKey } from "viem/accounts";
import { beforeEach, describe, expect, it, vi } from "vitest";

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
      number: 42n,
      timestamp: BigInt(BLOCK_TIME),
    });
    const registryValues = {
      currentAttestationId: 0n,
      proofSetHashes: COMMITMENT,
      nonces: 7n,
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
    });
    expect(
      readPublicContract.mock.calls.map(([call]) => [
        call.functionName,
        call.blockNumber,
      ])
    ).toEqual([
      ["currentAttestationId", 42n],
      ["proofSetHashes", 42n],
      ["nonces", 42n],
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
