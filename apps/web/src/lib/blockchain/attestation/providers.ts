/**
 * Attestation provider
 *
 * One provider class + factory for all networks (Hardhat + Sepolia).
 * Server-side responsibilities:
 * - Encrypt attributes and sign EIP-712 permits over their handles
 * - Registrar-initiated revocation
 * - Read contract state
 *
 * The user submits the permit and encrypted attributes from their wallet.
 */
import "server-only";

import { cleartext, createConfig, ZamaSDK } from "@zama-fhe/sdk";
import { type FheChain, hardhat, sepolia } from "@zama-fhe/sdk/chains";
import { node } from "@zama-fhe/sdk/node";
import { ViemProvider } from "@zama-fhe/sdk/viem";
import {
  ATTEST_PERMIT_TYPES,
  type AttestPermitData,
  getAttestPermitDomain,
  getAttestPermitMessage,
  identityRegistryAbi,
} from "@zentity/contracts";
import {
  BaseError,
  ContractFunctionRevertedError,
  ContractFunctionZeroDataError,
  createWalletClient,
  decodeFunctionData,
  http,
  parseAbi,
  parseEventLogs,
  publicActions,
  serializeSignature,
  TransactionNotFoundError,
  TransactionReceiptNotFoundError,
  toFunctionSelector,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { env } from "@/env";
import { logger } from "@/lib/logging/logger";

import { resolveHardhatFhevmChain } from "../confidential/client-networks";
import {
  buildEncryptedIdentityAttributes,
  type EncryptedIdentityAttributes,
  type IdentityAttributesForAttestation,
} from "../confidential/identity-attributes";
import {
  createNetworkPublicClient,
  getNetworkById,
  getViemChain,
  isNetworkAvailable,
  type NetworkConfig,
} from "../networks";
import {
  AttestationEvidenceExpiryError,
  getAttestationPermitDeadline,
} from "./permit-deadline";
import { toContractSignature } from "./signature";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface PermitInput {
  identityData: IdentityAttributesForAttestation;
  nonce: bigint;
  policyVersion: number;
  proofSetHash: `0x${string}`;
  userAddress: string;
  verificationExpiresAt: string;
}

export interface PermitResult {
  encryptedAttributes: EncryptedIdentityAttributes;
  permit: AttestPermitData;
}

export interface AttestationStatus {
  attestationId: bigint;
  blockNumber: number;
  blockTimestamp: bigint;
  isAttested: boolean;
  latestAttestationId: bigint;
  nonce: bigint;
  proofSetHash: `0x${string}`;
}

export interface TransactionStatus {
  attestationId?: bigint;
  blockHash?: `0x${string}`;
  blockNumber?: number;
  confirmed: boolean;
  error?: string;
  failed: boolean;
}

export interface OnChainConsentReceipt {
  attributeMask: number;
  deadline: number;
  signature: `0x${string}`;
}

interface AttestationCall {
  commitment: `0x${string}`;
  consent: OnChainConsentReceipt | null;
  deadline: number;
}

// The published 0.9.0 registry encoded document attributes in both tuples.
const legacyAttestWithPermitAbi = parseAbi([
  "struct LegacyPermit { uint8 birthYearOffset; uint16 countryCode; uint8 complianceLevel; bool isBlacklisted; bytes32 proofSetHash; uint32 policyVersion; uint256 deadline; uint8 v; bytes32 r; bytes32 s; }",
  "struct LegacyEncryptedAttributes { bytes32 birthYearOffset; bytes32 countryCode; bytes32 complianceLevel; bytes32 isBlacklisted; bytes inputProof; }",
  "function attestWithPermit(LegacyPermit permit, uint8 consentV, bytes32 consentR, bytes32 consentS, uint8 consentAttributeMask, uint256 consentDeadline, LegacyEncryptedAttributes encryptedAttributes)",
]);
const legacyAttestWithPermitSelector = toFunctionSelector(
  legacyAttestWithPermitAbi[0]
);

export function decodeAttestationCall(
  tx: { to: string | null; from: string; input: `0x${string}` },
  registry: string,
  wallet: string
): AttestationCall | null {
  if (
    tx.to?.toLowerCase() !== registry.toLowerCase() ||
    tx.from.toLowerCase() !== wallet.toLowerCase()
  ) {
    return null;
  }
  try {
    const decoded =
      tx.input.slice(0, 10) === legacyAttestWithPermitSelector
        ? decodeFunctionData({ abi: legacyAttestWithPermitAbi, data: tx.input })
        : decodeFunctionData({ abi: identityRegistryAbi, data: tx.input });
    if (decoded.functionName !== "attestWithPermit") {
      return null;
    }
    const [
      permit,
      consentV,
      consentR,
      consentS,
      attributeMask,
      consentDeadline,
    ] = decoded.args;
    return {
      commitment: permit.proofSetHash,
      deadline: Number(permit.deadline),
      consent:
        consentV === 0
          ? null
          : {
              attributeMask,
              deadline: Number(consentDeadline),
              signature: serializeSignature({
                r: consentR,
                s: consentS,
                v: BigInt(consentV),
              }),
            },
    };
  } catch {
    return null;
  }
}

export type AttestationTransactionValidation =
  | ({
      verdict: "valid";
      transaction: { from: string; nonce: number };
    } & AttestationCall)
  | { verdict: "invalid" }
  | { verdict: "pending_lookup" };

export interface IAttestationProvider {
  checkTransaction(
    txHash: string,
    userAddress?: string
  ): Promise<TransactionStatus>;
  readonly config: NetworkConfig;
  confirmRevocation(txHash: `0x${string}`): Promise<void>;
  getAttestationStatus(
    userAddress: string,
    atBlock?: bigint | `0x${string}`
  ): Promise<AttestationStatus>;
  getWalletClient(): ReturnType<AttestationProvider["getWalletClient"]>;
  readonly networkId: string;
  readonly networkName: string;
  revokeAttestation(
    userAddress: string,
    expectedAttestationId: bigint
  ): Promise<`0x${string}`>;
  signPermit(params: PermitInput): Promise<PermitResult>;
  validateAttestationTransaction(params: {
    txHash: string;
    userAddress: string;
  }): Promise<AttestationTransactionValidation>;
}

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

export function toHexPrefixed(value: string): `0x${string}` {
  return (value.startsWith("0x") ? value : `0x${value}`) as `0x${string}`;
}

const TX_LOOKUP_MAX_ATTEMPTS = 20;
const TX_LOOKUP_RETRY_MS = 1000;

function isTransactionNotFoundError(error: unknown): boolean {
  return (
    error instanceof TransactionNotFoundError ||
    error instanceof TransactionReceiptNotFoundError
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function readAttestationReceipt(
  client: Pick<
    ReturnType<typeof createNetworkPublicClient>,
    "getTransactionReceipt" | "getContractEvents" | "readContract"
  >,
  address: `0x${string}`,
  txHash: string,
  userAddress?: string,
  expectedLog?: { blockHash: `0x${string}`; logIndex: number }
): Promise<TransactionStatus> {
  try {
    const receipt = await client.getTransactionReceipt({
      hash: txHash as `0x${string}`,
    });

    if (!receipt) {
      return { confirmed: false, failed: false };
    }

    if (
      receipt.transactionHash !== txHash ||
      (expectedLog && expectedLog.blockHash !== receipt.blockHash)
    ) {
      throw new Error(
        "Transaction receipt does not match the requested transaction or block"
      );
    }

    if (receipt.status === "success") {
      const [event, ...otherEvents] = parseEventLogs({
        abi: identityRegistryAbi,
        eventName: "IdentityAttested",
        logs: receipt.logs.filter(
          (log) => log.address.toLowerCase() === address.toLowerCase()
        ),
      });
      let attestationId: bigint | undefined;
      if (
        event &&
        otherEvents.length === 0 &&
        event.args.user.toLowerCase() === receipt.from.toLowerCase() &&
        (userAddress === undefined ||
          event.args.user.toLowerCase() === userAddress.toLowerCase()) &&
        (expectedLog === undefined || event.logIndex === expectedLog.logIndex)
      ) {
        const registry = {
          address,
          abi: identityRegistryAbi,
          blockHash: receipt.blockHash,
        };
        const [latestAttestationId, events] = await Promise.all([
          client.readContract({
            ...registry,
            functionName: "latestAttestationId",
            requireCanonical: true,
          }),
          client.getContractEvents({
            ...registry,
            eventName: "IdentityAttested",
            strict: true,
          }),
        ]);

        // The registry increments the counter once before each issuance log.
        const laterIssuances = BigInt(
          events.filter(
            (log) => log.logIndex !== null && log.logIndex > event.logIndex
          ).length
        );
        if (
          latestAttestationId <= laterIssuances ||
          events.some(
            (log) => log.blockHash !== receipt.blockHash || log.removed
          ) ||
          !events.some(
            (log) =>
              log.logIndex === event.logIndex &&
              log.transactionHash === receipt.transactionHash
          )
        ) {
          throw new Error(
            "Inconsistent registry issuance logs for the receipt block"
          );
        }
        attestationId = latestAttestationId - laterIssuances;
      }
      return {
        confirmed: true,
        failed: false,
        blockNumber: Number(receipt.blockNumber),
        blockHash: receipt.blockHash,
        ...(attestationId === undefined ? {} : { attestationId }),
      };
    }

    return { confirmed: false, failed: true, error: "Transaction reverted" };
  } catch (error) {
    if (isTransactionNotFoundError(error)) {
      return { confirmed: false, failed: false };
    }
    throw error;
  }
}

export class AttestationProvider implements IAttestationProvider {
  readonly networkId: string;
  readonly networkName: string;
  readonly config: NetworkConfig;

  private readonly registrarPrivateKey: string;

  constructor(config: NetworkConfig) {
    this.config = config;
    this.networkId = config.id;
    this.networkName = config.name;
    this.registrarPrivateKey = config.registrarPrivateKey || "";
  }

  /** Registrar wallet client (also exposes public read actions). */
  getWalletClient() {
    if (!this.registrarPrivateKey) {
      throw new Error(
        `Registrar private key is not configured for ${this.networkId}`
      );
    }

    const chain = getViemChain(this.config.chainId);
    const account = privateKeyToAccount(
      toHexPrefixed(this.registrarPrivateKey)
    );

    return createWalletClient({
      account,
      chain,
      transport: http(this.config.rpcUrl),
    }).extend(publicActions);
  }

  private getContractAddress(): `0x${string}` {
    const address = this.config.contracts.identityRegistry;
    if (!address) {
      throw new Error(
        `IdentityRegistry contract not configured for ${this.networkId}`
      );
    }
    return address as `0x${string}`;
  }

  private async encryptAttributes(
    contractAddress: `0x${string}`,
    userAddress: `0x${string}`,
    identityData: IdentityAttributesForAttestation
  ): Promise<EncryptedIdentityAttributes> {
    const publicClient = createNetworkPublicClient(this.config);
    const isHardhat = this.config.chainId === hardhat.id;
    const relayerApiKey = env.CONFIDENTIAL_RELAYER_API_KEY;
    const chain: FheChain = isHardhat
      ? await resolveHardhatFhevmChain(
          { ...hardhat, network: this.config.rpcUrl },
          publicClient
        )
      : {
          ...sepolia,
          network: this.config.rpcUrl,
          relayerUrl: env.CONFIDENTIAL_RELAYER_URL,
          ...(relayerApiKey && {
            auth: {
              __type: "ApiKeyHeader",
              header: "x-api-key",
              value: relayerApiKey,
            },
          }),
        };
    const sdk = new ZamaSDK(
      createConfig({
        chains: [chain],
        provider: new ViemProvider({ publicClient }),
        relayers: { [chain.id]: isHardhat ? cleartext() : node() },
      })
    );
    try {
      return buildEncryptedIdentityAttributes(
        await sdk.encrypt({
          contractAddress,
          userAddress,
          values: [
            { type: "euint8", value: BigInt(identityData.complianceLevel) },
            { type: "ebool", value: identityData.isBlacklisted },
          ],
        })
      );
    } finally {
      sdk.terminate();
    }
  }

  async signPermit(params: PermitInput): Promise<PermitResult> {
    if (!getAttestationPermitDeadline(params.verificationExpiresAt)) {
      throw new AttestationEvidenceExpiryError();
    }

    const client = this.getWalletClient();
    const contractAddress = this.getContractAddress();
    const user = params.userAddress as `0x${string}`;
    const encryptedAttributes = await this.encryptAttributes(
      contractAddress,
      user,
      params.identityData
    );

    const block = await client.getBlock({ blockTag: "latest" });
    const deadline = getAttestationPermitDeadline(
      params.verificationExpiresAt,
      block.timestamp
    );
    if (!deadline) {
      throw new AttestationEvidenceExpiryError();
    }
    const message = getAttestPermitMessage({
      user,
      encryptedAttributes,
      proofSetHash: params.proofSetHash,
      policyVersion: params.policyVersion,
      nonce: params.nonce,
      deadline,
    });
    const signature = await client.account.signTypedData({
      domain: getAttestPermitDomain(this.config.chainId, contractAddress),
      types: ATTEST_PERMIT_TYPES,
      primaryType: "AttestPermit",
      message,
    });

    return {
      encryptedAttributes,
      permit: {
        proofSetHash: message.proofSetHash,
        policyVersion: message.policyVersion,
        deadline: Number(deadline),
        ...toContractSignature(signature),
      },
    };
  }

  checkTransaction(
    txHash: string,
    userAddress?: string
  ): Promise<TransactionStatus> {
    return readAttestationReceipt(
      this.getWalletClient(),
      this.getContractAddress(),
      txHash,
      userAddress
    );
  }

  async validateAttestationTransaction(params: {
    txHash: string;
    userAddress: string;
  }): Promise<AttestationTransactionValidation> {
    const client = this.getWalletClient();
    const contractAddress = this.getContractAddress();

    for (let attempt = 0; attempt < TX_LOOKUP_MAX_ATTEMPTS; attempt++) {
      try {
        const tx = await client.getTransaction({
          hash: params.txHash as `0x${string}`,
        });

        const call = decodeAttestationCall(
          tx,
          contractAddress,
          params.userAddress
        );
        return call
          ? {
              verdict: "valid",
              transaction: { from: tx.from.toLowerCase(), nonce: tx.nonce },
              ...call,
            }
          : { verdict: "invalid" };
      } catch (error) {
        if (
          isTransactionNotFoundError(error) &&
          attempt < TX_LOOKUP_MAX_ATTEMPTS - 1
        ) {
          await sleep(TX_LOOKUP_RETRY_MS);
          continue;
        }

        if (isTransactionNotFoundError(error)) {
          return { verdict: "pending_lookup" };
        }

        return { verdict: "invalid" };
      }
    }

    return { verdict: "pending_lookup" };
  }

  async getAttestationStatus(
    userAddress: string,
    atBlock?: bigint | `0x${string}`
  ): Promise<AttestationStatus> {
    const client = createNetworkPublicClient(this.config);
    const block =
      typeof atBlock === "string"
        ? await client.getBlock({ blockHash: atBlock })
        : await client.getBlock(
            atBlock === undefined
              ? { blockTag: "latest" }
              : { blockNumber: atBlock }
          );
    const registry = {
      address: this.getContractAddress(),
      abi: identityRegistryAbi,
      blockHash: block.hash,
      requireCanonical: true,
    };
    const read = { ...registry, args: [userAddress as `0x${string}`] as const };
    const [attestationId, proofSetHash, nonce, latestAttestationId] =
      await Promise.all([
        client.readContract({ ...read, functionName: "currentAttestationId" }),
        client.readContract({ ...read, functionName: "proofSetHashes" }),
        client.readContract({ ...read, functionName: "nonces" }),
        client.readContract({
          ...registry,
          functionName: "latestAttestationId",
        }),
      ]);
    return {
      attestationId,
      isAttested: attestationId !== 0n,
      latestAttestationId,
      proofSetHash,
      nonce,
      blockNumber: Number(block.number),
      blockTimestamp: block.timestamp,
    };
  }

  async revokeAttestation(
    userAddress: string,
    expectedAttestationId: bigint
  ): Promise<`0x${string}`> {
    const client = this.getWalletClient();
    const wallet = userAddress as `0x${string}`;
    const registry = {
      address: this.getContractAddress(),
      abi: identityRegistryAbi,
    } as const;

    let supportsGuardedRevocation = true;
    try {
      // ID zero always returns false on a registry with guarded revocation.
      await client.simulateContract({
        ...registry,
        functionName: "revokeIdentityForAttestation",
        args: [wallet, 0n],
      });
    } catch (error) {
      if (!isMissingGuardedRevocation(error)) {
        throw error;
      }
      supportsGuardedRevocation = false;
      logger.warn(
        {
          networkId: this.networkId,
          registryAddress: registry.address,
          expectedAttestationId: String(expectedAttestationId),
        },
        "Legacy registry revocation can revoke a replacement mined before execution"
      );
    }

    return await client.writeContract(
      supportsGuardedRevocation
        ? {
            ...registry,
            functionName: "revokeIdentityForAttestation",
            args: [wallet, expectedAttestationId],
          }
        : { ...registry, functionName: "revokeIdentityFor", args: [wallet] }
    );
  }

  async confirmRevocation(txHash: `0x${string}`): Promise<void> {
    const receipt = await this.getWalletClient().waitForTransactionReceipt({
      hash: txHash,
      timeout: 60_000,
    });
    if (receipt.status !== "success") {
      throw new Error("Registry revocation reverted");
    }
  }
}

export function isMissingGuardedRevocation(error: unknown): boolean {
  return (
    error instanceof BaseError &&
    Boolean(
      error.walk(
        (cause) =>
          cause instanceof ContractFunctionZeroDataError ||
          (cause instanceof ContractFunctionRevertedError && cause.raw === "0x")
      )
    )
  );
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

const providerCache = new Map<string, IAttestationProvider>();

export function createProvider(networkId: string): IAttestationProvider {
  const cached = providerCache.get(networkId);
  if (cached) {
    return cached;
  }

  const network = getNetworkById(networkId);
  if (!network) {
    throw new Error(`Unknown network: ${networkId}`);
  }

  if (!isNetworkAvailable(networkId)) {
    throw new Error(
      `Network ${networkId} is not available. Check that it's enabled and contracts are configured.`
    );
  }

  const provider = new AttestationProvider(network);
  providerCache.set(networkId, provider);
  return provider;
}

export function canCreateProvider(networkId: string): boolean {
  return isNetworkAvailable(networkId);
}
