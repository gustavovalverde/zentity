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
  type ContractFunctionArgs,
  createWalletClient,
  decodeFunctionData,
  http,
  publicActions,
  serializeSignature,
  TransactionNotFoundError,
  TransactionReceiptNotFoundError,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { env } from "@/env";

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
  policyVersion: number;
  proofSetHash: `0x${string}`;
  userAddress: string;
  verificationExpiresAt: string;
}

export interface PermitResult {
  encryptedAttributes: EncryptedIdentityAttributes;
  permit: AttestPermitData;
}

export type AttestationErrorCode =
  | "ALREADY_ATTESTED"
  | "CONTRACT"
  | "ENCRYPTION"
  | "INSUFFICIENT_FUNDS"
  | "NETWORK"
  | "NOT_ATTESTED"
  | "ONLY_REGISTRAR"
  | "UNKNOWN";

export interface AttestationResult {
  error?: string;
  errorCode?: AttestationErrorCode;
  status: "submitted" | "failed";
  txHash?: string;
}

export interface AttestationStatus {
  attestationId?: number | undefined;
  attestedAt?: string | undefined;
  blockNumber?: number | undefined;
  isAttested: boolean;
  proofSetHash?: `0x${string}` | undefined;
  txHash?: string | undefined;
}

export interface TransactionStatus {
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

export type AttestationTransactionValidation =
  | { verdict: "valid"; consent: OnChainConsentReceipt }
  | { verdict: "invalid" }
  | { verdict: "pending_lookup" };

export interface IAttestationProvider {
  checkTransaction(txHash: string): Promise<TransactionStatus>;
  readonly config: NetworkConfig;
  getAttestationStatus(userAddress: string): Promise<AttestationStatus>;
  getWalletClient(): ReturnType<AttestationProvider["getWalletClient"]>;
  readonly networkId: string;
  readonly networkName: string;
  revokeAttestation(userAddress: string): Promise<AttestationResult>;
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

/** Decode consent from the version 3 registry call, between the permit and encrypted attributes. */
function toConsentReceipt(
  args: ContractFunctionArgs<
    typeof identityRegistryAbi,
    "nonpayable" | "payable",
    "attestWithPermit"
  >
): OnChainConsentReceipt {
  const [, consentV, consentR, consentS, attributeMask, consentDeadline] = args;

  return {
    attributeMask,
    deadline: Number(consentDeadline),
    signature: serializeSignature({
      r: consentR,
      s: consentS,
      v: BigInt(consentV),
    }),
  };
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

    const [nonce, block] = await Promise.all([
      client.readContract({
        address: contractAddress,
        abi: identityRegistryAbi,
        functionName: "nonces",
        args: [user],
      }),
      client.getBlock({ blockTag: "latest" }),
    ]);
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
      nonce,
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

  async checkTransaction(txHash: string): Promise<TransactionStatus> {
    try {
      const client = this.getWalletClient();
      const receipt = await client.getTransactionReceipt({
        hash: txHash as `0x${string}`,
      });

      if (!receipt) {
        return { confirmed: false, failed: false };
      }

      if (receipt.status === "success") {
        return {
          confirmed: true,
          failed: false,
          blockNumber: Number(receipt.blockNumber),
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

        if (!tx.to || tx.to.toLowerCase() !== contractAddress.toLowerCase()) {
          return { verdict: "invalid" };
        }

        if (tx.from.toLowerCase() !== params.userAddress.toLowerCase()) {
          return { verdict: "invalid" };
        }

        const decoded = decodeFunctionData({
          abi: identityRegistryAbi,
          data: tx.input,
        });

        if (decoded.functionName !== "attestWithPermit") {
          return { verdict: "invalid" };
        }

        return { verdict: "valid", consent: toConsentReceipt(decoded.args) };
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

  async getAttestationStatus(userAddress: string): Promise<AttestationStatus> {
    const client = this.getWalletClient();
    const contractAddress = this.getContractAddress();
    const addr = userAddress as `0x${string}`;

    const [isAttested, attestationId, timestamp, proofSetHash] =
      await Promise.all([
        client.readContract({
          address: contractAddress,
          abi: identityRegistryAbi,
          functionName: "isAttested",
          args: [addr],
        }),
        client.readContract({
          address: contractAddress,
          abi: identityRegistryAbi,
          functionName: "currentAttestationId",
          args: [addr],
        }),
        client.readContract({
          address: contractAddress,
          abi: identityRegistryAbi,
          functionName: "attestationTimestamp",
          args: [addr],
        }),
        client.readContract({
          address: contractAddress,
          abi: identityRegistryAbi,
          functionName: "proofSetHashes",
          args: [addr],
        }),
      ]);

    const ts = Number(timestamp);

    return {
      isAttested,
      proofSetHash,
      attestationId: Number(attestationId),
      attestedAt: ts > 0 ? new Date(ts * 1000).toISOString() : undefined,
    };
  }

  /** Registrar-initiated revocation via revokeIdentityFor */
  async revokeAttestation(userAddress: string): Promise<AttestationResult> {
    const client = this.getWalletClient();
    const txHash = await client.writeContract({
      address: this.getContractAddress(),
      abi: identityRegistryAbi,
      functionName: "revokeIdentityFor",
      args: [userAddress as `0x${string}`],
    });
    return { status: "submitted", txHash };
  }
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
