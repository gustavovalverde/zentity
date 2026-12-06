import "server-only";

import { identityRegistryMirrorAbi } from "@zentity/contracts";
import {
  type Address,
  createWalletClient,
  type Hex,
  http,
  publicActions,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";

import {
  canCreateProvider,
  createProvider,
  isMissingGuardedRevocation,
  toHexPrefixed,
} from "@/lib/blockchain/attestation/providers";
import {
  getBaseSepoliaMirrorConfig,
  getNetworkById,
} from "@/lib/blockchain/networks";
import {
  getBlockchainAttestationById,
  getCurrentMirrorComplianceLevel,
  getRevokedMirrorSource,
} from "@/lib/db/queries/attestation";
import { logger } from "@/lib/logging/logger";

interface MirrorWriteResult {
  reason?: string;
  status: "skipped" | "submitted";
  txHash?: Hex;
}

function createMirrorSession() {
  const config = getBaseSepoliaMirrorConfig();
  if (!config) {
    throw new Error("Base Sepolia identity registry mirror is not configured");
  }

  if (!config.registrarPrivateKey) {
    throw new Error("BASE_SEPOLIA_REGISTRAR_PRIVATE_KEY is not configured");
  }

  const account = privateKeyToAccount(
    toHexPrefixed(config.registrarPrivateKey)
  );

  return {
    mirrorAddress: config.contracts.identityRegistryMirror as Address,
    client: createWalletClient({
      account,
      chain: baseSepolia,
      transport: http(config.rpcUrl),
    }).extend(publicActions),
  };
}

type MirrorSession = ReturnType<typeof createMirrorSession>;

let mirrorSession: MirrorSession | undefined;

function getMirrorSession() {
  mirrorSession ??= createMirrorSession();
  return mirrorSession;
}

async function readMirrorLevel(
  userAddress: Address,
  session: MirrorSession
): Promise<{ currentLevel: number; isAttested: boolean }> {
  const [isAttested, currentLevel] = await Promise.all([
    session.client.readContract({
      address: session.mirrorAddress,
      abi: identityRegistryMirrorAbi,
      functionName: "isAttested",
      args: [userAddress],
    }),
    session.client.readContract({
      address: session.mirrorAddress,
      abi: identityRegistryMirrorAbi,
      functionName: "currentLevel",
      args: [userAddress],
    }),
  ]);

  return {
    isAttested,
    currentLevel,
  };
}

export async function writeMirrorCompliance(
  blockchainAttestationId: string
): Promise<MirrorWriteResult> {
  const attestation = await getBlockchainAttestationById(
    blockchainAttestationId
  );
  if (!attestation) {
    return { status: "skipped", reason: "attestation_not_found" };
  }

  if (attestation.reconciliationReason) {
    return { status: "skipped", reason: "attestation_reconciliation_required" };
  }

  if (attestation.status !== "confirmed") {
    return { status: "skipped", reason: `attestation_${attestation.status}` };
  }

  const userAddress = attestation.walletAddress as Address;
  const session = getMirrorSession();
  const [level, mirrorLevel] = await Promise.all([
    getCurrentMirrorComplianceLevel(attestation.userId),
    readMirrorLevel(userAddress, session),
  ]);

  if (mirrorLevel.isAttested && mirrorLevel.currentLevel === level) {
    return { status: "skipped", reason: "mirror_already_current" };
  }

  const txHash = await session.client.writeContract({
    address: session.mirrorAddress,
    abi: identityRegistryMirrorAbi,
    functionName: "recordCompliance",
    args: [userAddress, level],
  });

  const receipt = await session.client.waitForTransactionReceipt({
    hash: txHash,
    timeout: 60_000,
  });
  if (receipt.status !== "success") {
    throw new Error("Mirror transaction reverted");
  }

  return { status: "submitted", txHash };
}

export async function writeMirrorRevocation(
  blockchainAttestationId: string,
  orphaned = false
): Promise<MirrorWriteResult | { status: "deferred" }> {
  const attestation = await getRevokedMirrorSource(
    blockchainAttestationId,
    orphaned
  );
  if (!attestation) {
    return {
      status: "skipped",
      reason: "mirror_source_unresolved_or_replaced",
    };
  }

  const network = getNetworkById(attestation.networkId);
  if (
    network?.chainId !== attestation.chainId ||
    network.contracts.identityRegistry.toLowerCase() !==
      attestation.registryAddress ||
    !canCreateProvider(attestation.networkId)
  ) {
    return { status: "deferred" };
  }

  const userAddress = attestation.walletAddress as Address;
  const session = getMirrorSession();
  const mirror = {
    address: session.mirrorAddress,
    abi: identityRegistryMirrorAbi,
  } as const;
  let versionReader:
    | "currentComplianceGeneration"
    | "currentMirrorAttestationId" = "currentComplianceGeneration";
  const readVersion = () =>
    session.client.readContract({
      ...mirror,
      functionName: versionReader,
      args: [userAddress],
    });
  let version: bigint;
  try {
    version = await readVersion();
  } catch (error) {
    if (!isMissingGuardedRevocation(error)) {
      throw error;
    }
    versionReader = "currentMirrorAttestationId";
    version = await readVersion();
  }
  if (version === 0n) {
    return { status: "skipped", reason: "mirror_not_attested" };
  }
  const active = await createProvider(
    attestation.networkId
  ).getAttestationStatus(userAddress);
  if (
    active.isAttested ||
    !(await getRevokedMirrorSource(attestation.id, orphaned)) ||
    (await readVersion()) !== version
  ) {
    return { status: "skipped", reason: "mirror_source_replaced" };
  }

  if (versionReader === "currentMirrorAttestationId") {
    logger.warn(
      {
        mirrorAddress: mirror.address,
        mirrorAttestationId: String(version),
        issuanceId: attestation.id,
      },
      "Legacy mirror revocation can revoke a replacement mined before execution"
    );
  }
  const txHash = await session.client.writeContract(
    versionReader === "currentComplianceGeneration"
      ? {
          ...mirror,
          functionName: "revokeAttestationForGeneration",
          args: [userAddress, version],
        }
      : { ...mirror, functionName: "revokeAttestation", args: [userAddress] }
  );

  const receipt = await session.client.waitForTransactionReceipt({
    hash: txHash,
    timeout: 60_000,
  });
  if (receipt.status !== "success") {
    throw new Error("Mirror transaction reverted");
  }

  return { status: "submitted", txHash };
}
