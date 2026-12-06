import "server-only";

import { identityRegistryAbi } from "@zentity/contracts";
import { and, eq, ne } from "drizzle-orm";
import { parseAbiItem } from "viem";

import {
  decodeAttestationCall,
  type OnChainConsentReceipt,
  readAttestationReceipt,
} from "@/lib/blockchain/attestation/providers";
import {
  createNetworkPublicClient,
  getNetworkById,
} from "@/lib/blockchain/networks";
import { type DbExecutor, db } from "@/lib/db/connection";
import {
  type AttestationReceipt,
  expireAttestationPermits,
  findAttestationPermit,
  getRegistryIssuance,
  listActiveIssuanceRegistries,
  type RegistryWallet,
} from "@/lib/db/queries/attestation";
import { retireHumanityCredentials } from "@/lib/db/queries/humanity";
import {
  clearRegistryScanFailure,
  getIdentityValiditySnapshot,
  getIdentityValiditySourceCursor,
  recordRegistryScanFailure,
  upsertIdentityValiditySourceCursor,
} from "@/lib/db/queries/identity-validity";
import {
  blockchainAttestations,
  identityBundles,
  identityValidityEvents,
  identityVerifications,
} from "@/lib/db/schema/identity";
import { logError } from "@/lib/logging/error-logger";
import { logger } from "@/lib/logging/logger";

import {
  recordChainAttestationConfirmed,
  recordValidityTransition,
} from "./transition";

const MAX_BLOCK_RANGE = 50_000;
const IDENTITY_ATTESTED_EVENT = parseAbiItem(
  "event IdentityAttested(address indexed user)"
);
const IDENTITY_REVOKED_EVENT = parseAbiItem(
  "event IdentityRevoked(address indexed user)"
);

interface ChainLogMetadata {
  blockNumber?: bigint | null;
  logIndex?: number | null;
  transactionHash?: string | null;
}

function getLogBlockNumber(log: ChainLogMetadata): number | null {
  return log.blockNumber === null || log.blockNumber === undefined
    ? null
    : Number(log.blockNumber);
}

function getLogSourceEventId(log: ChainLogMetadata): string {
  return `${log.transactionHash ?? "unknown"}:${log.logIndex?.toString() ?? "0"}`;
}

function compareLogPosition(
  left: ChainLogMetadata,
  right: ChainLogMetadata
): number {
  const leftBlock = left.blockNumber ?? -1n;
  const rightBlock = right.blockNumber ?? -1n;
  if (leftBlock < rightBlock) {
    return -1;
  }
  if (leftBlock > rightBlock) {
    return 1;
  }

  return (left.logIndex ?? -1) - (right.logIndex ?? -1);
}

type ChainNetwork = NonNullable<ReturnType<typeof getNetworkById>>;
const scans = new Map<string, ReturnType<typeof scanRegistry>>();

function scanIssuingRegistry(
  network: ChainNetwork,
  registry: string,
  fromBlock?: number
): ReturnType<typeof scanRegistry> {
  const key = `${network.id}:${network.chainId}:${registry}`;
  const active = scans.get(key);
  if (active) {
    return fromBlock === undefined
      ? active
      : active.then(() => scanIssuingRegistry(network, registry, fromBlock));
  }
  const running = scanRegistry(network, registry, fromBlock)
    .catch(async (error: unknown) => {
      logError(error, { path: "validity.chain-ingest", operation: key });
      await recordRegistryScanFailure(key);
      throw error;
    })
    .finally(() => scans.delete(key));
  scans.set(key, running);
  return running;
}

export async function ingestChainValidityEvents(args: {
  networkId: string;
  registryAddress?: string;
  fromBlock?: number;
}) {
  const network = getNetworkById(args.networkId);
  if (!(network?.enabled && network.contracts.identityRegistry)) {
    throw new Error(
      `Chain validity ingress is not configured for ${args.networkId}`
    );
  }
  if (args.registryAddress) {
    return scanIssuingRegistry(
      network,
      args.registryAddress.toLowerCase(),
      args.fromBlock
    );
  }

  const registry = network.contracts.identityRegistry.toLowerCase();
  try {
    return await scanIssuingRegistry(network, registry, args.fromBlock);
  } finally {
    const oldScopes = await listActiveIssuanceRegistries(
      network.id,
      network.chainId
    );
    for (const { registryAddress } of oldScopes) {
      if (registryAddress && registryAddress !== registry) {
        // scanIssuingRegistry records the failure against this scope before rejecting.
        await scanIssuingRegistry(network, registryAddress).catch(
          () => undefined
        );
      }
    }
  }
}

async function scanRegistry(
  network: NonNullable<ReturnType<typeof getNetworkById>>,
  address: string,
  requestedFrom?: number
): Promise<{
  cursorAdvancedTo: number | null;
  eventsSeen: number;
  fromBlock: number;
  networkId: string;
  skippedDuplicate: number;
  skippedUnknownAttestation: number;
  skippedUnknownSubject: number;
  skippedUserAlreadyRevoked: number;
  attestationsConfirmed: number;
  attestationsMarkedForRevocation: number;
  toBlock: number;
  transitionsCreated: number;
}> {
  const client = createNetworkPublicClient(network);
  const registry = address as `0x${string}`;
  const registryKey = `${network.chainId}:${registry}`;
  const cursorKey = `${network.id}:${registryKey}`;
  const finalBlock = await client.getBlock({
    blockTag: network.id === "hardhat" ? "latest" : "finalized",
  });
  const currentBlock = Number(finalBlock.number);
  const cursor = await getIdentityValiditySourceCursor("chain", cursorKey);
  const lastHeight = cursor?.lastSeenBlockNumber ?? -1;
  const assertCursor = async () => {
    if (
      cursor?.lastSeenBlockHash &&
      (lastHeight > currentBlock ||
        (await client.getBlock({ blockNumber: BigInt(lastHeight) })).hash !==
          cursor.lastSeenBlockHash)
    ) {
      logger.error(
        { networkId: network.id, registry, lastHeight },
        "Finalized registry cursor hash changed"
      );
      throw new Error("Finalized registry cursor hash changed");
    }
  };
  await assertCursor();
  const scope = {
    networkId: network.id,
    chainId: network.chainId,
    registryAddress: registry,
  };
  const nextBlock =
    lastHeight >= 0
      ? lastHeight + 1
      : Math.max(0, currentBlock - MAX_BLOCK_RANGE + 1);
  const fromBlock =
    lastHeight >= 0
      ? Math.min(requestedFrom ?? nextBlock, nextBlock)
      : (requestedFrom ?? nextBlock);
  const toBlock = Math.min(currentBlock, fromBlock + MAX_BLOCK_RANGE - 1);

  if (toBlock < fromBlock) {
    if (cursor?.scanFailedAt) {
      await clearRegistryScanFailure(cursorKey);
    }
    return {
      networkId: network.id,
      fromBlock,
      toBlock,
      eventsSeen: 0,
      attestationsConfirmed: 0,
      attestationsMarkedForRevocation: 0,
      transitionsCreated: 0,
      skippedDuplicate: 0,
      skippedUnknownAttestation: 0,
      skippedUnknownSubject: 0,
      skippedUserAlreadyRevoked: 0,
      cursorAdvancedTo: cursor?.lastSeenBlockNumber ?? null,
    };
  }

  const [rangeEnd, attestationLogs, revocationLogs] = await Promise.all([
    client.getBlock({ blockNumber: BigInt(toBlock) }),
    client.getLogs({
      address: registry,
      event: IDENTITY_ATTESTED_EVENT,
      fromBlock: BigInt(fromBlock),
      toBlock: BigInt(toBlock),
    }),
    client.getLogs({
      address: registry,
      event: IDENTITY_REVOKED_EVENT,
      fromBlock: BigInt(fromBlock),
      toBlock: BigInt(toBlock),
    }),
  ]);

  let attestationsConfirmed = 0;
  let attestationsMarkedForRevocation = 0;
  let transitionsCreated = 0;
  let skippedDuplicate = 0;
  let skippedUnknownAttestation = 0;
  let skippedUnknownSubject = 0;
  let skippedUserAlreadyRevoked = 0;

  const observations: (
    | {
        kind: "attested";
        scope: RegistryWallet;
        binding: AttestationReceipt;
        consent: OnChainConsentReceipt | null;
      }
    | { kind: "revoked"; revocation: ChainRevocation }
  )[] = [];

  const orderedLogs = [
    ...attestationLogs.map((log) => ({ kind: "attested" as const, log })),
    ...revocationLogs.map((log) => ({ kind: "revoked" as const, log })),
  ].sort((left, right) => compareLogPosition(left.log, right.log));

  interface RegistryIssuance {
    chainAttestationId: string;
    commitment: string;
  }
  const activeIssuances = new Map<string, RegistryIssuance | null>();
  let eventBlockHash: `0x${string}` | undefined;
  let parentHash: `0x${string}` | undefined;

  for (const { kind, log } of orderedLogs) {
    const wallet = log.args.user;
    if (!wallet || log.blockNumber === null || log.transactionHash === null) {
      continue;
    }
    const { blockHash, logIndex, transactionHash } = log;
    if (!blockHash || logIndex === null || log.removed) {
      throw new Error(
        "Chain validity log is missing a canonical block position"
      );
    }
    if (eventBlockHash !== blockHash) {
      eventBlockHash = blockHash;
      activeIssuances.clear();
      parentHash = undefined;
    }
    const walletKey = wallet.toLowerCase();
    const blockNumber = getLogBlockNumber(log);

    if (kind === "attested") {
      const transaction = await client.getTransaction({
        hash: log.transactionHash,
      });
      const call = decodeAttestationCall(transaction, registry, wallet);
      if (!call) {
        activeIssuances.set(walletKey, null);
        skippedUnknownAttestation += 1;
        continue;
      }
      const receipt = await readAttestationReceipt(
        client,
        registry,
        transactionHash,
        wallet,
        { blockHash, logIndex }
      );
      if (!receipt.confirmed || receipt.attestationId === undefined) {
        throw new Error(
          "Attestation log is missing a matching issuance receipt"
        );
      }
      const chainAttestationId = String(receipt.attestationId);
      activeIssuances.set(walletKey, {
        chainAttestationId,
        commitment: call.commitment,
      });
      const binding = {
        blockHash,
        blockNumber: receipt.blockNumber ?? Number(log.blockNumber),
        calldataDigest: call.calldataDigest,
        chainAttestationId,
        deadline: call.deadline,
        permitSignatureHash: call.permitSignatureHash,
        txHash: transactionHash,
      };
      observations.push({
        kind,
        scope: { ...scope, walletAddress: wallet },
        binding,
        consent: call.consent,
      });
      continue;
    }

    // The parent can still be canonical when its child was orphaned.
    // Check the event block before using either parent state or same-block logs.
    await client.readContract({
      abi: identityRegistryAbi,
      address: registry,
      functionName: "latestAttestationId",
      blockHash,
      requireCanonical: true,
    });
    let issuance = activeIssuances.get(walletKey);
    if (issuance === undefined) {
      parentHash ??= (await client.getBlock({ blockHash })).parentHash;
      const read = {
        abi: identityRegistryAbi,
        address: registry,
        args: [wallet] as const,
        blockHash: parentHash,
        requireCanonical: true,
      };
      const [id, commitment] = await Promise.all([
        client.readContract({ ...read, functionName: "currentAttestationId" }),
        client.readContract({ ...read, functionName: "proofSetHashes" }),
      ]);
      issuance =
        id === 0n ? null : { chainAttestationId: String(id), commitment };
    }
    activeIssuances.set(walletKey, null);
    if (!issuance) {
      skippedUnknownSubject += 1;
      continue;
    }
    const revocation = {
      ...scope,
      ...issuance,
      id: `${registryKey}:${getLogSourceEventId(log)}`,
      walletAddress: wallet.toLowerCase(),
      blockNumber,
      occurredAt: new Date().toISOString(),
    };
    observations.push({ kind, revocation });
  }

  await assertCursor();
  const canonicalEnd = await client.getBlock({ blockNumber: BigInt(toBlock) });
  const finalizedTip =
    toBlock === currentBlock
      ? canonicalEnd
      : await client.getBlock({ blockNumber: finalBlock.number });
  if (
    canonicalEnd.hash !== rangeEnd.hash ||
    finalizedTip.hash !== finalBlock.hash
  ) {
    throw new Error("Chain changed during validity ingestion");
  }
  await db.transaction(async (tx) => {
    const currentCursor = await getIdentityValiditySourceCursor(
      "chain",
      cursorKey,
      tx
    );
    if (
      currentCursor?.lastSeenBlockHash !== cursor?.lastSeenBlockHash ||
      currentCursor?.lastSeenBlockNumber !== cursor?.lastSeenBlockNumber
    ) {
      throw new Error("Chain validity cursor advanced during ingestion");
    }
    for (const observation of observations) {
      if (observation.kind === "attested") {
        const attestation = await findAttestationPermit(
          observation.scope,
          observation.binding,
          tx
        );
        if (!attestation) {
          skippedUnknownAttestation += 1;
          continue;
        }
        if (attestation.chainAttestationId) {
          skippedDuplicate += 1;
          continue;
        }
        const result = await recordChainAttestationConfirmed(
          {
            ...observation.binding,
            attestation,
            consent: observation.consent,
          },
          tx
        );
        if (result.status === "unmatched") {
          skippedUnknownAttestation += 1;
        } else if (
          result.status === "calldata_mismatch" ||
          result.status === "revocation_pending"
        ) {
          attestationsMarkedForRevocation += 1;
          if (result.eventCreated) {
            transitionsCreated += 1;
          }
        } else if (result.eventCreated) {
          attestationsConfirmed += 1;
        } else {
          skippedDuplicate += 1;
        }
        continue;
      }
      const outcome = await applyRegistryRevocation(observation.revocation, tx);
      if (outcome === "unknown") {
        skippedUnknownSubject += 1;
        continue;
      }
      if (outcome === "transition") {
        transitionsCreated += 1;
      } else if (outcome === "already_revoked") {
        skippedUserAlreadyRevoked += 1;
      } else if (outcome === "duplicate") {
        skippedDuplicate += 1;
      }
    }
    if (toBlock >= lastHeight) {
      await expireAttestationPermits(scope, rangeEnd.timestamp, tx);
      await upsertIdentityValiditySourceCursor(
        {
          source: "chain",
          network: cursorKey,
          cursor: String(toBlock),
          lastSeenBlockNumber: toBlock,
          lastSeenBlockHash: canonicalEnd.hash,
        },
        tx
      );
    }
  });

  return {
    networkId: network.id,
    fromBlock,
    toBlock,
    eventsSeen: attestationLogs.length + revocationLogs.length,
    attestationsConfirmed,
    attestationsMarkedForRevocation,
    transitionsCreated,
    skippedDuplicate,
    skippedUnknownAttestation,
    skippedUnknownSubject,
    skippedUserAlreadyRevoked,
    cursorAdvancedTo: Math.max(lastHeight, toBlock),
  };
}

type ChainRevocation = RegistryWallet & {
  id: string;
  blockNumber: number | null;
  occurredAt: string;
  chainAttestationId: string;
  commitment: string;
};

async function applyRegistryRevocation(
  revocation: ChainRevocation,
  tx: DbExecutor
) {
  const attestation = await getRegistryIssuance(revocation, tx);
  if (
    !(
      attestation?.chainAttestationId &&
      attestation.issuedVerificationId &&
      attestation.userId
    )
  ) {
    return "unknown";
  }
  if (attestation.status === "calldata_mismatch") {
    return "already_revoked";
  }
  const existing = await tx
    .select({ id: identityValidityEvents.id })
    .from(identityValidityEvents)
    .where(
      and(
        eq(identityValidityEvents.source, "chain"),
        eq(identityValidityEvents.sourceNetwork, revocation.networkId),
        eq(identityValidityEvents.sourceEventId, revocation.id)
      )
    )
    .get();
  if (existing) {
    return "duplicate";
  }
  const snapshot = await getIdentityValiditySnapshot(attestation.userId, tx);

  const verificationId = attestation.issuedVerificationId;

  const alreadyRevoked = !snapshot || snapshot.validityStatus === "revoked";
  const historical =
    alreadyRevoked || snapshot.effectiveVerificationId !== verificationId;

  const updated = await tx
    .update(blockchainAttestations)
    .set({
      status: "revoked",
      revokedAt: revocation.occurredAt,
      updatedAt: revocation.occurredAt,
    })
    .where(
      and(
        eq(blockchainAttestations.id, attestation.id),
        ne(blockchainAttestations.status, "revoked")
      )
    )
    .run();

  if (
    !(updated.rowsAffected || (historical && attestation.status === "revoked"))
  ) {
    return "duplicate";
  }
  await tx
    .update(identityVerifications)
    .set({
      status: "revoked",
      revokedAt: revocation.occurredAt,
      revokedBy: "chain",
      revokedReason: "blockchain_attestation_revoked",
      updatedAt: revocation.occurredAt,
    })
    .where(
      and(
        eq(identityVerifications.id, verificationId),
        eq(identityVerifications.userId, attestation.userId),
        ne(identityVerifications.status, "revoked")
      )
    )
    .run();
  if (!historical) {
    await retireHumanityCredentials(
      attestation.userId,
      revocation.occurredAt,
      tx
    );
    await tx
      .update(identityBundles)
      .set({ nullifierSeed: null, updatedAt: revocation.occurredAt })
      .where(eq(identityBundles.userId, attestation.userId))
      .run();
  }
  const recorded = await recordValidityTransition({
    executor: tx,
    userId: attestation.userId,
    verificationId,
    eventKind: "revoked",
    source: "chain",
    sourceEventId: revocation.id,
    sourceNetwork: revocation.networkId,
    sourceBlockNumber: revocation.blockNumber,
    occurredAt: revocation.occurredAt,
    reason: "blockchain_attestation_revoked",
    registryOnly: historical,
    ...(!historical && {
      bundleSnapshot: {
        effectiveVerificationId: null,
        freshnessCheckedAt: snapshot.freshnessCheckedAt ?? null,
        verificationExpiresAt: snapshot.verificationExpiresAt ?? null,
        validityStatus: "revoked",
        revokedAt: revocation.occurredAt,
        revokedBy: "chain",
        revokedReason: "blockchain_attestation_revoked",
      },
    }),
  });
  if (!recorded) {
    throw new Error("Could not record chain revocation");
  }
  if (alreadyRevoked) {
    return "already_revoked";
  }
  return historical ? "historical" : "transition";
}
