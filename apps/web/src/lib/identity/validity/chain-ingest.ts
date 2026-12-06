import "server-only";

import { identityRegistryAbi } from "@zentity/contracts";
import { eq, TransactionRollbackError } from "drizzle-orm";
import { parseAbiItem } from "viem";

import { decodeAttestationCall } from "@/lib/blockchain/attestation/providers";
import {
  createNetworkPublicClient,
  getNetworkById,
} from "@/lib/blockchain/networks";
import { db } from "@/lib/db/connection";
import { getRegistryIssuance } from "@/lib/db/queries/attestation";
import {
  getIdentityValiditySnapshot,
  getIdentityValiditySourceCursor,
  upsertIdentityValiditySourceCursor,
} from "@/lib/db/queries/identity-validity";
import {
  blockchainAttestations,
  identityBundles,
} from "@/lib/db/schema/identity";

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

export async function ingestChainValidityEvents(args: {
  fromBlock?: number;
  networkId: string;
}): Promise<{
  cursorAdvancedTo: number | null;
  eventsSeen: number;
  fromBlock: number;
  networkId: string;
  skippedDuplicate: number;
  skippedUnknownAttestation: number;
  skippedUnknownSubject: number;
  skippedUserAlreadyRevoked: number;
  attestationsConfirmed: number;
  toBlock: number;
  transitionsCreated: number;
}> {
  const network = getNetworkById(args.networkId);
  if (!(network?.enabled && network.contracts.identityRegistry)) {
    throw new Error(
      `Chain validity ingress is not configured for ${args.networkId}`
    );
  }

  const client = createNetworkPublicClient(network);

  const currentBlock = Number(await client.getBlockNumber());
  const cursor = await getIdentityValiditySourceCursor("chain", args.networkId);
  const fromBlock =
    args.fromBlock ??
    (cursor?.lastSeenBlockNumber !== null &&
    cursor?.lastSeenBlockNumber !== undefined
      ? cursor.lastSeenBlockNumber + 1
      : Math.max(0, currentBlock - MAX_BLOCK_RANGE));
  const toBlock = Math.min(currentBlock, fromBlock + MAX_BLOCK_RANGE - 1);

  if (toBlock < fromBlock) {
    return {
      networkId: args.networkId,
      fromBlock,
      toBlock,
      eventsSeen: 0,
      attestationsConfirmed: 0,
      transitionsCreated: 0,
      skippedDuplicate: 0,
      skippedUnknownAttestation: 0,
      skippedUnknownSubject: 0,
      skippedUserAlreadyRevoked: 0,
      cursorAdvancedTo: cursor?.lastSeenBlockNumber ?? null,
    };
  }

  const [attestationLogs, revocationLogs] = await Promise.all([
    client.getLogs({
      address: network.contracts.identityRegistry as `0x${string}`,
      event: IDENTITY_ATTESTED_EVENT,
      fromBlock: BigInt(fromBlock),
      toBlock: BigInt(toBlock),
    }),
    client.getLogs({
      address: network.contracts.identityRegistry as `0x${string}`,
      event: IDENTITY_REVOKED_EVENT,
      fromBlock: BigInt(fromBlock),
      toBlock: BigInt(toBlock),
    }),
  ]);

  let attestationsConfirmed = 0;
  let transitionsCreated = 0;
  let skippedDuplicate = 0;
  let skippedUnknownAttestation = 0;
  let skippedUnknownSubject = 0;
  let skippedUserAlreadyRevoked = 0;

  const orderedLogs = [
    ...attestationLogs.map((log) => ({ kind: "attested" as const, log })),
    ...revocationLogs.map((log) => ({ kind: "revoked" as const, log })),
  ].sort((left, right) => compareLogPosition(left.log, right.log));

  const registry = network.contracts.identityRegistry as `0x${string}`;
  interface RegistryIssuance {
    chainAttestationId: string;
    commitment: string;
  }
  const activeIssuances = new Map<string, RegistryIssuance | null>();
  let eventBlock: bigint | null = null;
  let latestAttestationId: bigint | undefined;

  for (const { kind, log } of orderedLogs) {
    const wallet = log.args.user;
    if (!wallet || log.blockNumber === null || log.transactionHash === null) {
      continue;
    }
    if (eventBlock !== log.blockNumber) {
      eventBlock = log.blockNumber;
      activeIssuances.clear();
      latestAttestationId = undefined;
    }
    const walletKey = wallet.toLowerCase();
    const previousBlock = log.blockNumber > 0n ? log.blockNumber - 1n : 0n;
    const blockNumber = getLogBlockNumber(log);

    if (kind === "attested") {
      // The registry assigns globally increasing IDs in log order, including
      // attestations this deployment did not issue.
      latestAttestationId ??= await client.readContract({
        abi: identityRegistryAbi,
        address: registry,
        functionName: "latestAttestationId",
        blockNumber: previousBlock,
      });
      latestAttestationId += 1n;
      const tx = await client.getTransaction({ hash: log.transactionHash });
      const call = decodeAttestationCall(tx, registry, wallet);
      if (!call) {
        activeIssuances.set(walletKey, null);
        skippedUnknownAttestation += 1;
        continue;
      }
      const chainAttestationId = String(latestAttestationId);
      activeIssuances.set(walletKey, {
        chainAttestationId,
        commitment: call.commitment,
      });
      const attestation = await getRegistryIssuance({
        networkId: args.networkId,
        walletAddress: wallet,
        commitment: call.commitment,
        chainAttestationId,
      });
      if (!attestation) {
        skippedUnknownAttestation += 1;
        continue;
      }
      const result = await recordChainAttestationConfirmed({
        attestation,
        chainAttestationId,
        commitment: call.commitment,
        blockNumber,
        txHash: log.transactionHash,
        consent: call.consent,
      });
      if (result.eventCreated) {
        if (result.status === "confirmed") {
          attestationsConfirmed += 1;
        } else {
          transitionsCreated += 1;
        }
      } else {
        skippedDuplicate += 1;
      }
      continue;
    }

    let issuance = activeIssuances.get(walletKey);
    if (issuance === undefined) {
      const read = {
        abi: identityRegistryAbi,
        address: registry,
        args: [wallet] as const,
        blockNumber: previousBlock,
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
    const attestation = await getRegistryIssuance({
      networkId: args.networkId,
      walletAddress: wallet,
      ...issuance,
    });
    if (!attestation) {
      skippedUnknownSubject += 1;
      continue;
    }
    const sourceEventId = getLogSourceEventId(log);
    const occurredAt = new Date().toISOString();

    try {
      const outcome = await db.transaction(async (tx) => {
        const snapshot = await getIdentityValiditySnapshot(
          attestation.userId,
          tx
        );
        await tx
          .update(blockchainAttestations)
          .set({
            status: "revoked",
            revokedAt: occurredAt,
            chainAttestationId: issuance.chainAttestationId,
            updatedAt: occurredAt,
          })
          .where(eq(blockchainAttestations.id, attestation.id))
          .run();

        if (snapshot?.validityStatus === "revoked") {
          return "already_revoked";
        }
        if (
          !attestation.issuedVerificationId ||
          snapshot?.effectiveVerificationId !== attestation.issuedVerificationId
        ) {
          return "historical";
        }

        await tx
          .update(identityBundles)
          .set({
            nullifierSeed: null,
            updatedAt: occurredAt,
          })
          .where(eq(identityBundles.userId, attestation.userId))
          .run();
        const recorded = await recordValidityTransition({
          executor: tx,
          userId: attestation.userId,
          verificationId: attestation.issuedVerificationId,
          eventKind: "revoked",
          source: "chain",
          sourceEventId,
          sourceNetwork: args.networkId,
          sourceBlockNumber: blockNumber,
          occurredAt,
          reason: "blockchain_attestation_revoked",
          bundleSnapshot: {
            effectiveVerificationId: null,
            freshnessCheckedAt: snapshot.freshnessCheckedAt ?? null,
            verificationExpiresAt: snapshot.verificationExpiresAt ?? null,
            validityStatus: "revoked",
            revokedAt: occurredAt,
            revokedBy: "chain",
            revokedReason: "blockchain_attestation_revoked",
          },
        });
        if (!recorded) {
          tx.rollback();
        }
        return "transition";
      });
      if (outcome === "transition") {
        transitionsCreated += 1;
      } else if (outcome === "already_revoked") {
        skippedUserAlreadyRevoked += 1;
      }
    } catch (error) {
      if (error instanceof TransactionRollbackError) {
        skippedDuplicate += 1;
      } else {
        throw error;
      }
    }
  }

  const block =
    toBlock === 0
      ? null
      : await client.getBlock({ blockNumber: BigInt(toBlock) });

  await upsertIdentityValiditySourceCursor({
    source: "chain",
    network: args.networkId,
    cursor: String(toBlock),
    lastSeenBlockNumber: toBlock,
    lastSeenBlockHash: block?.hash ?? null,
  });

  return {
    networkId: args.networkId,
    fromBlock,
    toBlock,
    eventsSeen: attestationLogs.length + revocationLogs.length,
    attestationsConfirmed,
    transitionsCreated,
    skippedDuplicate,
    skippedUnknownAttestation,
    skippedUnknownSubject,
    skippedUserAlreadyRevoked,
    cursorAdvancedTo: toBlock,
  };
}
