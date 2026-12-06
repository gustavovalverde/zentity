import "server-only";

import { identityRegistryAbi } from "@zentity/contracts";
import {
  and,
  asc,
  eq,
  exists,
  gt,
  ne,
  sql,
  TransactionRollbackError,
} from "drizzle-orm";
import { parseAbiItem } from "viem";

import {
  decodeAttestationCall,
  readAttestationReceipt,
} from "@/lib/blockchain/attestation/providers";
import {
  createNetworkPublicClient,
  getNetworkById,
} from "@/lib/blockchain/networks";
import { db } from "@/lib/db/connection";
import {
  bindAttestationReceipt,
  getRegistryIssuance,
  getRegistryIssuanceBySubmission,
  getRegistryIssuanceByTransaction,
  holdRegistryIssuance,
} from "@/lib/db/queries/attestation";
import { retireHumanityCredentials } from "@/lib/db/queries/humanity";
import {
  getIdentityValiditySnapshot,
  getIdentityValiditySourceCursor,
  upsertIdentityValiditySourceCursor,
} from "@/lib/db/queries/identity-validity";
import {
  blockchainAttestations,
  heldChainRevocations,
  identityBundles,
  identityVerifications,
} from "@/lib/db/schema/identity";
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
  heldRevocations: number;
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
  const registry =
    network.contracts.identityRegistry.toLowerCase() as `0x${string}`;
  const registryKey = `${network.chainId}:${registry}`;
  const cursorKey = `${network.id}:${registryKey}`;
  const replayed = await replayReconciledRevocations(network.id, client);

  const currentBlock = Number(await client.getBlockNumber());
  const cursor = await getIdentityValiditySourceCursor("chain", cursorKey);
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
      transitionsCreated: replayed,
      skippedDuplicate: 0,
      skippedUnknownAttestation: 0,
      skippedUnknownSubject: 0,
      heldRevocations: 0,
      skippedUserAlreadyRevoked: 0,
      cursorAdvancedTo: cursor?.lastSeenBlockNumber ?? null,
    };
  }

  const [attestationLogs, revocationLogs] = await Promise.all([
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
  let transitionsCreated = replayed;
  let skippedDuplicate = 0;
  let skippedUnknownAttestation = 0;
  let skippedUnknownSubject = 0;
  let heldRevocations = 0;
  let skippedUserAlreadyRevoked = 0;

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
      const tx = await client.getTransaction({ hash: log.transactionHash });
      const call = decodeAttestationCall(tx, registry, wallet);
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
      const scope = {
        networkId: args.networkId,
        chainId: network.chainId,
        registryAddress: registry,
        walletAddress: wallet,
      };
      const attestation =
        (await getRegistryIssuanceByTransaction(scope, transactionHash)) ??
        (await getRegistryIssuance({
          ...scope,
          commitment: call.commitment,
          chainAttestationId,
        })) ??
        (await getRegistryIssuanceBySubmission(scope, tx));
      if (
        !attestation ||
        (attestation.permitDeadline !== null &&
          attestation.permitDeadline !== call.deadline)
      ) {
        if (attestation?.txHash && attestation.txHash !== transactionHash) {
          await holdRegistryIssuance(attestation.id, "receipt_unmatched");
        }
        skippedUnknownAttestation += 1;
        continue;
      }
      const result = await recordChainAttestationConfirmed({
        attestation,
        chainAttestationId,
        commitment: call.commitment,
        blockNumber: receipt.blockNumber ?? null,
        txHash: transactionHash,
        consent: call.consent,
        transaction: tx,
      });
      if (result.status === "unmatched") {
        skippedUnknownAttestation += 1;
      } else if (result.eventCreated) {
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
    const revocation = {
      id: `${registryKey}:${getLogSourceEventId(log)}`,
      networkId: args.networkId,
      chainId: network.chainId,
      registryAddress: registry,
      walletAddress: wallet.toLowerCase(),
      blockNumber,
      occurredAt: new Date().toISOString(),
      chainAttestationId: issuance?.chainAttestationId ?? null,
      commitment: issuance?.commitment ?? null,
    };
    if (!issuance) {
      skippedUnknownSubject += 1;
      continue;
    }
    const outcome = await applyRegistryRevocation(
      { ...revocation, ...issuance },
      client
    );
    if (outcome === "unknown") {
      skippedUnknownSubject += 1;
      continue;
    }
    if (outcome === "held") {
      const queued = await db
        .insert(heldChainRevocations)
        .values(revocation)
        .onConflictDoNothing()
        .run();
      if (queued.rowsAffected) {
        logger.warn(
          {
            networkId: args.networkId,
            blockNumber,
            sourceEventId: revocation.id,
          },
          "Chain revocation held for reconciliation"
        );
      }
      heldRevocations += 1;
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

  const previousCursor = cursor?.lastSeenBlockNumber ?? -1;
  if (toBlock >= previousCursor) {
    const block =
      toBlock === 0
        ? null
        : await client.getBlock({ blockNumber: BigInt(toBlock) });

    await upsertIdentityValiditySourceCursor({
      source: "chain",
      network: cursorKey,
      cursor: String(toBlock),
      lastSeenBlockNumber: toBlock,
      lastSeenBlockHash: block?.hash ?? null,
    });
  }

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
    heldRevocations,
    skippedUserAlreadyRevoked,
    cursorAdvancedTo: Math.max(previousCursor, toBlock),
  };
}

type ChainRevocation = typeof heldChainRevocations.$inferSelect & {
  chainAttestationId: string;
  commitment: string;
};

async function readSavedIssuanceReceipt(
  client: ReturnType<typeof createNetworkPublicClient>,
  revocation: ChainRevocation,
  txHash: string,
  permitDeadline: number | null
) {
  const registry = revocation.registryAddress as `0x${string}`;
  const status = await readAttestationReceipt(
    client,
    registry,
    txHash,
    revocation.walletAddress
  );
  if (!status.confirmed || status.attestationId === undefined) {
    return null;
  }
  const transaction = await client.getTransaction({
    hash: txHash as `0x${string}`,
  });
  const call = decodeAttestationCall(
    transaction,
    registry,
    revocation.walletAddress
  );
  if (
    !call ||
    call.commitment !== revocation.commitment ||
    (permitDeadline !== null && call.deadline !== permitDeadline)
  ) {
    return null;
  }
  return {
    txHash,
    commitment: call.commitment,
    chainAttestationId: String(status.attestationId),
    blockNumber: status.blockNumber ?? null,
    transaction,
  };
}

async function applyRegistryRevocation(
  revocation: ChainRevocation,
  client: ReturnType<typeof createNetworkPublicClient>
): Promise<
  | "transition"
  | "already_revoked"
  | "historical"
  | "duplicate"
  | "held"
  | "unknown"
> {
  const candidate = await getRegistryIssuance(revocation);
  const receipt =
    candidate?.txHash && !candidate.chainAttestationId
      ? await readSavedIssuanceReceipt(
          client,
          revocation,
          candidate.txHash,
          candidate.permitDeadline
        )
      : null;
  try {
    return await db.transaction(async (tx) => {
      let attestation = await getRegistryIssuance(revocation, tx);
      if (!attestation?.issuedVerificationId) {
        return "unknown";
      }
      if (!attestation.chainAttestationId) {
        const pinned =
          receipt &&
          receipt.chainAttestationId === revocation.chainAttestationId &&
          attestation.id === candidate?.id &&
          attestation.txHash === receipt.txHash
            ? await bindAttestationReceipt(attestation, receipt, {}, tx)
            : null;
        if (!pinned) {
          await holdRegistryIssuance(attestation.id, "receipt_unmatched", tx);
          return "held";
        }
        attestation = pinned;
      }
      const snapshot = await getIdentityValiditySnapshot(
        attestation.userId,
        tx
      );

      const verificationId = attestation.issuedVerificationId;
      if (!verificationId) {
        return "unknown";
      }

      const alreadyRevoked = !snapshot || snapshot.validityStatus === "revoked";
      const historical =
        alreadyRevoked || snapshot.effectiveVerificationId !== verificationId;

      const updated = await tx
        .update(blockchainAttestations)
        .set({
          status: "revoked",
          revokedAt: revocation.occurredAt,
          reconciliationReason: null,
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
        !(
          updated.rowsAffected ||
          (historical && attestation.status === "revoked")
        )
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
        revokedRegistryIssuanceId: attestation.id,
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
        tx.rollback();
      }
      if (alreadyRevoked) {
        return "already_revoked";
      }
      return historical ? "historical" : "transition";
    });
  } catch (error) {
    if (error instanceof TransactionRollbackError) {
      return "duplicate";
    }
    throw error;
  }
}

export function listHeldChainRevocations(afterId?: string) {
  return db
    .select()
    .from(heldChainRevocations)
    .where(afterId ? gt(heldChainRevocations.id, afterId) : undefined)
    .orderBy(asc(heldChainRevocations.id))
    .limit(100)
    .all();
}

async function replayReconciledRevocations(
  networkId: string,
  client: ReturnType<typeof createNetworkPublicClient>
): Promise<number> {
  const resolved = db
    .select({ id: blockchainAttestations.id })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.networkId, heldChainRevocations.networkId),
        eq(blockchainAttestations.chainId, heldChainRevocations.chainId),
        eq(
          blockchainAttestations.registryAddress,
          heldChainRevocations.registryAddress
        ),
        sql`lower(${blockchainAttestations.walletAddress}) = ${heldChainRevocations.walletAddress}`,
        eq(
          blockchainAttestations.issuedCommitment,
          heldChainRevocations.commitment
        ),
        eq(
          blockchainAttestations.chainAttestationId,
          heldChainRevocations.chainAttestationId
        )
      )
    );
  const revocations = await db
    .select()
    .from(heldChainRevocations)
    .where(and(eq(heldChainRevocations.networkId, networkId), exists(resolved)))
    .limit(100)
    .all();

  let transitions = 0;
  for (const revocation of revocations) {
    const { chainAttestationId, commitment } = revocation;
    if (!(chainAttestationId && commitment)) {
      continue;
    }
    const observed = { ...revocation, chainAttestationId, commitment };
    if (await getRegistryIssuance(observed)) {
      const outcome = await applyRegistryRevocation(observed, client);
      if (outcome === "transition") {
        transitions += 1;
      }
      if (outcome !== "held") {
        await db
          .delete(heldChainRevocations)
          .where(eq(heldChainRevocations.id, revocation.id))
          .run();
      }
    }
  }
  return transitions;
}
