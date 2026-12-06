import "server-only";

import type { Address, EIP1193RequestFn, Hash, Hex } from "viem";

import { identityRegistryAbi } from "@zentity/contracts";
import { and, eq, ne } from "drizzle-orm";
import { parseAbiItem } from "viem";
import { recoverAuthorizationAddress } from "viem/utils";

import {
  assertFinalizedHead,
  observeFinalizedHead,
} from "@/lib/blockchain/attestation/finalized-head";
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
  supersedeOlderIssuances,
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
  await observeFinalizedHead(network.chainId, finalBlock.number);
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

  const activeIssuances = new Map<string, string | null>();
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
      activeIssuances.set(walletKey, chainAttestationId);
      const event = { blockHash, transactionHash, logIndex };
      const evidence = await readIssuanceEvidence(
        client,
        registry,
        wallet,
        receipt.attestationId,
        event,
        attestationLogs
      );
      observations.push({
        kind,
        scope: { ...scope, walletAddress: wallet },
        binding: {
          chainAttestationId,
          blockHash,
          txHash: transactionHash,
          blockNumber: Number(log.blockNumber),
          ...evidence.binding,
        },
        consent: evidence.consent,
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
      const id = await client.readContract({
        ...read,
        functionName: "currentAttestationId",
      });
      issuance = id === 0n ? null : String(id);
    }
    activeIssuances.set(walletKey, null);
    if (!issuance) {
      skippedUnknownSubject += 1;
      continue;
    }
    const revocation = {
      ...scope,
      chainAttestationId: issuance,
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
    await assertFinalizedHead(network.chainId, finalBlock.number, tx);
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
        await supersedeOlderIssuances(
          observation.scope,
          observation.binding.chainAttestationId,
          observation.binding.blockNumber,
          tx
        );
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

interface TraceCall {
  calls?: TraceCall[];
  error?: string;
  from: Address;
  input: Hex;
  to?: Address;
}

function findTracedPermits(
  frame: TraceCall,
  registry: Address,
  wallet: Address
): NonNullable<ReturnType<typeof decodeAttestationCall>>[] {
  if (frame.error) {
    return [];
  }
  const permit =
    frame.to?.toLowerCase() === registry.toLowerCase() &&
    frame.from.toLowerCase() === wallet.toLowerCase()
      ? decodeAttestationCall(frame.input)
      : null;
  return [
    ...(permit ? [permit] : []),
    ...(frame.calls ?? []).flatMap((call) =>
      findTracedPermits(call, registry, wallet)
    ),
  ];
}

async function readIssuanceEvidence(
  client: ReturnType<typeof createNetworkPublicClient>,
  registry: Address,
  wallet: Address,
  attestationId: bigint,
  event: { blockHash: Hash; transactionHash: Hash; logIndex: number },
  logs: (ChainLogMetadata & {
    args: { user?: Address };
    blockHash: Hash | null;
  })[]
): Promise<{
  binding: Pick<AttestationReceipt, "commitment" | "calldataDigest" | "permit">;
  consent: OnChainConsentReceipt | null;
}> {
  const [transaction, walletCode] = await Promise.all([
    client.getTransaction({ hash: event.transactionHash }),
    client.getCode({
      address: wallet,
      blockHash: event.blockHash,
      requireCanonical: true,
    }),
  ]);
  const direct =
    (!walletCode || walletCode === "0x") && transaction.type !== "eip7702"
      ? decodeAttestationCall(transaction.input)
      : null;
  if (
    direct &&
    !(await walletAuthorizationInBlock(client, event.blockHash, wallet))
  ) {
    return {
      binding: {
        commitment: direct.commitment,
        calldataDigest: direct.calldataDigest,
        permit: direct,
      },
      consent: direct.consent,
    };
  }
  const state = {
    address: registry,
    abi: identityRegistryAbi,
    args: [wallet] as const,
    blockHash: event.blockHash,
    requireCanonical: true,
  };
  if (
    (await client.readContract({
      ...state,
      functionName: "currentAttestationId",
    })) === attestationId
  ) {
    const commitment = await client.readContract({
      ...state,
      functionName: "proofSetHashes",
    });
    return { binding: { commitment, calldataDigest: null }, consent: null };
  }

  // A later call can overwrite this wallet's commitment before the end of the block.
  const request = client.request as EIP1193RequestFn<
    [
      {
        Method: "debug_traceTransaction";
        Parameters: [Hash, { tracer: "callTracer" }];
        ReturnType: TraceCall;
      },
    ]
  >;
  const trace = await request({
    method: "debug_traceTransaction",
    params: [event.transactionHash, { tracer: "callTracer" }],
  });
  const permits = findTracedPermits(trace, registry, wallet);
  const related = logs
    .filter(
      (log) =>
        log.transactionHash === event.transactionHash &&
        log.blockHash === event.blockHash &&
        log.args.user?.toLowerCase() === wallet.toLowerCase()
    )
    .sort(compareLogPosition);
  const permit =
    permits[related.findIndex((log) => log.logIndex === event.logIndex)];
  if (!permit || permits.length !== related.length) {
    throw new Error("Trace does not resolve the registry issuance commitment");
  }
  return {
    binding: { commitment: permit.commitment, calldataDigest: null, permit },
    consent: null,
  };
}

async function walletAuthorizationInBlock(
  client: ReturnType<typeof createNetworkPublicClient>,
  blockHash: Hash,
  wallet: Address
) {
  const block = await client.getBlock({ blockHash, includeTransactions: true });
  for (const transaction of block.transactions ?? []) {
    if (transaction.type === "eip7702") {
      for (const authorization of transaction.authorizationList) {
        const signer = await recoverAuthorizationAddress({
          authorization,
        }).catch(() => undefined);
        if (signer?.toLowerCase() === wallet.toLowerCase()) {
          return true;
        }
      }
    }
  }
  return false;
}

type ChainRevocation = RegistryWallet & {
  id: string;
  blockNumber: number | null;
  occurredAt: string;
  chainAttestationId: string;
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
  if (
    revocation.blockNumber === null ||
    attestation.blockNumber === null ||
    revocation.blockNumber < attestation.blockNumber
  ) {
    throw new Error("Finalized registry revocation predates its issuance");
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
