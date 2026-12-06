import "server-only";

import type { Address, Hash } from "viem";

import {
  compliantErc20Abi,
  identityRegistryAbi,
  identityRegistryMirrorAbi,
} from "@zentity/contracts";
import {
  and,
  desc,
  eq,
  inArray,
  isNotNull,
  isNull,
  or,
  sql,
} from "drizzle-orm";
import { encodeFunctionData } from "viem";
import { baseSepolia } from "viem/chains";

import {
  assertFinalizedHead,
  observeFinalizedHead,
} from "@/lib/blockchain/attestation/finalized-head";
import { compareMirrorState } from "@/lib/blockchain/attestation/mirror-writer";
import {
  createRegistrarClient,
  type RegistrarClient,
  reconcileRegistrarAccount,
  submitRegistrarCall,
} from "@/lib/blockchain/attestation/registrar-transaction";
import {
  getBaseSepoliaMirrorConfig,
  getEnabledNetworks,
  getViemChain,
} from "@/lib/blockchain/networks";
import { db } from "@/lib/db/connection";
import { getCurrentMirrorComplianceLevel } from "@/lib/db/queries/attestation";
import { isoTimestampNow } from "@/lib/db/schema/auth";
import {
  blockchainAttestations,
  registrarMintReservations,
  registrarTransactions,
} from "@/lib/db/schema/identity";
import { logError } from "@/lib/logging/error-logger";

interface RegistryAccount {
  networkId: string;
  registryAddress: Address;
  walletAddress: Address;
}

interface FinalizedBlock {
  hash: Hash;
  number: bigint;
}

interface MirrorCandidate {
  chainId: number;
  height: bigint;
  id: string;
}

interface MirrorObservation {
  generation: bigint;
  height: bigint;
}

const revocable = [
  "revocation_pending",
  "revoked",
  "calldata_mismatch",
] as const;

export async function reconcileRegistryAccount(
  client: RegistrarClient,
  block: FinalizedBlock,
  account: RegistryAccount,
  readMirror?: (wallet: Address) => Promise<MirrorObservation>
): Promise<MirrorCandidate | null> {
  const { registryAddress, walletAddress } = account;
  await observeFinalizedHead(client.chain.id, block.number);
  const scope = and(
    eq(blockchainAttestations.networkId, account.networkId),
    eq(blockchainAttestations.chainId, client.chain.id),
    eq(blockchainAttestations.registryAddress, registryAddress.toLowerCase()),
    sql`lower(${blockchainAttestations.walletAddress}) = ${walletAddress.toLowerCase()}`,
    isNotNull(blockchainAttestations.chainAttestationId)
  );
  const read = {
    address: registryAddress,
    abi: identityRegistryAbi,
    args: [walletAddress] as const,
    blockHash: block.hash,
    requireCanonical: true,
  };
  const rows = await db
    .select()
    .from(blockchainAttestations)
    .where(scope)
    .all();
  if (
    rows.some(
      (row) =>
        row.blockNumber === null || BigInt(row.blockNumber) > block.number
    )
  ) {
    throw new Error("Finalized registry view predates an issuance");
  }

  const activeId = await client.readContract({
    ...read,
    functionName: "currentAttestationId",
  });
  const active = rows.find(
    (row) => row.chainAttestationId === String(activeId)
  );
  const detached = rows.filter(
    (row) => row.userId === null && row.chainAttestationId !== String(activeId)
  );
  const mirror =
    detached.length && readMirror
      ? await readMirror(walletAddress).catch((error: unknown) => {
          logError(error, { path: "validity.detached-mirror-observation" });
          return undefined;
        })
      : undefined;

  const candidate = await db.transaction(async (tx) => {
    await assertFinalizedHead(client.chain.id, block.number, tx);
    if (mirror) {
      await assertFinalizedHead(baseSepolia.id, mirror.height, tx);
    }
    for (const row of rows) {
      if (row.id === active?.id) {
        continue;
      }
      const id = eq(blockchainAttestations.id, row.id);
      if (row.status === "confirmed") {
        await tx
          .update(blockchainAttestations)
          .set({ status: "superseded" })
          .where(and(id, eq(blockchainAttestations.status, "confirmed")))
          .run();
      } else if (row.status === "revocation_pending") {
        await tx
          .update(blockchainAttestations)
          .set({ status: "revoked", revokedAt: isoTimestampNow })
          .where(
            and(id, eq(blockchainAttestations.status, "revocation_pending"))
          )
          .run();
      } else if (row.status === "calldata_mismatch" && !row.revokedAt) {
        await tx
          .update(blockchainAttestations)
          .set({ revokedAt: isoTimestampNow })
          .where(id)
          .run();
      }
    }

    for (const row of detached) {
      if (readMirror && !mirror) {
        continue;
      }
      const current = await tx
        .select({ generation: blockchainAttestations.mirrorGeneration })
        .from(blockchainAttestations)
        .where(eq(blockchainAttestations.id, row.id))
        .get();
      const inFlight = await tx
        .select({ id: registrarTransactions.id })
        .from(registrarTransactions)
        .where(
          and(
            eq(registrarTransactions.mirrorIssuanceId, row.id),
            isNull(registrarTransactions.settledAt)
          )
        )
        .get();
      if (readMirror && inFlight) {
        continue;
      }
      if (mirror && mirror.generation !== 0n) {
        if (current?.generation === String(mirror.generation)) {
          continue;
        }
        if (!current?.generation) {
          const successor = await tx
            .select({ id: blockchainAttestations.id })
            .from(blockchainAttestations)
            .where(
              and(
                sql`lower(${blockchainAttestations.walletAddress}) = ${walletAddress.toLowerCase()}`,
                eq(
                  blockchainAttestations.mirrorGeneration,
                  String(mirror.generation)
                )
              )
            )
            .get();
          if (!successor) {
            continue;
          }
        }
      }
      await tx
        .delete(blockchainAttestations)
        .where(
          and(
            eq(blockchainAttestations.id, row.id),
            isNull(blockchainAttestations.userId)
          )
        )
        .run();
    }

    if (!active) {
      return null;
    }
    const current = await tx
      .select({ status: blockchainAttestations.status })
      .from(blockchainAttestations)
      .where(eq(blockchainAttestations.id, active.id))
      .get();
    return current?.status === "confirmed"
      ? { id: active.id, chainId: client.chain.id, height: block.number }
      : null;
  });

  await reconcileRegistrarAccount(
    client,
    walletAddress,
    block.number,
    async () => {
      if (!active) {
        return null;
      }
      const current = await db
        .select({ id: blockchainAttestations.id })
        .from(blockchainAttestations)
        .where(
          and(
            eq(blockchainAttestations.id, active.id),
            inArray(blockchainAttestations.status, revocable)
          )
        )
        .get();
      if (!current) {
        return null;
      }
      await client.simulateContract({
        ...read,
        functionName: "revokeIdentityForAttestation",
        args: [walletAddress, activeId],
      });
      return {
        to: registryAddress,
        data: encodeFunctionData({
          abi: read.abi,
          functionName: "revokeIdentityForAttestation",
          args: [walletAddress, activeId],
        }),
      };
    }
  );

  return candidate;
}

export async function reconcileMirrorAccount(
  client: RegistrarClient,
  registry: Address,
  block: FinalizedBlock,
  wallet: Address,
  candidates: MirrorCandidate[]
) {
  await reconcileRegistrarAccount(client, wallet, block.number, async () => {
    for (const candidate of candidates) {
      await assertFinalizedHead(candidate.chainId, candidate.height);
    }
    const desired = candidates.length
      ? await db
          .select()
          .from(blockchainAttestations)
          .where(
            and(
              inArray(
                blockchainAttestations.id,
                candidates.map(({ id }) => id)
              ),
              eq(blockchainAttestations.status, "confirmed")
            )
          )
          .orderBy(
            desc(blockchainAttestations.confirmedAt),
            desc(blockchainAttestations.id)
          )
          .get()
      : null;
    const level = desired?.userId
      ? await getCurrentMirrorComplianceLevel(desired.userId)
      : null;
    const call = await compareMirrorState(
      client,
      registry,
      wallet,
      block.hash,
      level,
      desired?.mirrorGeneration
    );
    for (const candidate of candidates) {
      await assertFinalizedHead(candidate.chainId, candidate.height);
    }
    return call && level !== null && desired
      ? { ...call, mirrorIssuanceId: desired.id }
      : call;
  });
}

function pendingRegistrarAccounts(client: RegistrarClient) {
  return db
    .select({ address: registrarTransactions.walletAddress })
    .from(registrarTransactions)
    .where(
      and(
        eq(registrarTransactions.chainId, client.chain.id),
        isNull(registrarTransactions.settledAt)
      )
    )
    .orderBy(registrarTransactions.nonce)
    .all();
}

async function reconcileMints(
  client: RegistrarClient,
  networkId: string,
  block: FinalizedBlock
) {
  const pending = await db
    .select()
    .from(registrarMintReservations)
    .where(
      and(
        eq(registrarMintReservations.networkId, networkId),
        eq(registrarMintReservations.chainId, client.chain.id),
        eq(registrarMintReservations.status, "pending")
      )
    )
    .orderBy(registrarMintReservations.createdAt)
    .all();
  for (const mint of pending) {
    try {
      await submitRegistrarCall(
        client,
        mint.walletAddress as Address,
        block.number,
        {
          to: mint.tokenAddress,
          data: encodeFunctionData({
            abi: compliantErc20Abi,
            functionName: "mint",
            args: [mint.walletAddress as Address, BigInt(mint.amount)],
          }),
          mintReservationId: mint.id,
        }
      );
    } catch (error) {
      logError(error, {
        path: "validity.mint-reconciliation",
        operation: networkId,
      });
    }
  }
}

async function reconcileNetwork(
  network: ReturnType<typeof getEnabledNetworks>[number],
  candidates: Map<string, MirrorCandidate[]>,
  uncertain: Set<string>,
  readMirror: ((wallet: Address) => Promise<MirrorObservation>) | undefined
) {
  if (!network.registrarPrivateKey) {
    throw new Error(`Registrar key unavailable for ${network.id}`);
  }
  const client = createRegistrarClient(
    getViemChain(network.chainId),
    network.rpcUrl,
    network.registrarPrivateKey
  );
  const accounts = await db
    .selectDistinct({
      registryAddress: blockchainAttestations.registryAddress,
      walletAddress: sql<Address>`lower(${blockchainAttestations.walletAddress})`,
    })
    .from(blockchainAttestations)
    .where(
      and(
        eq(blockchainAttestations.networkId, network.id),
        eq(blockchainAttestations.chainId, network.chainId),
        isNotNull(blockchainAttestations.chainAttestationId),
        or(
          inArray(blockchainAttestations.status, revocable),
          eq(blockchainAttestations.status, "confirmed")
        )
      )
    )
    .all();
  const outstanding = await pendingRegistrarAccounts(client);
  const block = await client.getBlock({
    blockTag: network.id === "hardhat" ? "latest" : "finalized",
  });
  await observeFinalizedHead(client.chain.id, block.number);
  const processed = new Set<string>();
  for (const account of accounts) {
    if (account.registryAddress) {
      processed.add(account.walletAddress);
      try {
        const candidate = await reconcileRegistryAccount(
          client,
          block,
          {
            ...account,
            registryAddress: account.registryAddress as Address,
            networkId: network.id,
          },
          readMirror
        );
        if (candidate) {
          const current = candidates.get(account.walletAddress) ?? [];
          candidates.set(account.walletAddress, [...current, candidate]);
        }
      } catch (error) {
        uncertain.add(account.walletAddress);
        logError(error, {
          path: "validity.registry-reconciliation",
          operation: network.id,
        });
      }
    }
  }
  for (const { address } of outstanding) {
    if (!processed.has(address)) {
      try {
        await reconcileRegistrarAccount(
          client,
          address as Address,
          block.number,
          () => Promise.resolve(null)
        );
      } catch (error) {
        logError(error, {
          path: "validity.registrar-reservation",
          operation: network.id,
        });
      }
    }
  }
  await reconcileMints(client, network.id, block);
}

async function runReconciliation() {
  const config = getBaseSepoliaMirrorConfig();
  const mirrorClient =
    config &&
    createRegistrarClient(
      baseSepolia,
      config.rpcUrl,
      config.registrarPrivateKey
    );
  const registry = config?.contracts.identityRegistryMirror as
    | Address
    | undefined;
  let mirrorHead: Promise<FinalizedBlock> | undefined;
  function getMirrorHead() {
    if (!mirrorClient) {
      throw new Error("Mirror registrar is unavailable");
    }
    mirrorHead ??= mirrorClient
      .getBlock({ blockTag: "finalized" })
      .then(async (block) => {
        await observeFinalizedHead(baseSepolia.id, block.number);
        return block;
      });
    return mirrorHead;
  }
  const readMirror =
    mirrorClient && registry
      ? async (wallet: Address) => {
          const block = await getMirrorHead();
          const generation = await mirrorClient.readContract({
            address: registry,
            abi: identityRegistryMirrorAbi,
            functionName: "currentComplianceGeneration",
            args: [wallet],
            blockHash: block.hash,
            requireCanonical: true,
          });
          return { generation, height: block.number };
        }
      : undefined;

  const candidates = new Map<string, MirrorCandidate[]>();
  const uncertain = new Set<string>();
  let registryUnavailable = false;
  for (const network of getEnabledNetworks()) {
    try {
      await reconcileNetwork(network, candidates, uncertain, readMirror);
    } catch (error) {
      registryUnavailable = true;
      logError(error, {
        path: "validity.registry-reconciliation",
        operation: network.id,
      });
    }
  }
  if (!(mirrorClient && registry) || registryUnavailable) {
    return;
  }
  try {
    const observed = await db
      .selectDistinct({
        address: sql<Address>`lower(${blockchainAttestations.walletAddress})`,
      })
      .from(blockchainAttestations)
      .where(isNotNull(blockchainAttestations.chainAttestationId))
      .all();
    const outstanding = await pendingRegistrarAccounts(mirrorClient);
    const wallets = new Set(
      [...observed, ...outstanding].map(({ address }) => address)
    );
    const block = await getMirrorHead();
    for (const address of wallets) {
      if (uncertain.has(address)) {
        continue;
      }
      try {
        await reconcileMirrorAccount(
          mirrorClient,
          registry,
          block,
          address as Address,
          candidates.get(address) ?? []
        );
      } catch (error) {
        logError(error, { path: "validity.mirror-reconciliation" });
      }
    }
  } catch (error) {
    logError(error, { path: "validity.mirror-reconciliation" });
  }
}

let reconciliation: Promise<void> | undefined;

export function reconcileChainState(): Promise<void> {
  reconciliation ??= runReconciliation().finally(() => {
    reconciliation = undefined;
  });
  return reconciliation;
}
