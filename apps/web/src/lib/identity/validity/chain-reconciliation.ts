import "server-only";

import type { Address, Hash } from "viem";

import { identityRegistryAbi } from "@zentity/contracts";
import { and, desc, eq, inArray, isNotNull, sql } from "drizzle-orm";
import { encodeFunctionData } from "viem";
import { baseSepolia } from "viem/chains";

import { compareMirrorState } from "@/lib/blockchain/attestation/mirror-writer";
import { isMissingGuardedRevocation } from "@/lib/blockchain/attestation/providers";
import {
  createRegistrarClient,
  type RegistrarClient,
  reconcileRegistrarAccount,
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
  registrarTransactions,
} from "@/lib/db/schema/identity";
import { logError } from "@/lib/logging/error-logger";

interface RegistryAccount {
  networkId: string;
  registryAddress: Address;
  walletAddress: Address;
}

const revocable = ["revocation_pending", "revoked"] as const;

export async function reconcileRegistryAccount(
  client: RegistrarClient,
  block: { hash: Hash; number: bigint },
  account: RegistryAccount
) {
  const { registryAddress, walletAddress } = account;
  await reconcileRegistrarAccount(
    client,
    walletAddress,
    block.number,
    async () => {
      const scope = and(
        eq(blockchainAttestations.networkId, account.networkId),
        eq(blockchainAttestations.chainId, client.chain.id),
        eq(blockchainAttestations.registryAddress, registryAddress),
        sql`lower(${blockchainAttestations.walletAddress}) = ${walletAddress}`
      );
      const read = {
        address: registryAddress,
        abi: identityRegistryAbi,
        args: [walletAddress] as const,
        blockHash: block.hash,
        requireCanonical: true,
      };
      const [activeId, commitment] = await Promise.all([
        client.readContract({ ...read, functionName: "currentAttestationId" }),
        client.readContract({ ...read, functionName: "proofSetHashes" }),
      ]);
      const active = and(
        eq(blockchainAttestations.chainAttestationId, String(activeId)),
        eq(blockchainAttestations.issuedCommitment, commitment)
      );
      const revoke =
        activeId !== 0n &&
        (await db
          .select({ id: blockchainAttestations.id })
          .from(blockchainAttestations)
          .where(
            and(
              scope,
              active,
              inArray(blockchainAttestations.status, revocable)
            )
          )
          .get());
      if (!revoke) {
        await db
          .update(blockchainAttestations)
          .set({
            status: "revoked",
            revokedAt: isoTimestampNow,
          })
          .where(
            and(
              scope,
              isNotNull(blockchainAttestations.chainAttestationId),
              eq(blockchainAttestations.status, "revocation_pending"),
              sql`not (${active})`
            )
          )
          .run();
        return null;
      }

      try {
        await client.simulateContract({
          ...read,
          functionName: "revokeIdentityForAttestation",
          args: [walletAddress, activeId],
        });
      } catch (error) {
        if (!isMissingGuardedRevocation(error)) {
          throw error;
        }
        // The older registry only exposes address-based revocation.
        const current = await client.readContract({
          address: registryAddress,
          abi: identityRegistryAbi,
          functionName: "currentAttestationId",
          args: [walletAddress],
        });
        return current === activeId
          ? {
              to: registryAddress,
              data: encodeFunctionData({
                abi: read.abi,
                functionName: "revokeIdentityFor",
                args: [walletAddress],
              }),
            }
          : null;
      }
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
}

export async function reconcileMirrorAccount(
  client: RegistrarClient,
  registry: Address,
  block: { hash: Hash; number: bigint },
  wallet: Address
) {
  await reconcileRegistrarAccount(client, wallet, block.number, async () => {
    const desired = await db
      .select({ userId: blockchainAttestations.userId })
      .from(blockchainAttestations)
      .where(
        and(
          sql`lower(${blockchainAttestations.walletAddress}) = ${wallet}`,
          eq(blockchainAttestations.status, "confirmed")
        )
      )
      .orderBy(
        desc(blockchainAttestations.confirmedAt),
        desc(blockchainAttestations.id)
      )
      .get();
    const level = desired
      ? await getCurrentMirrorComplianceLevel(desired.userId)
      : null;
    return compareMirrorState(client, registry, wallet, block.hash, level);
  });
}

function pendingRegistrarAccounts(client: RegistrarClient) {
  return db
    .select({ address: registrarTransactions.walletAddress })
    .from(registrarTransactions)
    .where(eq(registrarTransactions.chainId, client.chain.id))
    .orderBy(registrarTransactions.nonce)
    .all();
}

async function resumeRegistrarTransactions(
  client: RegistrarClient,
  block: { number: bigint },
  outstanding: { address: string }[],
  processed: Set<string>
) {
  for (const { address } of outstanding) {
    if (!processed.has(address)) {
      await reconcileRegistrarAccount(
        client,
        address as Address,
        block.number,
        () => Promise.resolve(null)
      );
    }
  }
}

async function reconcileNetwork(
  network: ReturnType<typeof getEnabledNetworks>[number]
) {
  const chain = getViemChain(network.chainId);
  if (!(chain && network.registrarPrivateKey)) {
    return;
  }
  const client = createRegistrarClient(
    chain,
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
        inArray(blockchainAttestations.status, revocable)
      )
    )
    .all();
  const outstanding = await pendingRegistrarAccounts(client);
  if (!(accounts.length || outstanding.length)) {
    return;
  }
  const block = await client.getBlock({
    blockTag: network.id === "hardhat" ? "latest" : "finalized",
  });
  const processed = new Set<string>();
  for (const account of accounts) {
    if (account.registryAddress) {
      processed.add(account.walletAddress);
      try {
        await reconcileRegistryAccount(client, block, {
          ...account,
          registryAddress: account.registryAddress as Address,
          networkId: network.id,
        });
      } catch (error) {
        logError(error, {
          path: "validity.registry-reconciliation",
          operation: network.id,
        });
      }
    }
  }
  await resumeRegistrarTransactions(client, block, outstanding, processed);
}

async function reconcileMirror() {
  const config = getBaseSepoliaMirrorConfig();
  if (!config) {
    return;
  }
  const client = createRegistrarClient(
    baseSepolia,
    config.rpcUrl,
    config.registrarPrivateKey
  );
  const wallets = await db
    .selectDistinct({
      address: sql<Address>`lower(${blockchainAttestations.walletAddress})`,
    })
    .from(blockchainAttestations)
    .where(isNotNull(blockchainAttestations.chainAttestationId))
    .all();
  const outstanding = await pendingRegistrarAccounts(client);
  if (!(wallets.length || outstanding.length)) {
    return;
  }
  const block = await client.getBlock({ blockTag: "finalized" });
  for (const { address } of wallets) {
    try {
      await reconcileMirrorAccount(
        client,
        config.contracts.identityRegistryMirror as Address,
        block,
        address
      );
    } catch (error) {
      logError(error, { path: "validity.mirror-reconciliation" });
    }
  }
  for (const { address } of outstanding) {
    if (!wallets.some((wallet) => wallet.address === address)) {
      await reconcileMirrorAccount(
        client,
        config.contracts.identityRegistryMirror as Address,
        block,
        address as Address
      );
    }
  }
}

let reconciliation: Promise<void> | undefined;

export function reconcileChainState(): Promise<void> {
  reconciliation ??= runReconciliation().finally(() => {
    reconciliation = undefined;
  });
  return reconciliation;
}

async function runReconciliation() {
  for (const network of getEnabledNetworks()) {
    try {
      await reconcileNetwork(network);
    } catch (error) {
      logError(error, {
        path: "validity.registry-reconciliation",
        operation: network.id,
      });
    }
  }
  try {
    await reconcileMirror();
  } catch (error) {
    logError(error, { path: "validity.mirror-reconciliation" });
  }
}
