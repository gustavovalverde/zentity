import "server-only";

import type { Address, Chain, Hex } from "viem";

import { and, eq, max } from "drizzle-orm";
import { createWalletClient, http, publicActions } from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { db } from "@/lib/db/connection";
import { registrarTransactions } from "@/lib/db/schema/identity";

import { toHexPrefixed } from "./providers";

export function createRegistrarClient(
  chain: Chain,
  rpcUrl: string,
  key: string
) {
  return createWalletClient({
    chain,
    transport: http(rpcUrl),
    account: privateKeyToAccount(toHexPrefixed(key)),
  }).extend(publicActions);
}

export type RegistrarClient = ReturnType<typeof createRegistrarClient>;

export interface RegistrarCall {
  data: Hex;
  to: Address;
}

export async function reconcileRegistrarAccount(
  client: RegistrarClient,
  wallet: Address,
  finalizedBlock: bigint,
  compare: () => Promise<RegistrarCall | null>
) {
  const registrar = client.account.address.toLowerCase();
  const walletAddress = wallet.toLowerCase();
  const signer = and(
    eq(registrarTransactions.chainId, client.chain.id),
    eq(registrarTransactions.registrar, registrar)
  );
  const target = and(
    eq(registrarTransactions.chainId, client.chain.id),
    eq(registrarTransactions.walletAddress, walletAddress)
  );
  const pending = await db
    .select()
    .from(registrarTransactions)
    .where(target)
    .get();
  if (pending) {
    const finalizedNonce = await client.getTransactionCount({
      address: pending.registrar as Address,
      blockNumber: finalizedBlock,
    });
    if (finalizedNonce <= pending.nonce) {
      const pendingNonce = await client.getTransactionCount({
        address: pending.registrar as Address,
        blockTag: "pending",
      });
      if (pendingNonce <= pending.nonce) {
        // Recover an interrupted broadcast using the same signed transaction and nonce.
        await client.sendRawTransaction({
          serializedTransaction: pending.signedTransaction,
        });
      }
      return;
    }
  }

  const call = await compare();
  const request = call
    ? await client.prepareTransactionRequest({
        ...call,
        account: client.account,
        type: "eip1559",
      })
    : null;
  const signedTransaction = await db.transaction(async (tx) => {
    const current = await tx
      .select()
      .from(registrarTransactions)
      .where(target)
      .get();
    if (
      current?.nonce !== pending?.nonce ||
      current?.registrar !== pending?.registrar
    ) {
      return null;
    }
    if (pending) {
      await tx.delete(registrarTransactions).where(target).run();
    }
    if (!request) {
      return null;
    }

    const reserved = await tx
      .select({ nonce: max(registrarTransactions.nonce) })
      .from(registrarTransactions)
      .where(signer)
      .get();
    const nonce = Math.max(request.nonce, (reserved?.nonce ?? -1) + 1);
    const signed = await client.account.signTransaction({
      type: "eip1559",
      chainId: client.chain.id,
      to: request.to,
      data: request.data,
      gas: request.gas,
      nonce,
      maxFeePerGas: request.maxFeePerGas,
      maxPriorityFeePerGas: request.maxPriorityFeePerGas,
    });
    await tx
      .insert(registrarTransactions)
      .values({
        chainId: client.chain.id,
        registrar,
        walletAddress,
        nonce,
        signedTransaction: signed,
      })
      .run();
    return signed;
  });

  if (signedTransaction) {
    await client.sendRawTransaction({
      serializedTransaction: signedTransaction,
    });
  }
}
