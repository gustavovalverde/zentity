import "server-only";

import type { Address, Chain, Hex } from "viem";

import { and, eq, max } from "drizzle-orm";
import {
  createWalletClient,
  http,
  keccak256,
  parseTransaction,
  publicActions,
  TransactionNotFoundError,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { env } from "@/env";
import { db } from "@/lib/db/connection";
import { registrarTransactions } from "@/lib/db/schema/identity";
import { logger } from "@/lib/logging/logger";

import { toHexPrefixed } from "./providers";

const FEE_BUMP_INTERVAL_BLOCKS = 12n;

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

type Reservation = typeof registrarTransactions.$inferSelect;
interface Fees {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

function signRegistrarTransaction(
  client: RegistrarClient,
  call: {
    to: Address | null | undefined;
    data: Hex | undefined;
    gas: bigint;
  } & Fees,
  nonce: number
) {
  return client.account.signTransaction({
    type: "eip1559",
    chainId: client.chain.id,
    to: call.to,
    data: call.data,
    gas: call.gas,
    nonce,
    maxFeePerGas: call.maxFeePerGas,
    maxPriorityFeePerGas: call.maxPriorityFeePerGas,
  });
}

function feeCap() {
  return BigInt(env.REGISTRAR_MAX_FEE_PER_GAS_WEI);
}

function bumpedFee(previous: bigint, cap: bigint) {
  const raised = (previous * 5n + 3n) / 4n;
  const next = raised > previous ? raised : previous + 1n;
  return next > cap ? cap : next;
}

async function rebroadcastIfAbsent(
  client: RegistrarClient,
  pending: Reservation
) {
  const address = pending.registrar as Address;
  const pendingNonce = await client.getTransactionCount({
    address,
    blockTag: "pending",
  });
  if (pendingNonce > pending.nonce) {
    // An older transaction may occupy the nonce while this signed replacement is still unsent.
    const hash = keccak256(pending.signedTransaction);
    try {
      await client.getTransaction({ hash });
      return;
    } catch (error) {
      if (!(error instanceof TransactionNotFoundError)) {
        throw error;
      }
    }
    const latestNonce = await client.getTransactionCount({
      address,
      blockTag: "latest",
    });
    if (latestNonce > pending.nonce) {
      return;
    }
  }
  await client.sendRawTransaction({
    serializedTransaction: pending.signedTransaction,
  });
}

async function resumeReservation(
  client: RegistrarClient,
  pending: Reservation,
  finalizedBlock: bigint
) {
  const address = pending.registrar as Address;
  if (
    finalizedBlock < BigInt(pending.feeSetAtBlock) + FEE_BUMP_INTERVAL_BLOCKS ||
    client.account.address.toLowerCase() !== pending.registrar
  ) {
    await rebroadcastIfAbsent(client, pending);
    return;
  }

  const latestNonce = await client.getTransactionCount({
    address,
    blockTag: "latest",
  });
  if (latestNonce > pending.nonce) {
    return;
  }

  const previous = parseTransaction(pending.signedTransaction);
  if (
    previous.type !== "eip1559" ||
    previous.gas === undefined ||
    previous.maxFeePerGas === undefined ||
    previous.maxPriorityFeePerGas === undefined
  ) {
    throw new Error("Registrar reservation lacks EIP-1559 fees");
  }
  const cap = feeCap();
  const maxFeePerGas = bumpedFee(previous.maxFeePerGas, cap);
  const maxPriorityFeePerGas = bumpedFee(previous.maxPriorityFeePerGas, cap);
  if (
    maxFeePerGas <= previous.maxFeePerGas ||
    maxPriorityFeePerGas <= previous.maxPriorityFeePerGas
  ) {
    logger.error(
      {
        chainId: pending.chainId,
        registrar: pending.registrar,
        walletAddress: pending.walletAddress,
        nonce: pending.nonce,
      },
      "Registrar reservation reached its fee cap"
    );
    await rebroadcastIfAbsent(client, pending);
    return;
  }

  const signed = await signRegistrarTransaction(
    client,
    {
      to: previous.to,
      data: previous.data,
      gas: previous.gas,
      maxFeePerGas,
      maxPriorityFeePerGas,
    },
    pending.nonce
  );
  const updated = await db
    .update(registrarTransactions)
    .set({ signedTransaction: signed, feeSetAtBlock: Number(finalizedBlock) })
    .where(
      and(
        eq(registrarTransactions.chainId, pending.chainId),
        eq(registrarTransactions.registrar, pending.registrar),
        eq(registrarTransactions.walletAddress, pending.walletAddress),
        eq(registrarTransactions.nonce, pending.nonce),
        eq(registrarTransactions.signedTransaction, pending.signedTransaction)
      )
    )
    .run();
  if (updated.rowsAffected) {
    await client.sendRawTransaction({ serializedTransaction: signed });
  }
}

export function submitRegistrarCall(
  client: RegistrarClient,
  wallet: Address,
  finalizedBlock: bigint,
  call: RegistrarCall
) {
  return reconcileRegistrarAccount(client, wallet, finalizedBlock, () =>
    Promise.resolve(call)
  );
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
      await resumeReservation(client, pending, finalizedBlock);
      return null;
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
  if (request && request.maxFeePerGas > feeCap()) {
    throw new Error("Estimated registrar fee exceeds its configured cap");
  }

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
    if (!(request && call)) {
      return null;
    }

    const reserved = await tx
      .select({ nonce: max(registrarTransactions.nonce) })
      .from(registrarTransactions)
      .where(signer)
      .get();
    const nonce = Math.max(request.nonce, (reserved?.nonce ?? -1) + 1);
    const signed = await signRegistrarTransaction(
      client,
      { ...request, ...call },
      nonce
    );
    await tx
      .insert(registrarTransactions)
      .values({
        chainId: client.chain.id,
        registrar,
        walletAddress,
        nonce,
        feeSetAtBlock: Number(finalizedBlock),
        signedTransaction: signed,
      })
      .run();
    return signed;
  });

  return signedTransaction
    ? await client.sendRawTransaction({
        serializedTransaction: signedTransaction,
      })
    : null;
}
