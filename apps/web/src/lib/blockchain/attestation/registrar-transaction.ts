import "server-only";

import type { Address, Chain, Hex } from "viem";

import {
  compliantErc20Abi,
  identityRegistryMirrorAbi,
} from "@zentity/contracts";
import { and, eq, isNull, max } from "drizzle-orm";
import {
  BaseError,
  createWalletClient,
  encodeAbiParameters,
  http,
  keccak256,
  maxUint64,
  parseTransaction,
  publicActions,
  stringToHex,
  TransactionNotFoundError,
  TransactionReceiptNotFoundError,
  toFunctionSelector,
  zeroHash,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

import { env } from "@/env";
import { type DbExecutor, db } from "@/lib/db/connection";
import { isoTimestampNow } from "@/lib/db/schema/auth";
import {
  blockchainAttestations,
  type RegistrarVariant,
  registrarMintReservations,
  registrarTransactions,
} from "@/lib/db/schema/identity";
import { logError } from "@/lib/logging/error-logger";
import { logger } from "@/lib/logging/logger";

import { assertFinalizedHead, observeFinalizedHead } from "./finalized-head";
import { toHexPrefixed } from "./providers";

const FEE_BUMP_INTERVAL_BLOCKS = 12n;
const UNDERPRICED_TRANSACTION = /underpriced|replacement fee too low/i;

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
  mintReservationId?: string;
  mirrorIssuanceId?: string;
  mirrorSourceHeights?: NonNullable<Reservation["mirrorSourceHeights"]>;
  to: Address;
  validateReservation?: (tx: DbExecutor) => Promise<void>;
}

type Reservation = typeof registrarTransactions.$inferSelect;

async function signVariant(
  client: RegistrarClient,
  call: {
    to: Address | null | undefined;
    data: Hex | undefined;
    gas: bigint;
    maxFeePerGas: bigint;
    maxPriorityFeePerGas: bigint;
  },
  nonce: number,
  height: bigint
): Promise<RegistrarVariant> {
  const signedTransaction = await client.account.signTransaction({
    type: "eip1559",
    chainId: client.chain.id,
    to: call.to,
    data: call.data,
    gas: call.gas,
    nonce,
    maxFeePerGas: call.maxFeePerGas,
    maxPriorityFeePerGas: call.maxPriorityFeePerGas,
  });
  return {
    hash: keccak256(signedTransaction),
    signedTransaction,
    feeSetAtBlock: Number(height),
    status: "signed",
  };
}

function feeCap() {
  return BigInt(env.REGISTRAR_MAX_FEE_PER_GAS_WEI);
}

function bumpedFee(previous: bigint) {
  const quarter = (previous * 5n + 3n) / 4n;
  const replacementMinimum = (previous * 11n) / 10n + 1n;
  return quarter > replacementMinimum ? quarter : replacementMinimum;
}

async function saveVariants(
  reservation: Reservation,
  variants: RegistrarVariant[]
) {
  return await db
    .update(registrarTransactions)
    .set({ variants, revision: reservation.revision + 1 })
    .where(
      and(
        eq(registrarTransactions.id, reservation.id),
        eq(registrarTransactions.revision, reservation.revision),
        isNull(registrarTransactions.settledAt)
      )
    )
    .returning()
    .get();
}

async function markVariant(
  reservation: Reservation,
  variant: RegistrarVariant,
  status: RegistrarVariant["status"]
) {
  if (variant.status !== status) {
    await saveVariants(
      reservation,
      reservation.variants.map((attempt) =>
        attempt.hash === variant.hash ? { ...attempt, status } : attempt
      )
    );
  }
}

async function broadcastVariant(
  client: RegistrarClient,
  pending: Reservation,
  variant: RegistrarVariant,
  height: bigint
) {
  await assertFinalizedHead(client.chain.id, height);
  try {
    const hash = await client.sendRawTransaction({
      serializedTransaction: variant.signedTransaction,
    });
    await markVariant(pending, variant, "accepted");
    return hash;
  } catch (error) {
    if (
      !(error instanceof Error && UNDERPRICED_TRANSACTION.test(error.message))
    ) {
      throw error;
    }
    await markVariant(pending, variant, "rejected");
    return null;
  }
}

async function recoverVariant(
  client: RegistrarClient,
  pending: Reservation,
  height: bigint
) {
  const variant = pending.variants.findLast(
    (attempt) => attempt.status !== "rejected"
  );
  if (!variant) {
    return;
  }
  try {
    await client.getTransaction({ hash: variant.hash });
    await markVariant(pending, variant, "accepted");
    return;
  } catch (error) {
    if (!(error instanceof TransactionNotFoundError)) {
      throw error;
    }
  }
  const address = pending.registrar as Address;
  if (
    (await client.getTransactionCount({ address, blockTag: "latest" })) <=
    pending.nonce
  ) {
    await broadcastVariant(client, pending, variant, height);
  }
}

async function resumeReservation(
  client: RegistrarClient,
  pending: Reservation,
  height: bigint
) {
  const variant = pending.variants.at(-1);
  if (!variant) {
    throw new Error("Registrar reservation has no signed variant");
  }
  if (
    height < BigInt(variant.feeSetAtBlock) + FEE_BUMP_INTERVAL_BLOCKS ||
    client.account.address.toLowerCase() !== pending.registrar
  ) {
    await recoverVariant(client, pending, height);
    return;
  }
  const address = pending.registrar as Address;
  if (
    (await client.getTransactionCount({ address, blockTag: "latest" })) >
    pending.nonce
  ) {
    return;
  }

  const previous = parseTransaction(variant.signedTransaction);
  if (
    previous.type !== "eip1559" ||
    previous.gas === undefined ||
    previous.maxFeePerGas === undefined ||
    previous.maxPriorityFeePerGas === undefined
  ) {
    throw new Error("Registrar reservation lacks EIP-1559 fees");
  }
  const maxFeePerGas = bumpedFee(previous.maxFeePerGas);
  const maxPriorityFeePerGas = bumpedFee(previous.maxPriorityFeePerGas);
  if (maxFeePerGas > feeCap() || maxPriorityFeePerGas > feeCap()) {
    logger.error(
      {
        chainId: pending.chainId,
        registrar: pending.registrar,
        walletAddress: pending.walletAddress,
        nonce: pending.nonce,
      },
      "Registrar reservation reached its fee cap"
    );
    await recoverVariant(client, pending, height);
    return;
  }
  const replacement = await signVariant(
    client,
    {
      to: previous.to,
      data: previous.data,
      gas: previous.gas,
      maxFeePerGas,
      maxPriorityFeePerGas,
    },
    pending.nonce,
    height
  );
  const updated = await saveVariants(pending, [
    ...pending.variants,
    replacement,
  ]);
  if (
    updated &&
    (await broadcastVariant(client, updated, replacement, height)) === null
  ) {
    const latest = await db
      .select()
      .from(registrarTransactions)
      .where(
        and(
          eq(registrarTransactions.id, pending.id),
          isNull(registrarTransactions.settledAt)
        )
      )
      .get();
    if (latest) {
      await recoverVariant(client, latest, height);
    }
  }
}

async function settledReceipt(
  client: RegistrarClient,
  pending: Reservation,
  height: bigint
) {
  for (const variant of pending.variants.toReversed()) {
    try {
      const receipt = await client.getTransactionReceipt({
        hash: variant.hash,
      });
      if (
        receipt.blockNumber <= height &&
        (await client.getBlock({ blockNumber: receipt.blockNumber })).hash ===
          receipt.blockHash
      ) {
        return receipt;
      }
    } catch (error) {
      if (!(error instanceof TransactionReceiptNotFoundError)) {
        throw error;
      }
    }
  }
  return null;
}

type MintReservation = typeof registrarMintReservations.$inferSelect;

export function mintIdForReservation(id: string): Hex {
  return keccak256(stringToHex(id));
}

function getMintReservation(id: string) {
  return db
    .select()
    .from(registrarMintReservations)
    .where(eq(registrarMintReservations.id, id))
    .get();
}

function readMintCommitment(
  client: RegistrarClient,
  mint: MintReservation,
  height: bigint
) {
  return client.readContract({
    address: mint.tokenAddress,
    abi: compliantErc20Abi,
    functionName: "processedMints",
    args: [mintIdForReservation(mint.id)],
    blockNumber: height,
  });
}

type MintOutcome =
  | { status: "succeeded"; minedHash: Hex | null }
  | {
      status: "failed";
      failureReason: string;
      mismatch?: { expected: Hex; observed: Hex };
    };

function mintOutcomeFromCommitment(
  mint: MintReservation,
  observed: Hex,
  minedHash: Hex | null = null
): MintOutcome | null {
  if (observed === zeroHash) {
    return null;
  }
  const expected = keccak256(
    encodeAbiParameters(
      [{ type: "address" }, { type: "uint256" }],
      [mint.walletAddress as Address, BigInt(mint.amount)]
    )
  );
  if (observed === expected) {
    return { status: "succeeded", minedHash };
  }
  return {
    status: "failed",
    failureReason: "The finalized mint payload does not match the reservation.",
    mismatch: { expected, observed },
  };
}

async function recordMintOutcome(
  tx: DbExecutor,
  id: string,
  outcome: MintOutcome
) {
  const values =
    outcome.status === "succeeded"
      ? outcome
      : {
          status: outcome.status,
          failureReason: outcome.failureReason,
        };
  const result = await tx
    .update(registrarMintReservations)
    .set(values)
    .where(
      and(
        eq(registrarMintReservations.id, id),
        eq(registrarMintReservations.status, "pending")
      )
    )
    .run();
  if (result.rowsAffected && outcome.status === "failed" && outcome.mismatch) {
    logger.error(
      { mintReservationId: id, ...outcome.mismatch },
      "Mint payload commitment mismatch"
    );
  }
}

async function checkMintBeforeSigning(
  client: RegistrarClient,
  mint: MintReservation,
  height: bigint
) {
  const observed = await readMintCommitment(client, mint, height);
  let outcome = mintOutcomeFromCommitment(mint, observed);
  if (!outcome) {
    const supply = await client.readContract({
      address: mint.tokenAddress,
      abi: compliantErc20Abi,
      functionName: "totalSupply",
      blockNumber: height,
    });
    if (supply + BigInt(mint.amount) <= maxUint64) {
      return true;
    }
    outcome = {
      status: "failed",
      failureReason: "Mint exceeds the finalized token supply cap.",
    };
  }
  const terminal = outcome;
  await db.transaction(async (tx) => {
    await assertFinalizedHead(client.chain.id, height, tx);
    const open = await tx
      .select({ id: registrarTransactions.id })
      .from(registrarTransactions)
      .where(
        and(
          eq(registrarTransactions.mintReservationId, mint.id),
          isNull(registrarTransactions.settledAt)
        )
      )
      .get();
    if (!open) {
      await recordMintOutcome(tx, mint.id, terminal);
    }
  });
  return false;
}

async function settleReservation(
  client: RegistrarClient,
  pending: Reservation,
  height: bigint
) {
  const receipt = await settledReceipt(client, pending, height);
  const outcome = receipt?.status ?? "externally_consumed";
  const mint = pending.mintReservationId
    ? await getMintReservation(pending.mintReservationId)
    : null;
  const mintOutcome =
    mint?.status === "pending"
      ? mintOutcomeFromCommitment(
          mint,
          await readMintCommitment(client, mint, height),
          receipt?.status === "success" ? receipt.transactionHash : null
        )
      : null;
  let generation: string | null = null;
  if (pending.mirrorIssuanceId && receipt?.status === "success") {
    const original = pending.variants[0];
    const to = original && parseTransaction(original.signedTransaction).to;
    if (!to) {
      throw new Error("Mirror registrar reservation has no destination");
    }
    try {
      const observed = await client.readContract({
        address: to,
        abi: identityRegistryMirrorAbi,
        functionName: "currentComplianceGeneration",
        args: [pending.walletAddress as Address],
        blockHash: receipt.blockHash,
        requireCanonical: true,
      });
      generation = String(observed);
    } catch (error) {
      logError(error, {
        path: "validity.registrar-mirror-generation",
        operation: pending.id,
      });
    }
  }
  await db.transaction(async (tx) => {
    await assertFinalizedHead(client.chain.id, height, tx);
    const settled = await tx
      .update(registrarTransactions)
      .set({ settledAt: isoTimestampNow, settlementOutcome: outcome })
      .where(
        and(
          eq(registrarTransactions.id, pending.id),
          eq(registrarTransactions.revision, pending.revision),
          isNull(registrarTransactions.settledAt)
        )
      )
      .run();
    if (!settled.rowsAffected) {
      return;
    }
    if (mint && mintOutcome) {
      await recordMintOutcome(tx, mint.id, mintOutcome);
    }
    if (pending.mirrorIssuanceId && generation !== null) {
      await tx
        .update(blockchainAttestations)
        .set({ mirrorGeneration: generation })
        .where(eq(blockchainAttestations.id, pending.mirrorIssuanceId))
        .run();
    }
  });
  return outcome;
}

const SUPPLY_CAP_SELECTOR = toFunctionSelector("TotalSupplyOverflow()");
function isSupplyCapError(error: unknown) {
  const matches = (cause: unknown) =>
    cause instanceof Error &&
    (cause.message.includes("TotalSupplyOverflow") ||
      cause.message.includes(SUPPLY_CAP_SELECTOR));
  return (
    matches(error) ||
    (error instanceof BaseError && Boolean(error.walk(matches)))
  );
}

export function submitRegistrarCall(
  client: RegistrarClient,
  wallet: Address,
  height: bigint,
  call: RegistrarCall
) {
  return reconcileRegistrarAccount(client, wallet, height, () =>
    Promise.resolve(call)
  ).catch(async (error: unknown) => {
    if (call.mintReservationId && !isSupplyCapError(error)) {
      const fallback =
        error instanceof Error ? error.message : "Mint preparation failed";
      const message =
        error instanceof BaseError ? error.shortMessage : fallback;
      const reason =
        message.split("\n")[0]?.slice(0, 300) || "Mint preparation failed";
      await failUnsignedMint(call.mintReservationId, reason);
    }
    throw error;
  });
}

async function prepareRegistrarCall(
  client: RegistrarClient,
  call: RegistrarCall
) {
  const request = await client.prepareTransactionRequest({
    to: call.to,
    data: call.data,
    account: client.account,
    type: "eip1559",
  });
  if (request.maxFeePerGas > feeCap()) {
    throw new Error("Estimated registrar fee exceeds its configured cap");
  }
  return request;
}

async function failUnsignedMint(mintReservationId: string, reason: string) {
  await db.transaction(async (tx) => {
    const signed = await tx
      .select({ id: registrarTransactions.id })
      .from(registrarTransactions)
      .where(eq(registrarTransactions.mintReservationId, mintReservationId))
      .get();
    if (!signed) {
      await tx
        .update(registrarMintReservations)
        .set({ status: "failed", failureReason: reason })
        .where(
          and(
            eq(registrarMintReservations.id, mintReservationId),
            eq(registrarMintReservations.status, "pending")
          )
        )
        .run();
    }
  });
}

export async function reconcileRegistrarAccount(
  client: RegistrarClient,
  wallet: Address,
  height: bigint,
  compare: () => Promise<RegistrarCall | null>
) {
  await observeFinalizedHead(client.chain.id, height);
  const registrar = client.account.address.toLowerCase();
  const walletAddress = wallet.toLowerCase();
  const signer = and(
    eq(registrarTransactions.chainId, client.chain.id),
    eq(registrarTransactions.registrar, registrar)
  );
  const target = and(
    eq(registrarTransactions.chainId, client.chain.id),
    eq(registrarTransactions.walletAddress, walletAddress),
    isNull(registrarTransactions.settledAt)
  );
  const pending = await db
    .select()
    .from(registrarTransactions)
    .where(target)
    .get();
  if (pending) {
    const finalizedNonce = await client.getTransactionCount({
      address: pending.registrar as Address,
      blockNumber: height,
    });
    if (finalizedNonce <= pending.nonce) {
      await resumeReservation(client, pending, height);
      return null;
    }
    const outcome = await settleReservation(client, pending, height);
    if (pending.mintReservationId || outcome === "externally_consumed") {
      return null;
    }
  }

  const call = await compare();
  if (!call) {
    return null;
  }
  if (call.mintReservationId) {
    const mint = await getMintReservation(call.mintReservationId);
    if (
      mint?.status !== "pending" ||
      !(await checkMintBeforeSigning(client, mint, height))
    ) {
      return null;
    }
  }
  const request = await prepareRegistrarCall(client, call);
  const reserved = await db.transaction(async (tx) => {
    await assertFinalizedHead(client.chain.id, height, tx);
    if (await tx.select().from(registrarTransactions).where(target).get()) {
      return null;
    }
    if (call.mintReservationId) {
      const open = await tx
        .select({ id: registrarMintReservations.id })
        .from(registrarMintReservations)
        .where(
          and(
            eq(registrarMintReservations.id, call.mintReservationId),
            eq(registrarMintReservations.status, "pending")
          )
        )
        .get();
      if (!open) {
        return null;
      }
    }
    const last = await tx
      .select({ nonce: max(registrarTransactions.nonce) })
      .from(registrarTransactions)
      .where(signer)
      .get();
    const nonce = Math.max(request.nonce, (last?.nonce ?? -1) + 1);
    await call.validateReservation?.(tx);
    const variant = await signVariant(
      client,
      { ...request, ...call },
      nonce,
      height
    );
    const reservation = await tx
      .insert(registrarTransactions)
      .values({
        chainId: client.chain.id,
        registrar,
        walletAddress,
        nonce,
        variants: [variant],
        mintReservationId: call.mintReservationId,
        mirrorIssuanceId: call.mirrorIssuanceId,
        mirrorSourceHeights: call.mirrorSourceHeights,
      })
      .returning()
      .get();
    return { reservation, variant };
  });
  return reserved
    ? broadcastVariant(client, reserved.reservation, reserved.variant, height)
    : null;
}
