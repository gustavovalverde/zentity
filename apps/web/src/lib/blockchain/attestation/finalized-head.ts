import "server-only";

import { and, eq, lt } from "drizzle-orm";

import { type DbExecutor, db } from "@/lib/db/connection";
import { finalizedNetworkHeads } from "@/lib/db/schema/identity";

export async function assertFinalizedHead(
  chainId: number,
  height: bigint,
  executor: DbExecutor = db
): Promise<void> {
  const head = await executor
    .select()
    .from(finalizedNetworkHeads)
    .where(eq(finalizedNetworkHeads.chainId, chainId))
    .get();
  if (head && BigInt(head.blockNumber) > height) {
    throw new Error(
      `Finalized view for chain ${chainId} is behind height ${head.blockNumber}`
    );
  }
}

export async function observeFinalizedHead(
  chainId: number,
  height: bigint,
  executor: DbExecutor = db
): Promise<void> {
  const blockNumber = Number(height);
  await executor
    .insert(finalizedNetworkHeads)
    .values({ chainId, blockNumber })
    .onConflictDoUpdate({
      target: finalizedNetworkHeads.chainId,
      set: { blockNumber },
      setWhere: and(
        eq(finalizedNetworkHeads.chainId, chainId),
        lt(finalizedNetworkHeads.blockNumber, blockNumber)
      ),
    })
    .run();
  await assertFinalizedHead(chainId, height, executor);
}
