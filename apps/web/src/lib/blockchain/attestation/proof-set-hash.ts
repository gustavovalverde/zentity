import "server-only";

import { and, eq, isNotNull } from "drizzle-orm";
import { encodeAbiParameters, keccak256 } from "viem";

import { db } from "@/lib/db/connection";
import { proofArtifacts } from "@/lib/db/schema/privacy";

export function bindAttestationIssuance(
  proofSetHash: `0x${string}`,
  issuanceId: string
): `0x${string}` {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "string" }],
      [proofSetHash, issuanceId]
    )
  );
}

/** Commits to the verification and its proof artifacts even when the proof set is empty. */
export async function computeProofSetHash(
  userId: string,
  verificationId: string
): Promise<`0x${string}`> {
  const rows = await db
    .select({ proofHash: proofArtifacts.proofHash })
    .from(proofArtifacts)
    .where(
      and(
        eq(proofArtifacts.userId, userId),
        eq(proofArtifacts.verificationId, verificationId),
        eq(proofArtifacts.verified, true),
        isNotNull(proofArtifacts.proofHash)
      )
    )
    .all();

  const sortedHashes = rows
    .map((r) => {
      const h = r.proofHash;
      return h.startsWith("0x") ? h : `0x${h}`;
    })
    .sort() as `0x${string}`[];

  return keccak256(
    encodeAbiParameters(
      [{ type: "string" }, { type: "string" }, { type: "bytes32[]" }],
      [userId, verificationId, sortedHashes]
    )
  );
}
