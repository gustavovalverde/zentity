import { createHash } from "node:crypto";

import { numberToBytes } from "viem";

import { computeFreshnessDeadline } from "../../identity/validity/freshness-deadline";

export interface VerifiedCircuit {
  circuitId: string;
  circuitVersion: string;
  proofHash: string;
  publicInputsHash: string;
  verificationKeyHash: string;
}

type Verifier =
  | { library: "@aztec/bb.js" | "@aztec-foundation/bb.js"; version: string }
  | { contract: string; chainId: number; blockHash: string };

export function hashVerifierInputs(
  proof: Uint8Array,
  publicInputs: readonly string[]
): Pick<VerifiedCircuit, "proofHash" | "publicInputsHash"> {
  const publicInputsHash = createHash("sha256");
  for (const input of publicInputs) {
    // Barretenberg and Solidity both consume ordered 32-byte big-endian fields.
    publicInputsHash.update(numberToBytes(BigInt(input), { size: 32 }));
  }
  return {
    proofHash: createHash("sha256").update(proof).digest("hex"),
    publicInputsHash: publicInputsHash.digest("hex"),
  };
}

export function recordProofVerification(
  verifier: Verifier,
  circuits: VerifiedCircuit[]
) {
  const verifiedAt = new Date().toISOString();
  return {
    version: 2 as const,
    proofSystem: "UltraHonk" as const,
    verifier,
    circuits,
    verifiedAt,
    expiresAt: computeFreshnessDeadline(verifiedAt),
  };
}

type CurrentProofVerificationEvidence = ReturnType<
  typeof recordProofVerification
>;

export type ProofVerificationEvidence =
  | CurrentProofVerificationEvidence
  | (Omit<CurrentProofVerificationEvidence, "circuits" | "version"> & {
      version: 1;
      circuits: Omit<VerifiedCircuit, "publicInputsHash">[];
    });
