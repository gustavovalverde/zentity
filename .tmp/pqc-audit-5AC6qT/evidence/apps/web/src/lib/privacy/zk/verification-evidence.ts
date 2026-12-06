import { computeFreshnessDeadline } from "@/lib/identity/validity/freshness-deadline";

export interface VerifiedCircuit {
  circuitId: string;
  circuitVersion: string;
  proofHash: string;
  verificationKeyHash: string;
}

type Verifier =
  | { library: "@aztec/bb.js" | "@aztec-foundation/bb.js"; version: string }
  | { contract: string; chainId: number; blockHash: string };

export function recordProofVerification(
  verifier: Verifier,
  circuits: VerifiedCircuit[]
) {
  const verifiedAt = new Date().toISOString();
  return {
    version: 1 as const,
    proofSystem: "UltraHonk" as const,
    verifier,
    circuits,
    verifiedAt,
    expiresAt: computeFreshnessDeadline(verifiedAt),
  };
}

export type ProofVerificationEvidence = ReturnType<
  typeof recordProofVerification
>;
