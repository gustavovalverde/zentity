import "server-only";

import type { Address } from "viem";
import type { RegistrarCall, RegistrarClient } from "./registrar-transaction";

import { identityRegistryMirrorAbi } from "@zentity/contracts";
import { encodeFunctionData } from "viem";

import { isMissingGuardedRevocation } from "./providers";

export async function compareMirrorState(
  client: RegistrarClient,
  registry: Address,
  wallet: Address,
  blockHash: `0x${string}`,
  desiredLevel: number | null
): Promise<RegistrarCall | null> {
  const read = {
    address: registry,
    abi: identityRegistryMirrorAbi,
    args: [wallet] as const,
    blockHash,
    requireCanonical: true,
  };
  if (desiredLevel !== null) {
    const attested = await client.readContract({
      ...read,
      functionName: "isAttested",
    });
    if (
      attested &&
      (await client.readContract({ ...read, functionName: "currentLevel" })) ===
        desiredLevel
    ) {
      return null;
    }
    return {
      to: registry,
      data: encodeFunctionData({
        abi: read.abi,
        functionName: "recordCompliance",
        args: [wallet, desiredLevel],
      }),
    };
  }

  try {
    const generation = await client.readContract({
      ...read,
      functionName: "currentComplianceGeneration",
    });
    return generation === 0n
      ? null
      : {
          to: registry,
          data: encodeFunctionData({
            abi: read.abi,
            functionName: "revokeAttestationForGeneration",
            args: [wallet, generation],
          }),
        };
  } catch (error) {
    if (!isMissingGuardedRevocation(error)) {
      throw error;
    }
    // This contract revision exposes only address-based mirror revocation.
    return (await client.readContract({ ...read, functionName: "isAttested" }))
      ? {
          to: registry,
          data: encodeFunctionData({
            abi: read.abi,
            functionName: "revokeAttestation",
            args: [wallet],
          }),
        }
      : null;
  }
}
