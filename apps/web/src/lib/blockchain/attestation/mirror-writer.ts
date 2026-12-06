import "server-only";

import type { Address } from "viem";
import type { RegistrarCall, RegistrarClient } from "./registrar-transaction";

import { identityRegistryMirrorAbi } from "@zentity/contracts";
import { encodeFunctionData } from "viem";

export async function readMirrorState(
  client: RegistrarClient,
  registry: Address,
  wallet: Address,
  blockHash: `0x${string}`
) {
  const read = {
    address: registry,
    abi: identityRegistryMirrorAbi,
    args: [wallet] as const,
    blockHash,
    requireCanonical: true,
  };
  const generation = await client.readContract({
    ...read,
    functionName: "currentComplianceGeneration",
  });
  const level =
    generation === 0n
      ? null
      : await client.readContract({
          ...read,
          functionName: "currentLevel",
        });
  return { generation, level };
}

export function compareMirrorState(
  registry: Address,
  wallet: Address,
  actual: Awaited<ReturnType<typeof readMirrorState>>,
  desiredLevel: number | null,
  recordedGeneration?: string | null
): RegistrarCall | null {
  const { generation, level } = actual;
  if (desiredLevel !== null && desiredLevel > 0) {
    if (
      generation !== 0n &&
      String(generation) === recordedGeneration &&
      level === desiredLevel
    ) {
      return null;
    }
    return {
      to: registry,
      data: encodeFunctionData({
        abi: identityRegistryMirrorAbi,
        functionName: "recordCompliance",
        args: [wallet, desiredLevel],
      }),
    };
  }

  return generation === 0n
    ? null
    : {
        to: registry,
        data: encodeFunctionData({
          abi: identityRegistryMirrorAbi,
          functionName: "revokeAttestationForGeneration",
          args: [wallet, generation],
        }),
      };
}
