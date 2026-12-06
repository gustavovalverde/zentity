import { createClient } from "@libsql/client";
import { z } from "zod";

const registrySchema = z.object({
  networkId: z.string().min(1),
  chainId: z.number().int().positive(),
  registryAddress: z
    .string()
    .regex(/^0x[0-9a-f]{40}$/i)
    .toLowerCase(),
});

async function main(): Promise<void> {
  const databaseUrl = process.env.TURSO_DATABASE_URL;
  if (!databaseUrl) {
    throw new Error("Set TURSO_DATABASE_URL to the database to backfill");
  }
  const registryArgs = process.argv[2];
  if (!registryArgs) {
    throw new Error("Pass the issuing registry mapping as a JSON array");
  }
  const registries = z
    .array(registrySchema)
    .min(1)
    .parse(JSON.parse(registryArgs));
  const scopes = new Set(
    registries.map(({ networkId, chainId }) => `${networkId}:${chainId}`)
  );
  if (scopes.size !== registries.length) {
    throw new Error(
      "Each network and chain must have exactly one issuing registry"
    );
  }
  const client = createClient({
    url: databaseUrl,
    authToken: process.env.TURSO_AUTH_TOKEN,
  });
  try {
    const results = await client.batch(
      registries.map(({ networkId, chainId, registryAddress }) => ({
        sql: `update blockchain_attestations set registry_address = ?
            where network_id = ? and chain_id = ? and registry_address is null`,
        args: [registryAddress, networkId, chainId],
      })),
      "write"
    );
    console.log(
      `Pinned ${results.reduce((total, result) => total + result.rowsAffected, 0)} issuances to their original registries`
    );
  } finally {
    client.close();
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
