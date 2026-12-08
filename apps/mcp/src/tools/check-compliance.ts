import { type McpServer, requireScopes } from "@modelcontextprotocol/server";
import { z } from "zod";
import { config } from "../config.js";
import { withToolAuth } from "../runtime/auth-context.js";
import { zentityFetch } from "../services/zentity-api.js";

const validityStatusSchema = z.enum([
  "pending",
  "verified",
  "failed",
  "revoked",
  "stale",
]);
const complianceTierSchema = z.number().int().min(0).max(3);
const complianceStateSchema = z.object({
  validityStatus: validityStatusSchema,
  complianceTier: complianceTierSchema,
});
const attestationNetworksSchema = complianceStateSchema.extend({
  networks: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      attestation: z
        .object({
          confirmedAt: z.string().nullable(),
          explorerUrl: z.string().optional(),
          status: z.string(),
        })
        .nullable(),
    })
  ),
});
const attestationResponseSchema = z.object({
  result: z.object({ data: attestationNetworksSchema }),
});

const networkSchema = z.object({
  id: z.string(),
  name: z.string(),
  attested: z.boolean(),
  transactionConfirmed: z.boolean(),
  status: z.string().nullable(),
  explorerUrl: z.string().nullable(),
});

const complianceOutputSchema = complianceStateSchema.extend({
  attested: z.boolean(),
  transactionConfirmed: z.boolean(),
  lastAttestation: z.string().nullable(),
  networks: z.array(networkSchema),
});

function toComplianceOutput({
  networks,
  validityStatus,
  complianceTier,
}: z.infer<typeof attestationNetworksSchema>): z.infer<
  typeof complianceOutputSchema
> {
  const currentlyCompliant =
    validityStatus === "verified" && complianceTier > 0;
  const mapped = networks.map((network) => {
    const transactionConfirmed = network.attestation?.status === "confirmed";
    return {
      id: network.id,
      name: network.name,
      attested: transactionConfirmed && currentlyCompliant,
      transactionConfirmed,
      status: network.attestation?.status ?? null,
      explorerUrl: network.attestation?.explorerUrl ?? null,
    };
  });
  const confirmedAt = networks
    .map((network) =>
      network.attestation?.status === "confirmed"
        ? network.attestation.confirmedAt
        : null
    )
    .filter((value): value is string => value !== null)
    .sort();
  const transactionConfirmed = mapped.some(
    (network) => network.transactionConfirmed
  );

  return {
    attested: transactionConfirmed && currentlyCompliant,
    transactionConfirmed,
    validityStatus,
    complianceTier,
    lastAttestation: confirmedAt.at(-1) ?? null,
    networks: mapped,
  };
}

export function registerCheckComplianceTool(server: McpServer): void {
  server.registerTool(
    "check_compliance",
    {
      title: "Check Compliance",
      description:
        "Check the user's current compliance tier, identity validity, and on-chain transaction confirmations by network.",
      inputSchema: z.object({
        network: z
          .string()
          .optional()
          .describe("Filter by blockchain network (e.g. 'sepolia')"),
      }),
      outputSchema: complianceOutputSchema,
      scopeChallenge: requireScopes("openid", "compliance:read"),
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    withToolAuth(server, async ({ network }) => {
      const response = await zentityFetch(
        `${config.zentityUrl}/api/trpc/attestation.networks`
      );

      if (!response.ok) {
        const text = await response.text();
        throw new Error(
          `Failed to fetch attestation status: ${response.status} ${text}`
        );
      }

      const {
        result: { data },
      } = attestationResponseSchema.parse(await response.json());
      const { networks } = data;
      const selected = network
        ? networks.filter((candidate) => candidate.id === network)
        : networks;
      if (network && selected.length === 0) {
        throw new Error(
          `Unknown network "${network}". Available networks: ${networks.map((candidate) => candidate.id).join(", ")}`
        );
      }

      const structuredContent = toComplianceOutput({
        ...data,
        networks: selected,
      });
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(structuredContent, null, 2),
          },
        ],
        structuredContent,
      };
    })
  );
}
