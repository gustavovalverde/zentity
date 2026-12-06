import "server-only";

import { z } from "zod";

import {
  cleanupExpiredKeys,
  rotateSigningKey,
} from "@/lib/auth/oidc/jwt-signer";
import { listRegistryReconciliationHolds } from "@/lib/db/queries/attestation";
import { listIdentityValiditySourceCursors } from "@/lib/db/queries/identity-validity";
import {
  ingestChainValidityEvents,
  listHeldChainRevocations,
} from "@/lib/identity/validity/chain-ingest";
import { deliverPendingValidityDeliveries } from "@/lib/identity/validity/delivery";
import { markDueIdentitiesStale } from "@/lib/identity/validity/freshness";

import { adminProcedure, router } from "../server";

const algSchema = z.enum(["RS256", "EdDSA"]);

export const adminRouter = router({
  rotateSigningKey: adminProcedure
    .input(z.object({ alg: algSchema }))
    .mutation(({ input }) => rotateSigningKey(input.alg)),

  cleanupExpiredKeys: adminProcedure.mutation(async () => {
    const deleted = await cleanupExpiredKeys();
    return { deleted };
  }),

  getIdentityValiditySourceCursors: adminProcedure.query(() =>
    listIdentityValiditySourceCursors()
  ),

  listAttestationReconciliationHolds: adminProcedure
    .input(
      z.object({
        kind: z.enum(["issuances", "chain_revocations"]),
        afterId: z.string().min(1).optional(),
      })
    )
    .query(async ({ input }) =>
      input.kind === "issuances"
        ? {
            kind: input.kind,
            entries: await listRegistryReconciliationHolds(input.afterId),
          }
        : {
            kind: input.kind,
            entries: await listHeldChainRevocations(input.afterId),
          }
    ),

  retryPendingRevocations: adminProcedure.mutation(() =>
    deliverPendingValidityDeliveries({
      targets: [
        "blockchain_attestation_revocation_fanout",
        "blockchain_attestation_revocation",
      ],
    })
  ),

  ingestChainRevocations: adminProcedure
    .input(
      z.object({
        networkId: z.string().min(1),
        fromBlock: z.number().int().nonnegative().optional(),
      })
    )
    .mutation(({ input }) =>
      ingestChainValidityEvents({
        networkId: input.networkId,
        ...(input.fromBlock === undefined
          ? {}
          : { fromBlock: input.fromBlock }),
      })
    ),

  markDueIdentitiesStale: adminProcedure
    .input(
      z.object({
        limit: z.number().int().positive().max(500).optional(),
      })
    )
    .mutation(({ input }) =>
      markDueIdentitiesStale(
        input.limit === undefined ? {} : { limit: input.limit }
      )
    ),
});
