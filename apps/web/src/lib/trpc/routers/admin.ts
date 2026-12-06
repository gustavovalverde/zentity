import "server-only";

import { TRPCError } from "@trpc/server";
import { maxUint256 } from "viem";
import { z } from "zod";

import {
  cleanupExpiredKeys,
  rotateSigningKey,
} from "@/lib/auth/oidc/jwt-signer";
import {
  listRegistryReconciliationHolds,
  resolveAttestationReconciliation,
} from "@/lib/db/queries/attestation";
import { listIdentityValiditySourceCursors } from "@/lib/db/queries/identity-validity";
import {
  ingestChainValidityEvents,
  listHeldChainRevocations,
} from "@/lib/identity/validity/chain-ingest";
import { deliverPendingValidityDeliveries } from "@/lib/identity/validity/delivery";
import { markDueIdentitiesStale } from "@/lib/identity/validity/freshness";

import { adminProcedure, router } from "../server";

const algSchema = z.enum(["RS256", "EdDSA"]);
const hashSchema = z
  .string()
  .regex(/^0x[0-9a-f]{64}$/i)
  .transform((value) => value.toLowerCase());
const registryEntrySchema = z.object({
  chainAttestationId: z
    .string()
    .regex(/^[1-9][0-9]{0,77}$/)
    .pipe(
      z.string().refine((value) => BigInt(value) <= maxUint256, {
        error: "Attestation ID must fit in uint256.",
      })
    ),
  commitment: hashSchema,
});
const reconciliationEvidence = {
  issuanceId: z.string().min(1),
  verificationId: z.string().min(1),
  evidenceReference: z.string().trim().min(1).max(200),
  allowOperatorAssertion: z.boolean().optional(),
};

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

  resolveAttestationReconciliation: adminProcedure
    .input(
      z.discriminatedUnion("kind", [
        z.object({
          ...reconciliationEvidence,
          kind: z.literal("verification_binding"),
          registryEntry: registryEntrySchema.optional(),
        }),
        z.object({
          ...reconciliationEvidence,
          kind: z.literal("receipt"),
          registryEntry: registryEntrySchema,
          txHash: hashSchema,
        }),
      ])
    )
    .mutation(async ({ ctx, input }) => {
      const result = await resolveAttestationReconciliation({
        ...input,
        actorId: ctx.userId,
      });
      if (result.result === "not_found") {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "Issuance not found.",
        });
      }
      if (result.result === "verification_not_found") {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "The verification must belong to the issuance's account.",
        });
      }
      if (result.result === "registry_unavailable") {
        throw new TRPCError({
          code: "SERVICE_UNAVAILABLE",
          message: "The issuing registry could not be read.",
        });
      }
      if (result.result === "registry_evidence_required") {
        throw new TRPCError({
          code: "PRECONDITION_FAILED",
          message:
            "Provide evidence from the saved transaction. For an issuance without a saved hash, explicitly allow a verified operator assertion.",
        });
      }
      if (result.result === "conflict") {
        throw new TRPCError({
          code: "CONFLICT",
          message: "The resolution conflicts with the issuance or its hold.",
        });
      }
      return {
        status: result.status,
        notApplicableDeliveries: result.notApplicableDeliveries,
      };
    }),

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
