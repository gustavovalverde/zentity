/**
 * Attestation router
 *
 * Handles on-chain identity attestation with the EIP-712 permit model:
 * - Server encrypts compliance attributes and signs permits over their handles
 * - Client submits the permit and encrypted attributes from their wallet
 * - Server records tx hashes and tracks confirmation
 */
import "server-only";

import { TRPCError } from "@trpc/server";
import z from "zod";

import {
  getAuthenticationStateBySessionId,
  getSessionWalletAddress,
} from "@/lib/auth/auth-context";
import {
  AttestationEvidenceExpiryError,
  getAttestationPermitDeadline,
} from "@/lib/blockchain/attestation/permit-deadline";
import {
  ON_CHAIN_POLICY_VERSION,
  POLICY_VERSION,
} from "@/lib/blockchain/attestation/policy";
import { POLICY_HASH } from "@/lib/blockchain/attestation/policy-hash";
import { computeProofSetHash } from "@/lib/blockchain/attestation/proof-set-hash";
import {
  canCreateProvider,
  createProvider,
} from "@/lib/blockchain/attestation/providers";
import {
  getEnabledNetworks,
  getExplorerTxUrl,
  getNetworkById,
} from "@/lib/blockchain/networks";
import {
  confirmIssuedAttestation,
  createBlockchainAttestation,
  getBlockchainAttestationByUserAndNetwork,
  getBlockchainAttestationsByUserId,
  recordAttestationIssuance,
  updateBlockchainAttestationFailed,
  updateBlockchainAttestationSubmitted,
  upsertAttestationEvidence,
} from "@/lib/db/queries/attestation";
import { isWalletLinkedToUser } from "@/lib/db/queries/auth";
import { getIdentityBundleByUserId } from "@/lib/db/queries/identity";
import { createRateLimiter } from "@/lib/http/rate-limit";
import { computeFreshnessDeadline } from "@/lib/identity/validity/freshness";
import { recordChainAttestationConfirmed } from "@/lib/identity/validity/transition";
import { complianceOnchainTier } from "@/lib/identity/verification/compliance";
import { getVerificationReadModel } from "@/lib/identity/verification/read-model";

import { protectedProcedure, requireFeature, router } from "../server";

const SUBMISSION_WINDOW_MS = 15 * 60_000;
const attestationEncryptionLimiter = createRateLimiter({
  windowMs: 60_000,
  max: 5,
});

function expiredEvidence(
  cause = new AttestationEvidenceExpiryError()
): TRPCError {
  return new TRPCError({
    code: "PRECONDITION_FAILED",
    message: cause.message,
    cause,
  });
}

export const attestationRouter = router({
  walletStatus: protectedProcedure
    .input(z.object({ address: z.string().regex(/^0x[a-fA-F0-9]{40}$/) }))
    .query(async ({ ctx, input }) => {
      const [linked, signedWallet, auth] = await Promise.all([
        isWalletLinkedToUser(ctx.userId, input.address),
        getSessionWalletAddress(ctx.session.session.id),
        getAuthenticationStateBySessionId(ctx.session.session.id),
      ]);
      return {
        linked,
        canSubmit:
          auth?.authStrength === "strong" ||
          signedWallet?.toLowerCase() === input.address.toLowerCase(),
      };
    }),
  networks: protectedProcedure.query(async ({ ctx }) => {
    const networks = getEnabledNetworks();
    const attestations =
      (await getBlockchainAttestationsByUserId(ctx.userId)) ?? [];

    const attestationMap = new Map(attestations.map((a) => [a.networkId, a]));

    return {
      networks: networks.map((network) => {
        const attestation = attestationMap.get(network.id);
        const explorerUrl = attestation?.txHash
          ? getExplorerTxUrl(network.id, attestation.txHash)
          : undefined;

        return {
          id: network.id,
          name: network.name,
          chainId: network.chainId,
          type: network.type,
          features: network.features,
          explorer: network.explorer,
          identityRegistry: network.contracts.identityRegistry || null,
          complianceRules: network.contracts.complianceRules || null,
          attestation: attestation
            ? {
                id: attestation.id,
                status: attestation.status,
                txHash: attestation.txHash,
                blockNumber: attestation.blockNumber,
                confirmedAt: attestation.confirmedAt,
                errorMessage: attestation.errorMessage,
                explorerUrl,
                walletAddress: attestation.walletAddress,
              }
            : null,
        };
      }),
    };
  }),

  status: protectedProcedure
    .input(z.object({ networkId: z.string() }))
    .query(async ({ ctx, input }) => {
      const attestation = await getBlockchainAttestationByUserAndNetwork(
        ctx.userId,
        input.networkId
      );

      if (!attestation) {
        return { attested: false, attestation: null };
      }

      const explorerUrl = attestation.txHash
        ? getExplorerTxUrl(input.networkId, attestation.txHash)
        : undefined;

      return {
        attested: attestation.status === "confirmed",
        attestation: { ...attestation, explorerUrl },
      };
    }),

  /**
   * Sign an EIP-712 attestation permit.
   * Returns the permit and encrypted attributes for wallet submission.
   */
  createPermit: protectedProcedure
    .use(requireFeature("attestation"))
    .input(
      z.object({
        networkId: z.string(),
        walletAddress: z.string().regex(/^0x[a-fA-F0-9]{40}$/),
      })
    )
    .mutation(async ({ ctx, input }) => {
      if (!(await isWalletLinkedToUser(ctx.userId, input.walletAddress))) {
        throw new TRPCError({
          code: "FORBIDDEN",
          message:
            "Connect the wallet linked to your account through Sign-In with Ethereum.",
        });
      }

      if (ctx.assuranceState.auth?.loginMethod === "eip712") {
        const signedWallet =
          ctx.authenticatedWith === "session_cookie" && ctx.session
            ? await getSessionWalletAddress(ctx.session.session.id)
            : null;
        if (signedWallet?.toLowerCase() !== input.walletAddress.toLowerCase()) {
          throw new TRPCError({
            code: "FORBIDDEN",
            message: "Confirm this wallet to register on-chain.",
          });
        }
      }

      const model = await getVerificationReadModel(ctx.userId);

      if (!model.verificationId) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message:
            "No identity verification found. Complete OCR or NFC verification first.",
        });
      }

      const network = getNetworkById(input.networkId);
      if (!network?.enabled) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: `Network ${input.networkId} is not available`,
        });
      }

      if (!canCreateProvider(input.networkId)) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: `Network ${input.networkId} is not configured.`,
        });
      }

      const provider = createProvider(input.networkId);

      const existing = await getBlockchainAttestationByUserAndNetwork(
        ctx.userId,
        input.networkId
      );

      // Check on-chain status
      const chainStatus = await provider.getAttestationStatus(
        input.walletAddress
      );
      if (chainStatus.isAttested) {
        if (
          !existing ||
          existing.walletAddress.toLowerCase() !==
            input.walletAddress.toLowerCase() ||
          existing.issuedVerificationId !== model.verificationId ||
          !existing.issuedCommitment ||
          existing.issuedCommitment !== chainStatus.proofSetHash ||
          (existing.status !== "confirmed" &&
            !(await confirmIssuedAttestation({
              attestation: existing,
              commitment: chainStatus.proofSetHash,
              blockNumber: chainStatus.blockNumber ?? null,
            })))
        ) {
          throw new TRPCError({
            code: "CONFLICT",
            message:
              "This wallet's on-chain attestation does not match your current verification.",
          });
        }
        const txHash = existing.txHash ?? undefined;

        return {
          status: "confirmed" as const,
          alreadyAttested: true,
          txHash,
          explorerUrl: txHash
            ? getExplorerTxUrl(input.networkId, txHash)
            : undefined,
        };
      }

      // Block if there's a pending submission
      if (existing?.status === "submitted") {
        throw new TRPCError({
          code: "CONFLICT",
          message: "Attestation already submitted. Check status to refresh.",
        });
      }

      const legacyVerifiedAt = model.verifiedAt;
      const verificationExpiresAt =
        model.bundle.verificationExpiresAt ??
        (legacyVerifiedAt && Number.isFinite(Date.parse(legacyVerifiedAt))
          ? computeFreshnessDeadline(legacyVerifiedAt)
          : null);
      if (
        model.bundle.validityStatus !== "verified" ||
        !verificationExpiresAt ||
        !getAttestationPermitDeadline(verificationExpiresAt)
      ) {
        throw expiredEvidence();
      }

      const { limited } = attestationEncryptionLimiter.check(ctx.userId);
      if (limited) {
        throw new TRPCError({
          code: "TOO_MANY_REQUESTS",
          message: "Too many attestation attempts. Try again in a minute.",
        });
      }

      // Derive blacklist status from PEP/sanctions screening
      const bundle = await getIdentityBundleByUserId(ctx.userId);
      const isBlacklisted =
        bundle?.pepScreeningResult === "match" ||
        bundle?.sanctionsScreeningResult === "match";

      const proofSetHash = await computeProofSetHash(
        ctx.userId,
        model.verificationId
      );

      // Sign EIP-712 permit
      const permitResult = await provider
        .signPermit({
          userAddress: input.walletAddress,
          identityData: {
            complianceLevel: complianceOnchainTier(model.compliance),
            isBlacklisted,
          },
          policyVersion: ON_CHAIN_POLICY_VERSION,
          proofSetHash,
          verificationExpiresAt,
        })
        .catch((error: unknown) => {
          if (error instanceof AttestationEvidenceExpiryError) {
            throw expiredEvidence(error);
          }
          throw error;
        });

      const attestation =
        existing ??
        (await createBlockchainAttestation({
          userId: ctx.userId,
          walletAddress: input.walletAddress,
          networkId: input.networkId,
          chainId: network.chainId,
        }));
      if (
        !(await recordAttestationIssuance({
          id: attestation.id,
          walletAddress: input.walletAddress,
          chainId: network.chainId,
          verificationId: model.verificationId,
          commitment: proofSetHash,
        }))
      ) {
        throw new TRPCError({
          code: "CONFLICT",
          message: "An attestation is already submitted.",
        });
      }

      await upsertAttestationEvidence({
        userId: ctx.userId,
        verificationId: model.verificationId,
        policyVersion: POLICY_VERSION,
        policyHash: POLICY_HASH,
      });

      return {
        permit: permitResult.permit,
        encryptedAttributes: permitResult.encryptedAttributes,
        networkConfig: {
          chainId: network.chainId,
          registryAddress: network.contracts.identityRegistry,
        },
      };
    }),

  /**
   * Record a client-submitted attestation transaction.
   * Called after the wallet submits attestWithPermit.
   */
  recordSubmission: protectedProcedure
    .input(
      z.object({
        consentReceipt: z
          .string()
          .regex(/^0x[a-fA-F0-9]{130}$/)
          .transform((s) => s.toLowerCase() as `0x${string}`),
        networkId: z.string(),
        txHash: z.string().regex(/^0x[a-fA-F0-9]{64}$/),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const attestation = await getBlockchainAttestationByUserAndNetwork(
        ctx.userId,
        input.networkId
      );

      if (!attestation) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "No attestation record found. Call createPermit first.",
        });
      }

      if (attestation.status === "submitted") {
        if (attestation.txHash === input.txHash) {
          return {
            status: "submitted" as const,
            txHash: input.txHash,
            explorerUrl: getExplorerTxUrl(input.networkId, input.txHash),
          };
        }

        throw new TRPCError({
          code: "CONFLICT",
          message:
            "Attestation submission already recorded. Refresh status instead.",
        });
      }

      if (attestation.status !== "pending") {
        throw new TRPCError({
          code: "CONFLICT",
          message:
            "No pending attestation submission. Call createPermit first.",
        });
      }

      const provider = createProvider(input.networkId);
      const validation = await provider.validateAttestationTransaction({
        txHash: input.txHash,
        userAddress: attestation.walletAddress,
      });

      if (validation.verdict === "invalid") {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Transaction hash does not match an attestation submitted from your wallet.",
        });
      }

      if (
        validation.verdict === "valid" &&
        validation.consent.signature !== input.consentReceipt
      ) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Consent receipt does not match the signature submitted on-chain.",
        });
      }

      const model = await getVerificationReadModel(ctx.userId);
      if (!model.verificationId) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message:
            "No identity verification found. Complete OCR or NFC verification first.",
        });
      }

      const consentScope =
        validation.verdict === "valid"
          ? (`0x${validation.consent.attributeMask
              .toString(16)
              .padStart(2, "0")}` as const)
          : undefined;

      await upsertAttestationEvidence({
        userId: ctx.userId,
        verificationId: model.verificationId,
        consentReceipt: input.consentReceipt,
        consentScope,
      });

      await updateBlockchainAttestationSubmitted(attestation.id, input.txHash);

      const explorerUrl = getExplorerTxUrl(input.networkId, input.txHash);

      return {
        status: "submitted" as const,
        txHash: input.txHash,
        explorerUrl,
        validationPending: validation.verdict === "pending_lookup",
      };
    }),

  refresh: protectedProcedure
    .input(z.object({ networkId: z.string() }))
    .mutation(async ({ ctx, input }) => {
      const attestation = await getBlockchainAttestationByUserAndNetwork(
        ctx.userId,
        input.networkId
      );

      if (!attestation) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "No attestation found for this network",
        });
      }

      if (attestation.status !== "submitted" || !attestation.txHash) {
        return { status: attestation.status };
      }

      try {
        const provider = createProvider(input.networkId);
        const txStatus = await provider.checkTransaction(attestation.txHash);

        const submittedAt = Date.parse(
          attestation.submittedAt ?? attestation.updatedAt
        );
        const expired =
          !(txStatus.confirmed || txStatus.failed) &&
          Date.now() >= submittedAt + SUBMISSION_WINDOW_MS;
        let errorMessage = txStatus.failed
          ? (txStatus.error ?? "Transaction reverted")
          : undefined;
        if (expired) {
          errorMessage =
            "The transaction was not mined within 15 minutes. You can try again.";
        }

        if (txStatus.confirmed) {
          const chainStatus = await provider.getAttestationStatus(
            attestation.walletAddress
          );
          if (!chainStatus.isAttested) {
            errorMessage =
              "Transaction confirmed without an active on-chain attestation";
          } else if (
            await confirmIssuedAttestation({
              attestation,
              commitment: chainStatus.proofSetHash,
              blockNumber: txStatus.blockNumber ?? null,
              txHash: attestation.txHash,
            })
          ) {
            await recordChainAttestationConfirmed({
              userId: ctx.userId,
              networkId: input.networkId,
              sourceEventId: `tx:${attestation.txHash}`,
              blockNumber: txStatus.blockNumber ?? null,
            });
            return { status: "confirmed", blockNumber: txStatus.blockNumber };
          } else {
            errorMessage =
              "The on-chain attestation does not match this account's issued permit.";
          }
        }

        if (errorMessage) {
          await updateBlockchainAttestationFailed(
            attestation.id,
            attestation.txHash,
            errorMessage
          );
          return { status: "failed", error: errorMessage };
        }

        return { status: "submitted", pending: true };
      } catch {
        return { status: "submitted", pending: true };
      }
    }),
});
