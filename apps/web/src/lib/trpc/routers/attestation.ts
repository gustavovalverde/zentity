/**
 * Attestation router
 *
 * Handles on-chain identity attestation with the EIP-712 permit model:
 * - Server encrypts compliance attributes and signs permits over their handles
 * - Client submits the permit and encrypted attributes from their wallet
 * - Server records tx hashes and tracks confirmation
 */
import "server-only";

import type {
  AttestationStatus,
  IAttestationProvider,
  TransactionStatus,
} from "@/lib/blockchain/attestation/providers";
import type { BlockchainAttestation } from "@/lib/db/schema/identity";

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
import {
  bindAttestationIssuance,
  computeProofSetHash,
} from "@/lib/blockchain/attestation/proof-set-hash";
import {
  canCreateProvider,
  createProvider,
} from "@/lib/blockchain/attestation/providers";
import {
  getEnabledNetworks,
  getExplorerTxUrl,
  getNetworkById,
} from "@/lib/blockchain/networks";
import { db } from "@/lib/db/connection";
import {
  getBlockchainAttestationById,
  getBlockchainAttestationByUserAndNetwork,
  getCurrentBlockchainAttestations,
  getOperatorConfirmedReceipt,
  getRegistryIssuance,
  getSubmittedBlockchainAttestation,
  hasAuditedOperatorAssertion,
  hasPendingWalletRevocation,
  holdRegistryIssuance,
  holdUnmatchedAttestationReceipt,
  listSubmittedBlockchainAttestations,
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

function matchesIssuingRegistry(
  attestation: BlockchainAttestation,
  network: ReturnType<typeof getNetworkById>
) {
  return (
    network?.enabled &&
    network.chainId === attestation.chainId &&
    attestation.registryAddress ===
      network.contracts.identityRegistry.toLowerCase()
  );
}

function attestationRefreshState(attestation: BlockchainAttestation) {
  return {
    status: attestation.status,
    ...(attestation.reconciliationReason && { reconciliationRequired: true }),
    ...(attestation.status === "submitted" &&
      !attestation.reconciliationReason && { pending: true }),
    ...(attestation.status === "failed" &&
      !attestation.reconciliationReason &&
      attestation.errorMessage && { error: attestation.errorMessage }),
  };
}

async function confirmActiveReceipt(
  attestation: BlockchainAttestation & { txHash: string },
  provider: IAttestationProvider,
  receipt: TransactionStatus,
  active?: AttestationStatus
) {
  if (!receipt.confirmed) {
    return "unmatched";
  }
  // An operator resolution can supply the commitment for old calldata.
  // The canonical receipt still has to identify the same issuance.
  const resolution = await getOperatorConfirmedReceipt(
    attestation.id,
    attestation.txHash
  );
  const validation =
    resolution ??
    (await provider.validateAttestationTransaction({
      txHash: attestation.txHash,
      userAddress: attestation.walletAddress,
    }));
  if ("verdict" in validation) {
    if (validation.verdict === "pending_lookup") {
      return "pending_lookup";
    }
    if (validation.verdict === "invalid") {
      return "invalid";
    }
  }
  const chain =
    active ?? (await provider.getAttestationStatus(attestation.walletAddress));
  if (
    receipt.attestationId === undefined ||
    !chain.isAttested ||
    receipt.attestationId !== chain.attestationId ||
    (attestation.chainAttestationId &&
      attestation.chainAttestationId !== String(receipt.attestationId))
  ) {
    return "unmatched";
  }
  const chainAttestationId = String(receipt.attestationId);
  if (
    !validation.commitment ||
    validation.commitment !== chain.proofSetHash ||
    (resolution
      ? resolution.chainAttestationId !== chainAttestationId
      : "deadline" in validation &&
        attestation.permitDeadline !== null &&
        validation.deadline !== attestation.permitDeadline)
  ) {
    return "unmatched";
  }
  const result = await recordChainAttestationConfirmed({
    attestation,
    commitment: validation.commitment,
    chainAttestationId,
    blockNumber: receipt.blockNumber ?? null,
    txHash: attestation.txHash,
    consent: "consent" in validation ? validation.consent : null,
  });
  return result.status;
}

async function refreshSubmittedAttestation(attestation: BlockchainAttestation) {
  const { txHash } = attestation;
  if (!txHash) {
    return attestationRefreshState(attestation);
  }
  const currentState = async () =>
    attestationRefreshState(
      (await getBlockchainAttestationById(attestation.id)) ?? attestation
    );
  try {
    const network = getNetworkById(attestation.networkId);
    if (!matchesIssuingRegistry(attestation, network)) {
      return attestationRefreshState(attestation);
    }
    const provider = createProvider(attestation.networkId);
    const receipt = await provider.checkTransaction(
      txHash,
      attestation.walletAddress
    );
    const submittedAt = Date.parse(
      attestation.submittedAt ?? attestation.updatedAt
    );
    const expired =
      !(receipt.confirmed || receipt.failed) &&
      attestation.status === "submitted" &&
      !attestation.reconciliationReason &&
      Date.now() >= submittedAt + SUBMISSION_WINDOW_MS;
    let error = receipt.failed
      ? (receipt.error ?? "Transaction reverted")
      : undefined;
    if (expired) {
      error =
        "The transaction was not mined within 15 minutes. You can try again.";
    }
    if (receipt.confirmed) {
      const confirmed = await confirmActiveReceipt(
        { ...attestation, txHash },
        provider,
        receipt
      );
      if (confirmed === "invalid") {
        await holdUnmatchedAttestationReceipt(attestation.id, txHash);
        return currentState();
      }
      if (confirmed === "held") {
        return currentState();
      }
      if (confirmed === "pending_lookup") {
        return attestationRefreshState(attestation);
      }
      if (confirmed !== "unmatched") {
        return {
          status: confirmed,
          blockNumber: receipt.blockNumber,
        };
      }
      error =
        "The successful transaction does not match this account's active issued attestation.";
    }
    if (error) {
      const failed = await updateBlockchainAttestationFailed(
        attestation.id,
        txHash,
        error
      );
      return failed ? attestationRefreshState(failed) : currentState();
    }
    return currentState();
  } catch {
    return currentState();
  }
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
    const [attestations, submitted] = await Promise.all([
      getCurrentBlockchainAttestations(
        ctx.userId,
        networks.map(({ id }) => id)
      ),
      Promise.all(
        networks.map(({ id, contracts }) =>
          getSubmittedBlockchainAttestation(
            ctx.userId,
            id,
            undefined,
            contracts.identityRegistry
          )
        )
      ),
    ]);
    const attestationMap = new Map(
      attestations.map((attestation) => [attestation.networkId, attestation])
    );

    return {
      networks: networks.map((network, index) => {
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
          hasSubmittedAttestations: Boolean(submitted[index]),
          complianceRules: network.contracts.complianceRules || null,
          attestation: attestation
            ? {
                id: attestation.id,
                status: attestation.status,
                reconciliationRequired: Boolean(
                  attestation.reconciliationReason
                ),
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
        attested:
          attestation.status === "confirmed" &&
          !attestation.reconciliationReason,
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

      // Check on-chain status
      const chainStatus = await provider.getAttestationStatus(
        input.walletAddress
      );
      if (chainStatus.isAttested) {
        const activeAttestationId = String(chainStatus.attestationId);
        const issuance = await getRegistryIssuance({
          networkId: input.networkId,
          chainId: network.chainId,
          registryAddress: network.contracts.identityRegistry,
          walletAddress: input.walletAddress,
          commitment: chainStatus.proofSetHash,
          chainAttestationId: activeAttestationId,
        });
        if (
          issuance?.userId !== ctx.userId ||
          issuance.issuedVerificationId !== model.verificationId
        ) {
          throw new TRPCError({
            code: "CONFLICT",
            message:
              "This wallet's on-chain attestation does not match your current verification.",
          });
        }
        const txHash = issuance.txHash ?? undefined;
        const confirmed = txHash
          ? (await confirmActiveReceipt(
              { ...issuance, txHash },
              provider,
              await provider.checkTransaction(txHash, issuance.walletAddress),
              chainStatus
            )) === "confirmed"
          : issuance.status === "confirmed" &&
            !issuance.reconciliationReason &&
            issuance.chainAttestationId === activeAttestationId &&
            (await hasAuditedOperatorAssertion(issuance));
        if (!confirmed) {
          if (!txHash) {
            await holdRegistryIssuance(issuance.id, "legacy_unmatched");
          }
          throw new TRPCError({
            code: "CONFLICT",
            message: "This wallet's attestation cannot be confirmed.",
          });
        }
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
      if (
        await getSubmittedBlockchainAttestation(
          ctx.userId,
          input.networkId,
          input.walletAddress,
          network.contracts.identityRegistry
        )
      ) {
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

      if (
        await hasPendingWalletRevocation({
          networkId: input.networkId,
          chainId: network.chainId,
          registryAddress: network.contracts.identityRegistry,
          walletAddress: input.walletAddress,
        })
      ) {
        throw new TRPCError({
          code: "CONFLICT",
          message:
            "A previous attestation for this wallet is still being revoked.",
        });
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

      const issuanceId = crypto.randomUUID();
      const proofSetHash = bindAttestationIssuance(
        await computeProofSetHash(ctx.userId, model.verificationId),
        issuanceId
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
          nonce: chainStatus.nonce,
          proofSetHash,
          verificationExpiresAt,
        })
        .catch((error: unknown) => {
          if (error instanceof AttestationEvidenceExpiryError) {
            throw expiredEvidence(error);
          }
          throw error;
        });

      if (
        !(await recordAttestationIssuance({
          id: issuanceId,
          userId: ctx.userId,
          networkId: input.networkId,
          walletAddress: input.walletAddress,
          chainId: network.chainId,
          registryAddress: network.contracts.identityRegistry,
          verificationId: model.verificationId,
          commitment: proofSetHash,
          nonce: chainStatus.nonce,
          deadline: permitResult.permit.deadline,
        }))
      ) {
        throw new TRPCError({
          code: "CONFLICT",
          message:
            "The wallet or identity verification changed during issuance.",
        });
      }

      await upsertAttestationEvidence({
        userId: ctx.userId,
        verificationId: model.verificationId,
        policyVersion: POLICY_VERSION,
        policyHash: POLICY_HASH,
      });

      return {
        issuanceId,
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
        issuanceId: z.string().min(1),
        consentReceipt: z
          .string()
          .regex(/^0x[a-fA-F0-9]{130}$/)
          .transform((receipt) => receipt.toLowerCase()),
        networkId: z.string(),
        txHash: z
          .string()
          .regex(/^0x[a-fA-F0-9]{64}$/)
          .transform((hash) => hash.toLowerCase()),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const issuance = await getBlockchainAttestationById(input.issuanceId);
      if (
        issuance?.userId !== ctx.userId ||
        issuance.networkId !== input.networkId ||
        !issuance.issuedVerificationId
      ) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "No attestation permit found for this submission.",
        });
      }
      const submission = {
        status: "submitted" as const,
        txHash: input.txHash,
        explorerUrl: getExplorerTxUrl(input.networkId, input.txHash),
      };
      if (
        issuance.txHash === input.txHash &&
        (issuance.status === "submitted" || issuance.status === "confirmed")
      ) {
        return submission;
      }
      if (
        issuance.status !== "pending" ||
        (issuance.txHash && issuance.txHash !== input.txHash) ||
        !matchesIssuingRegistry(issuance, getNetworkById(input.networkId))
      ) {
        throw new TRPCError({
          code: "CONFLICT",
          message:
            "This permit already has a submission or is no longer available.",
        });
      }

      const verificationId = issuance.issuedVerificationId;
      const validation = await createProvider(
        input.networkId
      ).validateAttestationTransaction({
        txHash: input.txHash,
        userAddress: issuance.walletAddress,
      });
      if (
        validation.verdict === "invalid" ||
        (validation.verdict === "valid" &&
          (validation.commitment !== issuance.issuedCommitment ||
            (issuance.permitDeadline !== null &&
              validation.deadline !== issuance.permitDeadline)))
      ) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: "The transaction does not use this attestation permit.",
        });
      }
      const consent =
        validation.verdict === "valid" ? validation.consent : null;
      if (
        validation.verdict === "valid" &&
        consent?.signature.toLowerCase() !== input.consentReceipt
      ) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Consent receipt does not match the signature submitted on-chain.",
        });
      }
      await db.transaction(async (tx) => {
        if (
          !(await updateBlockchainAttestationSubmitted(
            issuance.id,
            input.txHash,
            tx
          ))
        ) {
          throw new TRPCError({
            code: "CONFLICT",
            message: "This permit is no longer pending.",
          });
        }
        if (consent) {
          await upsertAttestationEvidence(
            {
              userId: ctx.userId,
              verificationId,
              consentReceipt: consent.signature,
              consentScope: `0x${consent.attributeMask.toString(16).padStart(2, "0")}`,
            },
            tx
          );
        }
      });
      return {
        ...submission,
        validationPending: validation.verdict === "pending_lookup",
      };
    }),

  refresh: protectedProcedure
    .input(z.object({ networkId: z.string() }))
    .mutation(async ({ ctx, input }) => {
      let lastId: string | undefined;
      let singleResult:
        | Awaited<ReturnType<typeof refreshSubmittedAttestation>>
        | undefined;
      let checked = 0;
      while (true) {
        const batch = await listSubmittedBlockchainAttestations(
          ctx.userId,
          input.networkId,
          lastId
        );
        if (!batch.length) {
          break;
        }
        for (const issuance of batch) {
          singleResult = await refreshSubmittedAttestation(issuance);
          checked += 1;
          lastId = issuance.id;
        }
      }
      if (checked === 1 && singleResult) {
        return singleResult;
      }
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
      return attestationRefreshState(attestation);
    }),
});
