/**
 * Attestation router
 *
 * Handles on-chain identity attestation with the EIP-712 permit model:
 * - Server encrypts compliance attributes and signs permits over their handles
 * - Client submits the permit and encrypted attributes from their wallet
 * - Server records tx hashes and tracks confirmation
 */
import "server-only";

import type { BlockchainAttestation } from "@/lib/db/schema/identity";

import { TRPCError } from "@trpc/server";
import {
  CONSENT_TYPES,
  getAttestPermitDomain,
  getConsentRevision,
  identityRegistryAbi,
} from "@zentity/contracts";
import {
  encodeFunctionData,
  getAddress,
  keccak256,
  verifyTypedData,
} from "viem";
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
  hashPermitSignature,
  toContractSignature,
} from "@/lib/blockchain/attestation/signature";
import {
  getEnabledNetworks,
  getExplorerTxUrl,
  getNetworkById,
} from "@/lib/blockchain/networks";
import {
  getBlockchainAttestationById,
  getBlockchainAttestationByUserAndNetwork,
  getCurrentBlockchainAttestations,
  getOpenAttestationPermit,
  getRegistryIssuance,
  hasPendingWalletRevocation,
  recordAttestationIssuance,
  recordAttestationSubmissionHint,
  upsertAttestationEvidence,
} from "@/lib/db/queries/attestation";
import { isWalletLinkedToUser } from "@/lib/db/queries/auth";
import { getIdentityBundleByUserId } from "@/lib/db/queries/identity";
import { createRateLimiter } from "@/lib/http/rate-limit";
import { ingestChainValidityEvents } from "@/lib/identity/validity/chain-ingest";
import { computeFreshnessDeadline } from "@/lib/identity/validity/freshness";
import { complianceOnchainTier } from "@/lib/identity/verification/compliance";
import { getVerificationReadModel } from "@/lib/identity/verification/read-model";
import { logError } from "@/lib/logging/error-logger";

import { protectedProcedure, requireFeature, router } from "../server";

const EXPIRED_PERMIT_MESSAGE =
  "The attestation permit expired. You can try again.";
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
    ...(["pending", "submitted"].includes(attestation.status ?? "") && {
      pending: true,
    }),
    ...(attestation.status === "expired" && { error: EXPIRED_PERMIT_MESSAGE }),
  };
}

async function ingestAttestationNetwork(
  networkId: string,
  registryAddress: string
) {
  try {
    await ingestChainValidityEvents({ networkId, registryAddress });
  } catch (error) {
    logError(error, { path: "attestation.ingest", operation: networkId });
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
        networks.map((network) =>
          getOpenAttestationPermit(ctx.userId, {
            networkId: network.id,
            chainId: network.chainId,
            registryAddress: network.contracts.identityRegistry,
          })
        )
      ),
    ]);
    const attestationMap = new Map(
      attestations.map((attestation) => [attestation.networkId, attestation])
    );

    return {
      networks: networks.map((network, index) => {
        const attestation = attestationMap.get(network.id);
        const open = submitted[index];
        const openPermit = open
          ? {
              id: open.id,
              submissionHash: open.submissionHash,
              submissionExplorerUrl: open.submissionHash
                ? getExplorerTxUrl(network.id, open.submissionHash)
                : undefined,
            }
          : null;
        const submissionExplorerUrl = attestation?.submissionHash
          ? getExplorerTxUrl(network.id, attestation.submissionHash)
          : undefined;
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
          hasSubmittedAttestations: Boolean(openPermit),
          openPermit,
          complianceRules: network.contracts.complianceRules || null,
          attestation: attestation
            ? {
                id: attestation.id,
                status: attestation.status,
                txHash: attestation.txHash,
                submissionHash: attestation.submissionHash,
                submissionExplorerUrl,
                blockNumber: attestation.blockNumber,
                confirmedAt: attestation.confirmedAt,
                revokedAt: attestation.revokedAt,
                errorMessage:
                  attestation.status === "expired"
                    ? EXPIRED_PERMIT_MESSAGE
                    : null,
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
        consent: z.object({
          attributeMask: z.number().int().min(1).max(255),
          deadline: z.number().int().positive(),
          signature: z
            .string()
            .regex(/^0x[a-fA-F0-9]{130}$/)
            .transform((sig) => sig as `0x${string}`),
        }),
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

      const issuingRegistry = {
        networkId: input.networkId,
        chainId: network.chainId,
        registryAddress: network.contracts.identityRegistry,
      };
      // Recheck the issuing registry before using a previous confirmation or expiry.
      await ingestChainValidityEvents(issuingRegistry);

      const provider = createProvider(input.networkId);

      // Check on-chain status
      const chainStatus = await provider.getAttestationStatus(
        input.walletAddress
      );
      if (chainStatus.isAttested) {
        const scope = {
          networkId: input.networkId,
          chainId: network.chainId,
          registryAddress: network.contracts.identityRegistry,
          walletAddress: input.walletAddress,
          commitment: chainStatus.proofSetHash,
        };
        const issuance = await getRegistryIssuance({
          ...scope,
          chainAttestationId: String(chainStatus.attestationId),
        });
        if (
          issuance?.userId === ctx.userId &&
          issuance.issuedVerificationId === model.verificationId &&
          issuance.status === "confirmed"
        ) {
          const txHash = issuance.txHash ?? undefined;
          return {
            status: "confirmed" as const,
            alreadyAttested: true,
            txHash,
            explorerUrl: txHash
              ? getExplorerTxUrl(input.networkId, txHash)
              : undefined,
          };
        }
        throw new TRPCError({
          code: "CONFLICT",
          message:
            "This wallet's on-chain attestation does not match your current verification.",
        });
      }

      if (await getOpenAttestationPermit(ctx.userId, issuingRegistry)) {
        throw new TRPCError({
          code: "CONFLICT",
          message:
            "An attestation permit is still active. Check its status before trying again.",
        });
      }

      const { consent } = input;
      const wallet = getAddress(input.walletAddress);
      const consentVerified =
        BigInt(consent.deadline) >= chainStatus.blockTimestamp &&
        (await verifyTypedData({
          address: wallet,
          domain: getAttestPermitDomain(
            network.chainId,
            network.contracts.identityRegistry as `0x${string}`
          ),
          types: CONSENT_TYPES,
          primaryType: "UserConsent",
          message: {
            user: wallet,
            attributeMask: consent.attributeMask,
            chainId: BigInt(network.chainId),
            revision: BigInt(
              getConsentRevision(chainStatus.revision, chainStatus.isAttested)
            ),
            deadline: BigInt(consent.deadline),
          },
          signature: consent.signature,
        }).catch(() => false));
      if (!consentVerified) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message:
            "Wallet consent could not be verified. Sign again to continue.",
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
          verificationExpiresAt: new Date(
            Math.min(Date.parse(verificationExpiresAt), consent.deadline * 1000)
          ).toISOString(),
        })
        .catch((error: unknown) => {
          if (error instanceof AttestationEvidenceExpiryError) {
            throw expiredEvidence(error);
          }
          throw error;
        });

      const { permit, encryptedAttributes } = permitResult;
      const { v, r, s } = toContractSignature(consent.signature);
      const calldataDigest = keccak256(
        encodeFunctionData({
          abi: identityRegistryAbi,
          functionName: "attestWithPermit",
          args: [
            {
              proofSetHash,
              r: permit.r as `0x${string}`,
              s: permit.s as `0x${string}`,
              v: permit.v,
              policyVersion: permit.policyVersion,
              deadline: BigInt(permit.deadline),
            },
            v,
            r,
            s,
            consent.attributeMask,
            BigInt(consent.deadline),
            encryptedAttributes,
          ],
        })
      );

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
          permitSignatureHash: hashPermitSignature(permit),
          deadline: permit.deadline,
          calldataDigest,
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

  recordSubmission: protectedProcedure
    .input(
      z.object({
        issuanceId: z.string().min(1),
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
        !matchesIssuingRegistry(issuance, getNetworkById(input.networkId))
      ) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "No attestation permit found for this submission.",
        });
      }
      await recordAttestationSubmissionHint(issuance.id, input.txHash);
      if (issuance.registryAddress) {
        await ingestAttestationNetwork(
          input.networkId,
          issuance.registryAddress
        );
      }
      return {
        status: "submitted" as const,
        txHash: input.txHash,
        explorerUrl: getExplorerTxUrl(input.networkId, input.txHash),
      };
    }),

  refresh: protectedProcedure
    .input(z.object({ networkId: z.string() }))
    .mutation(async ({ ctx, input }) => {
      const current = await getBlockchainAttestationByUserAndNetwork(
        ctx.userId,
        input.networkId
      );
      if (!current) {
        throw new TRPCError({
          code: "NOT_FOUND",
          message: "No attestation found for this network",
        });
      }
      if (
        current.registryAddress &&
        matchesIssuingRegistry(current, getNetworkById(input.networkId))
      ) {
        await ingestAttestationNetwork(
          input.networkId,
          current.registryAddress
        );
      }
      const refreshed = await getBlockchainAttestationByUserAndNetwork(
        ctx.userId,
        input.networkId
      );
      return attestationRefreshState(refreshed ?? current);
    }),
});
