"use client";

import { useAppKitAccount, useDisconnect } from "@reown/appkit/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
/**
 * On-Chain Attestation Component
 *
 * Allows verified users to register their identity on-chain across
 * multiple blockchain networks. Supports confidential (encrypted) and
 * standard EVM networks.
 */
import {
  ATTR,
  CONSENT_TYPES,
  getAttestPermitDomain,
  getConsentRevision,
  identityRegistryAbi,
} from "@zentity/contracts";
import {
  AlertTriangle,
  CheckCircle,
  ChevronDown,
  ExternalLink,
  Lock,
  RefreshCw,
  Stamp,
  Wallet,
} from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useState } from "react";
import {
  useChainId,
  usePublicClient,
  useSignMessage,
  useSignTypedData,
  useSwitchChain,
  useWriteContract,
} from "wagmi";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import {
  Item,
  ItemActions,
  ItemContent,
  ItemDescription,
  ItemTitle,
} from "@/components/ui/item";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { asyncHandler, reportRejection } from "@/lib/async-handler";
import { authClient } from "@/lib/auth/auth-client";
import { withPasskeyConfirmation } from "@/lib/auth/passkey/client";
import { toContractSignature } from "@/lib/blockchain/attestation/signature";
import { resolveOnChainAttestationViewState } from "@/lib/blockchain/attestation/view";
import { getConfidentialGasOverride } from "@/lib/blockchain/confidential/gas-overrides";
import { getUserFriendlyError } from "@/lib/blockchain/tx-errors";
import { cn } from "@/lib/cn";
import { useTRPC } from "@/lib/trpc/client";

import { ComplianceAccessCard } from "./compliance-access-card";

interface OnChainAttestationProps {
  isVerified: boolean;
}

export function OnChainAttestation({
  isVerified,
}: Readonly<OnChainAttestationProps>) {
  const { address, isConnected } = useAppKitAccount();
  const activeChainId = useChainId();
  const [selectedNetwork, setSelectedNetwork] = useState<string | null>(null);
  const [isOpen, setIsOpen] = useState(true);
  const [clientError, setClientError] = useState<string | null>(null);
  const trpc = useTRPC();
  const queryClient = useQueryClient();

  // Fetch available networks with attestation status
  const {
    data: networksData,
    isLoading: networksLoading,
    refetch: refetchNetworks,
  } = useQuery(
    trpc.attestation.networks.queryOptions(undefined, {
      enabled: isVerified,
    })
  );

  const networks = networksData?.networks;

  // Permit-based attestation mutations
  const createPermitMutation = useMutation(
    trpc.attestation.createPermit.mutationOptions({
      onSuccess: () => {
        refetchNetworks().catch(reportRejection);
      },
    })
  );
  const recordSubmissionMutation = useMutation(
    trpc.attestation.recordSubmission.mutationOptions({
      onSuccess: () => refetchNetworks(),
    })
  );

  // Compute selected network early so confidential-chain hooks get reactive values.
  const selectedNetworkData = useMemo(
    () => networks?.find((n) => n.id === selectedNetwork),
    [networks, selectedNetwork]
  );
  const registryAddress = selectedNetworkData?.identityRegistry as
    | `0x${string}`
    | undefined;

  const { mutateAsync: writeContractAsync } = useWriteContract();
  const publicClient = usePublicClient({
    chainId: selectedNetworkData?.chainId,
  });
  const { mutateAsync: signTypedDataAsync } = useSignTypedData();

  const { mutateAsync: signMessageAsync } = useSignMessage();
  const [isAuthorizingWallet, setIsAuthorizingWallet] = useState(false);
  const walletStatus = useQuery(
    trpc.attestation.walletStatus.queryOptions(
      { address: address ?? "" },
      { enabled: Boolean(address && isConnected && isVerified) }
    )
  );
  const { refetch: refetchWalletStatus } = walletStatus;
  const linked = walletStatus.data?.linked;
  const walletAction = linked ? "Confirm wallet" : "Link wallet";
  const handleWalletAuthorization = useCallback(async () => {
    if (!address || linked === undefined) {
      return;
    }
    setClientError(null);
    setIsAuthorizingWallet(true);
    try {
      const params = {
        address,
        chainId: activeChainId,
        signMessage: (message: string) =>
          signMessageAsync({ account: address as `0x${string}`, message }),
      };
      if (linked) {
        await authClient.siwe.verifyWallet(params);
      } else {
        await withPasskeyConfirmation(() => authClient.siwe.linkWallet(params));
      }
      await authClient.getSession({ query: { disableCookieCache: true } });
      await refetchWalletStatus();
    } catch (error) {
      setClientError(
        error instanceof Error ? error.message : "Wallet confirmation failed"
      );
    } finally {
      setIsAuthorizingWallet(false);
    }
  }, [address, activeChainId, linked, signMessageAsync, refetchWalletStatus]);

  const [isSubmitting, setIsSubmitting] = useState(false);

  // Refresh attestation status mutation
  const {
    isPending: isRefreshing,
    mutate: refreshAttestation,
    mutateAsync: refreshAttestationAsync,
  } = useMutation(
    trpc.attestation.refresh.mutationOptions({
      onSuccess: () => {
        refetchNetworks().catch(reportRejection);
      },
    })
  );

  // Poll blockchain status for pending submissions
  // The refresh mutation checks the actual blockchain and updates the DB
  useEffect(() => {
    const pendingNetworkIds =
      networks?.filter((n) => n.hasSubmittedAttestations).map((n) => n.id) ??
      [];
    if (pendingNetworkIds.length === 0) {
      return;
    }

    const interval = setInterval(() => {
      for (const networkId of pendingNetworkIds) {
        refreshAttestation({ networkId });
      }
    }, 8000);

    return () => clearInterval(interval);
  }, [networks, refreshAttestation]);

  // Derived state - memoized for performance
  const showComplianceAccess = useMemo(
    () =>
      Boolean(
        selectedNetworkData?.attestation?.status === "confirmed" &&
          selectedNetworkData?.identityRegistry &&
          selectedNetworkData?.complianceRules
      ),
    [selectedNetworkData]
  );

  const confirmedAttestedWalletAddress =
    selectedNetworkData?.attestation?.status === "confirmed"
      ? selectedNetworkData.attestation.walletAddress
      : null;
  const attestationCheckAddress =
    confirmedAttestedWalletAddress ?? address ?? "";

  const { data: onChainStatus, isLoading: isCheckingOnChain } = useQuery(
    trpc.compliantToken.isAttested.queryOptions(
      {
        networkId: selectedNetworkData?.id ?? "",
        address: attestationCheckAddress,
      },
      {
        enabled: Boolean(
          showComplianceAccess &&
            selectedNetworkData?.id &&
            attestationCheckAddress
        ),
        staleTime: 30_000,
      }
    )
  );

  const { needsReAttestation, showComplianceCard } =
    resolveOnChainAttestationViewState({
      attestedWalletAddress: confirmedAttestedWalletAddress,
      connectedWalletAddress: address ?? null,
      isCheckingOnChain,
      onChainStatus,
      showComplianceAccess,
    });

  const { data: complianceAccess } = useQuery(
    trpc.compliantToken.complianceAccess.queryOptions(
      {
        networkId: selectedNetworkData?.id ?? "",
        walletAddress: address ?? "",
      },
      {
        enabled: Boolean(
          showComplianceCard && selectedNetworkData?.id && address
        ),
      }
    )
  );

  const complianceGranted = Boolean(complianceAccess?.granted);
  const complianceTxHash = complianceAccess?.granted
    ? complianceAccess?.txHash
    : null;
  const complianceExplorerUrl = complianceAccess?.granted
    ? complianceAccess?.explorerUrl
    : null;

  // Auto-select first network if none selected
  useEffect(() => {
    const first = networks?.[0];
    if (first && !selectedNetwork) {
      setSelectedNetwork(first.id);
    }
  }, [networks, selectedNetwork]);

  const handleSubmit = useCallback(async () => {
    if (
      !(
        selectedNetwork &&
        address &&
        registryAddress &&
        selectedNetworkData &&
        publicClient
      )
    ) {
      return;
    }

    setClientError(null);

    if (activeChainId !== selectedNetworkData.chainId) {
      setClientError(
        `Switch your wallet to ${selectedNetworkData.name} before submitting an attestation.`
      );
      return;
    }

    setIsSubmitting(true);
    try {
      const attributeMask = ATTR.ALL;

      const block = await publicClient.getBlock();
      const contract = {
        address: registryAddress,
        abi: identityRegistryAbi,
        args: [address as `0x${string}`] as const,
        blockHash: block.hash,
        requireCanonical: true,
      };
      const [revision, attestationId] = await Promise.all([
        publicClient.readContract({ ...contract, functionName: "revisions" }),
        publicClient.readContract({
          ...contract,
          functionName: "currentAttestationId",
        }),
      ]);
      const targetRevision = BigInt(
        getConsentRevision(revision, attestationId !== 0n)
      );
      const consentDomain = getAttestPermitDomain(
        selectedNetworkData.chainId,
        registryAddress
      );
      const consentDeadline = Math.floor(Date.now() / 1000) + 3600;

      const consentSig = await signTypedDataAsync({
        domain: consentDomain,
        types: CONSENT_TYPES,
        primaryType: "UserConsent",
        message: {
          user: address as `0x${string}`,
          attributeMask,
          chainId: BigInt(selectedNetworkData.chainId),
          revision: targetRevision,
          deadline: BigInt(consentDeadline),
        },
      });

      const result = await createPermitMutation.mutateAsync({
        networkId: selectedNetwork,
        walletAddress: address,
        consent: {
          attributeMask,
          deadline: consentDeadline,
          signature: consentSig,
        },
      });
      if (!("permit" in result)) {
        return;
      }
      const { permit, encryptedAttributes } = result;

      const {
        r: consentR,
        s: consentS,
        v: consentV,
      } = toContractSignature(consentSig);

      const txHash = await writeContractAsync({
        chainId: selectedNetworkData.chainId,
        address: registryAddress,
        abi: identityRegistryAbi,
        functionName: "attestWithPermit",
        args: [
          {
            proofSetHash: permit.proofSetHash as `0x${string}`,
            consentDigest: permit.consentDigest,
            policyVersion: permit.policyVersion,
            deadline: BigInt(permit.deadline),
            v: permit.v,
            r: permit.r as `0x${string}`,
            s: permit.s as `0x${string}`,
          },
          consentV,
          consentR,
          consentS,
          attributeMask,
          BigInt(consentDeadline),
          encryptedAttributes,
        ],
        ...getConfidentialGasOverride(
          "attestWithPermit",
          selectedNetworkData.chainId
        ),
      });

      await recordSubmissionMutation.mutateAsync({
        issuanceId: result.issuanceId,
        networkId: selectedNetwork,
        txHash,
      });
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Attestation failed";
      setClientError(message);
    } finally {
      setIsSubmitting(false);
    }
  }, [
    selectedNetwork,
    address,
    activeChainId,
    registryAddress,
    selectedNetworkData,
    publicClient,
    createPermitMutation,
    signTypedDataAsync,
    writeContractAsync,
    recordSubmissionMutation,
  ]);

  const handleRefresh = useCallback(async () => {
    if (!selectedNetwork) {
      return;
    }

    await refreshAttestationAsync({
      networkId: selectedNetwork,
    });
  }, [selectedNetwork, refreshAttestationAsync]);

  // Count confirmed attestations
  const confirmedCount =
    networks?.filter((n) => n.attestation?.status === "confirmed").length || 0;

  if (!isVerified) {
    return (
      <Card className="border-dashed">
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-lg">
            <Stamp className="h-5 w-5" />
            On-Chain Attestation
          </CardTitle>
          <CardDescription>
            Register your verified identity on blockchain networks
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Alert>
            <Lock className="h-4 w-4" />
            <AlertDescription>
              Complete identity verification first to enable on-chain
              attestation.
            </AlertDescription>
          </Alert>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <Collapsible onOpenChange={setIsOpen} open={isOpen}>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Stamp className="h-5 w-5 text-primary" />
              <CardTitle className="text-lg">On-Chain Attestation</CardTitle>
              {confirmedCount > 0 && (
                <Badge className="ml-2" variant="secondary">
                  {confirmedCount} network{confirmedCount === 1 ? "" : "s"}
                </Badge>
              )}
            </div>
            <CollapsibleTrigger asChild>
              <Button
                aria-label={
                  isOpen
                    ? "Collapse on-chain attestation"
                    : "Expand on-chain attestation"
                }
                size="sm"
                variant="ghost"
              >
                <ChevronDown
                  className={`h-4 w-4 transition-transform ${isOpen ? "rotate-180" : ""}`}
                />
              </Button>
            </CollapsibleTrigger>
          </div>
          <CardDescription>
            Register your verified identity on blockchain networks for DeFi
            compliance
          </CardDescription>
        </CardHeader>

        <CollapsibleContent>
          <CardContent className="space-y-4">
            <AttestationContentBody
              address={address}
              complianceExplorerUrl={complianceExplorerUrl ?? null}
              complianceGranted={complianceGranted}
              complianceTxHash={complianceTxHash}
              error={
                createPermitMutation.error?.message ?? clientError ?? undefined
              }
              invalidateComplianceAccess={() => {
                if (selectedNetworkData?.id && address) {
                  queryClient
                    .invalidateQueries(
                      trpc.compliantToken.complianceAccess.queryFilter({
                        networkId: selectedNetworkData.id,
                        walletAddress: address,
                      })
                    )
                    .catch(reportRejection);
                }
              }}
              isCheckingOnChain={isCheckingOnChain}
              isConnected={isConnected}
              isRefreshing={isRefreshing}
              isSubmitting={isSubmitting}
              needsReAttestation={needsReAttestation}
              networks={networks}
              networksLoading={networksLoading}
              onNetworkSelect={setSelectedNetwork}
              onRefresh={asyncHandler(handleRefresh)}
              onSubmit={asyncHandler(handleSubmit)}
              selectedNetwork={selectedNetwork}
              selectedNetworkData={selectedNetworkData}
              showComplianceCard={showComplianceCard}
              walletAuthorization={
                walletStatus.data?.linked &&
                walletStatus.data.canSubmit ? null : (
                  <div className="space-y-2">
                    {clientError ? (
                      <Alert variant="destructive">
                        <AlertDescription>{clientError}</AlertDescription>
                      </Alert>
                    ) : null}
                    {walletStatus.isError ? (
                      <Button
                        onClick={asyncHandler(async () => {
                          await refetchWalletStatus();
                        })}
                      >
                        Retry wallet check
                      </Button>
                    ) : (
                      <Button
                        disabled={!walletStatus.data || isAuthorizingWallet}
                        onClick={asyncHandler(handleWalletAuthorization)}
                      >
                        {walletStatus.data ? walletAction : "Checking wallet…"}
                      </Button>
                    )}
                  </div>
                )
              }
            />
          </CardContent>
        </CollapsibleContent>
      </Collapsible>
    </Card>
  );
}

const STATUS_VARIANT: Record<
  string,
  "warning" | "info" | "success" | "destructive"
> = {
  pending: "warning",
  submitted: "info",
  confirmed: "success",
  revoked: "warning",
  superseded: "warning",
  revocation_pending: "warning",
  evidence_expired: "warning",
  evidence_inactive: "warning",
};

const STATUS_LABEL: Partial<Record<string, string>> = {
  revocation_pending: "Revocation pending",
  evidence_expired: "Verification evidence expired",
  evidence_inactive: "Verification evidence no longer current",
};

// Network type from tRPC may have slightly different status typing
interface ApiNetworkStatus {
  attestation: {
    id: string;
    status:
      | "pending"
      | "submitted"
      | "confirmed"
      | "expired"
      | "evidence_expired"
      | "evidence_inactive"
      | "revoked"
      | "revocation_pending"
      | "superseded"
      | null;
    txHash: string | null;
    submissionHash: string | null;
    submissionExplorerUrl?: string;
    blockNumber: number | null;
    confirmedAt: string | null;
    revokedAt: string | null;
    errorMessage: string | null;
    explorerUrl?: string;
    walletAddress: string;
  } | null;
  chainId: number;
  complianceRules?: string | null;
  explorer?: string;
  features: string[];
  id: string;
  identityRegistry?: string | null;
  name: string;
  openPermit?: {
    submissionHash: string | null;
    submissionExplorerUrl?: string;
  } | null;
  type: "confidential" | "evm";
}

interface AttestationContentBodyProps {
  address: string | undefined;
  complianceExplorerUrl: string | null;
  complianceGranted: boolean;
  complianceTxHash: string | null;
  error: string | undefined;
  invalidateComplianceAccess: () => void;
  isCheckingOnChain: boolean;
  isConnected: boolean;
  isRefreshing: boolean;
  isSubmitting: boolean;
  needsReAttestation: boolean;
  networks: ApiNetworkStatus[] | undefined;
  networksLoading: boolean;
  onNetworkSelect: (networkId: string) => void;
  onRefresh: () => void;
  onSubmit: () => void;
  selectedNetwork: string | null;
  selectedNetworkData: ApiNetworkStatus | undefined;
  showComplianceCard: boolean;
  walletAuthorization: React.ReactNode;
}

/**
 * Content body for attestation card.
 * Uses guard clauses for clearer control flow than IIFE.
 */
const AttestationContentBody = memo(function AttestationContentBody({
  isConnected,
  networksLoading,
  networks,
  address,
  selectedNetwork,
  selectedNetworkData,
  onNetworkSelect,
  onSubmit,
  onRefresh,
  isSubmitting,
  isRefreshing,
  error,
  showComplianceCard,
  complianceGranted,
  complianceTxHash,
  complianceExplorerUrl,
  walletAuthorization,
  invalidateComplianceAccess,
  isCheckingOnChain,
  needsReAttestation,
}: Readonly<AttestationContentBodyProps>) {
  // Guard: Wallet not connected
  if (!isConnected) {
    return (
      <div className="flex flex-col items-center gap-4 py-4">
        <Wallet className="h-12 w-12 text-muted-foreground" />
        <p className="text-center text-muted-foreground text-sm">
          Connect your wallet to register your identity on-chain
        </p>
        <appkit-button />
      </div>
    );
  }

  // Guard: Loading networks
  if (networksLoading) {
    return (
      <div className="flex items-center justify-center py-8">
        <Spinner size="lg" />
      </div>
    );
  }

  // Guard: No networks available
  if (!(networks && networks.length > 0)) {
    return (
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <AlertTriangle />
          </EmptyMedia>
          <EmptyTitle>No Networks Available</EmptyTitle>
          <EmptyDescription>
            No blockchain networks are configured. Contact support if this
            persists.
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  // Main content: Networks loaded and available
  return (
    <>
      <fieldset className="space-y-3">
        <Label asChild>
          <legend>Select Network</legend>
        </Label>
        <div className="grid gap-2 sm:grid-cols-2">
          {networks.map((network) => (
            <NetworkCard
              isSelected={selectedNetwork === network.id}
              key={network.id}
              network={network}
              onSelect={() => onNetworkSelect(network.id)}
            />
          ))}
        </div>
      </fieldset>

      {selectedNetworkData &&
        address &&
        (walletAuthorization ?? (
          <NetworkActions
            attestedWalletAddress={
              selectedNetworkData.attestation?.walletAddress
            }
            error={error}
            isRefreshing={isRefreshing}
            isSubmitting={isSubmitting}
            needsReAttestation={needsReAttestation}
            network={selectedNetworkData}
            onRefresh={onRefresh}
            onSubmit={onSubmit}
            walletAddress={address}
          />
        ))}

      {needsReAttestation ? (
        <Alert variant="warning">
          <AlertTriangle className="h-4 w-4" />
          <AlertDescription>
            <strong>Re-attestation Required.</strong> The current wallet is no
            longer attested on-chain for this network. Submit a new attestation
            to restore compliance access.
          </AlertDescription>
        </Alert>
      ) : null}

      {selectedNetworkData?.attestation?.status === "confirmed" &&
      isCheckingOnChain ? (
        <div className="flex items-center gap-2 text-muted-foreground text-sm">
          <Spinner size="sm" />
          <span>Verifying on-chain attestation…</span>
        </div>
      ) : null}

      {showComplianceCard ? (
        <ComplianceAccessCard
          complianceRules={
            selectedNetworkData?.complianceRules as `0x${string}` | null
          }
          expectedChainId={selectedNetworkData?.chainId}
          expectedNetworkName={selectedNetworkData?.name}
          grantedExplorerUrl={complianceExplorerUrl}
          grantedTxHash={complianceTxHash}
          identityRegistry={
            selectedNetworkData?.identityRegistry as `0x${string}` | null
          }
          isGranted={complianceGranted}
          onGranted={invalidateComplianceAccess}
        />
      ) : null}

      {selectedNetworkData?.type === "confidential" && (
        <Alert variant="info">
          <Lock className="h-4 w-4" />
          <AlertDescription className="text-xs">
            Your on-chain attestation contains your encrypted compliance level
            and blacklist status.
          </AlertDescription>
        </Alert>
      )}
    </>
  );
});

/**
 * Individual network card for selection.
 * Memoized to prevent re-renders when parent state changes.
 */
function getStatusIcon(status: string | undefined) {
  if (status === "confirmed") {
    return <CheckCircle className="h-3 w-3" />;
  }
  if (
    status === "expired" ||
    status === "evidence_expired" ||
    status === "evidence_inactive"
  ) {
    return <AlertTriangle className="h-3 w-3" />;
  }
  if (status) {
    return <Spinner className="size-3" />;
  }
  return null;
}

const NetworkCard = memo(function NetworkCard({
  network,
  isSelected,
  onSelect,
}: Readonly<{
  network: ApiNetworkStatus;
  isSelected: boolean;
  onSelect: () => void;
}>) {
  const status = network.attestation?.status ?? undefined;
  const statusLabel = status && (STATUS_LABEL[status] ?? status);
  const statusIcon = getStatusIcon(status);

  return (
    <button
      className={cn(
        "flex w-full items-center gap-3 rounded-lg border p-3 text-left transition-colors",
        isSelected
          ? "border-primary bg-primary/5 ring-1 ring-primary/20"
          : "border-border bg-card hover:border-primary/50 hover:bg-accent/50"
      )}
      onClick={onSelect}
      type="button"
    >
      <div
        className={cn(
          "size-2.5 shrink-0 rounded-full",
          network.type === "confidential" ? "bg-info" : "bg-primary"
        )}
      />
      <div className="min-w-0 flex-1">
        <p className="font-medium text-sm">{network.name}</p>
        <p className="text-muted-foreground text-xs">
          {network.type === "confidential" ? "Encrypted" : "Standard"}
        </p>
      </div>
      {network.attestation && status ? (
        <Badge className="shrink-0" variant={STATUS_VARIANT[status]}>
          {statusIcon}
          <span className="ml-1 capitalize">{statusLabel}</span>
        </Badge>
      ) : null}
    </button>
  );
});

/**
 * Actions for the selected network.
 * Memoized to prevent re-renders when unrelated parent state changes.
 */
const NetworkActions = memo(function NetworkActions({
  network,
  walletAddress,
  attestedWalletAddress,
  onSubmit,
  onRefresh,
  isSubmitting,
  isRefreshing,
  error,
  needsReAttestation,
}: Readonly<{
  network: ApiNetworkStatus;
  walletAddress: string;
  attestedWalletAddress?: string | undefined;
  onSubmit: () => void;
  onRefresh: () => void;
  isSubmitting: boolean;
  isRefreshing: boolean;
  error?: string | undefined;
  needsReAttestation: boolean;
}>) {
  const { disconnect } = useDisconnect();
  const chainId = useChainId();
  const { mutate: switchChain, isPending: isSwitching } = useSwitchChain();
  const attestation = network.attestation;
  const isChainMismatch = chainId !== network.chainId;
  const walletMismatch =
    Boolean(attestedWalletAddress) &&
    walletAddress.toLowerCase() !== attestedWalletAddress?.toLowerCase();
  const chainMismatchNotice = isChainMismatch ? (
    <Alert variant="warning">
      <AlertTriangle className="h-4 w-4" />
      <AlertDescription className="flex flex-col gap-3 text-sm sm:flex-row sm:items-center sm:justify-between">
        <span>
          Switch your wallet to <strong>{network.name}</strong> before sending
          an attestation transaction.
        </span>
        <Button
          disabled={isSwitching}
          onClick={() => switchChain({ chainId: network.chainId })}
          size="sm"
          variant="outline"
        >
          {isSwitching ? <Spinner className="mr-2" /> : null}
          Switch Network
        </Button>
      </AlertDescription>
    </Alert>
  ) : null;

  if (attestation?.status === "revocation_pending") {
    return (
      <Alert variant="warning">
        <Spinner className="size-5" />
        <AlertTitle>Attestation Revocation Pending</AlertTitle>
      </Alert>
    );
  }

  if (attestation?.status === "evidence_expired") {
    return (
      <Alert variant="warning">
        <AlertTriangle className="size-5" />
        <AlertTitle>Verification evidence expired</AlertTitle>
        <AlertDescription>
          Verify your identity again to create a current attestation.
        </AlertDescription>
      </Alert>
    );
  }

  // Already confirmed
  if (attestation?.status === "confirmed") {
    return (
      <div className="space-y-3">
        {(needsReAttestation || walletMismatch) && chainMismatchNotice}

        <Alert variant="success">
          <CheckCircle className="h-5 w-5" />
          <AlertTitle>Attested on {network.name}</AlertTitle>
          <AlertDescription>
            {attestation.blockNumber !== null && (
              <span>Block: {attestation.blockNumber}</span>
            )}
            {attestation.blockNumber !== null && attestation.confirmedAt && (
              <span> · </span>
            )}
            {attestation.confirmedAt ? (
              <span>
                Confirmed:{" "}
                {new Date(attestation.confirmedAt).toLocaleDateString()}
              </span>
            ) : null}
          </AlertDescription>
        </Alert>

        {network.openPermit?.submissionHash ? (
          <Alert variant="info">
            <AlertTitle>New submission waiting for finality</AlertTitle>
            <AlertDescription>
              <span className="font-mono break-all">
                {network.openPermit.submissionHash}
              </span>
              {network.openPermit.submissionExplorerUrl ? (
                <a
                  className="underline"
                  href={network.openPermit.submissionExplorerUrl}
                  rel="noopener noreferrer"
                  target="_blank"
                >
                  View reported transaction
                </a>
              ) : null}
            </AlertDescription>
          </Alert>
        ) : null}

        {/* Wallet display with Change option */}
        {attestedWalletAddress ? (
          <Item size="sm" variant="muted">
            <ItemContent>
              <ItemDescription>Attested Wallet</ItemDescription>
              <ItemTitle>
                <code className="font-mono text-sm">
                  {attestedWalletAddress.slice(0, 6)}…
                  {attestedWalletAddress.slice(-4)}
                </code>
              </ItemTitle>
            </ItemContent>
            <ItemActions>
              <Button
                onClick={() => {
                  // wagmi v2 useDisconnect returns void synchronously; tsgolint
                  // sees the underlying mutation Promise. Explicit ignore.
                  // oxlint-disable-next-line typescript/no-floating-promises
                  disconnect();
                }}
                size="sm"
                variant="outline"
              >
                <Wallet className="mr-2 h-3 w-3" />
                Disconnect
              </Button>
            </ItemActions>
          </Item>
        ) : null}

        {walletMismatch ? (
          <Alert variant="warning">
            <AlertTriangle className="h-4 w-4" />
            <AlertDescription className="text-sm">
              <strong>Different Wallet Connected.</strong> Re-attesting will
              register the currently connected wallet on {network.name}.
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="flex gap-2">
          {needsReAttestation || walletMismatch ? (
            <Button
              disabled={isSubmitting || isChainMismatch}
              onClick={onSubmit}
              size="sm"
              variant="outline"
            >
              {isSubmitting ? (
                <Spinner className="mr-2" />
              ) : (
                <RefreshCw className="mr-2 h-4 w-4" />
              )}
              {needsReAttestation ? "Re-attest" : "Update Attestation"}
            </Button>
          ) : null}
          {attestation.explorerUrl ? (
            <Button asChild size="sm" variant="outline">
              <a
                href={attestation.explorerUrl}
                rel="noopener noreferrer"
                target="_blank"
              >
                View on Explorer
                <ExternalLink className="ml-2 h-3 w-3" />
              </a>
            </Button>
          ) : null}
        </div>
      </div>
    );
  }

  // Submitted - waiting for confirmation
  if (
    attestation?.status === "submitted" ||
    attestation?.status === "pending"
  ) {
    return (
      <div className="space-y-3">
        <Alert variant="info">
          <Spinner className="size-5" />
          <AlertTitle>
            {attestation.submissionHash
              ? "Submitted, waiting for finality"
              : "Attestation permit open"}
          </AlertTitle>
          <AlertDescription>
            {attestation.submissionHash
              ? `Waiting for finality on ${network.name}.`
              : "Your wallet hasn’t sent the transaction yet."}
          </AlertDescription>
        </Alert>
        {attestation.submissionHash ? (
          <div className="rounded-lg border bg-muted/50 p-2 font-mono text-xs">
            <span className="text-muted-foreground">
              Reported transaction:{" "}
            </span>
            <span className="break-all">{attestation.submissionHash}</span>
          </div>
        ) : null}
        <div className="flex gap-2">
          <Button
            disabled={isRefreshing}
            onClick={onRefresh}
            size="sm"
            variant="outline"
          >
            {isRefreshing ? (
              <Spinner className="mr-2" />
            ) : (
              <RefreshCw className="mr-2 h-4 w-4" />
            )}
            Check Status
          </Button>
          {attestation.submissionExplorerUrl ? (
            <Button asChild size="sm" variant="outline">
              <a
                href={attestation.submissionExplorerUrl}
                rel="noopener noreferrer"
                target="_blank"
              >
                View reported transaction
                <ExternalLink className="ml-2 h-3 w-3" />
              </a>
            </Button>
          ) : null}
        </div>
      </div>
    );
  }

  // Failed - show error and retry option
  if (attestation?.status === "expired") {
    return (
      <div className="space-y-3">
        {chainMismatchNotice}

        <Alert variant="destructive">
          <AlertTriangle className="h-5 w-5" />
          <AlertTitle>Attestation Permit Expired</AlertTitle>
          {attestation.errorMessage ? (
            <AlertDescription>
              {getUserFriendlyError(attestation.errorMessage)}
            </AlertDescription>
          ) : null}
        </Alert>
        {attestation.txHash ? (
          <div className="rounded-lg border bg-muted/50 p-2 font-mono text-xs">
            <span className="text-muted-foreground">TX: </span>
            <span className="break-all">{attestation.txHash}</span>
          </div>
        ) : null}
        <Button
          disabled={isSubmitting || isChainMismatch}
          onClick={() => onSubmit()}
          size="sm"
        >
          {isSubmitting ? (
            <Spinner className="mr-2" />
          ) : (
            <RefreshCw className="mr-2 h-4 w-4" />
          )}
          Retry Attestation
        </Button>
      </div>
    );
  }

  // Not attested - show submit button
  return (
    <div className="space-y-3">
      {chainMismatchNotice}

      <Item size="sm" variant="outline">
        <ItemContent>
          <ItemDescription>Connected Wallet</ItemDescription>
          <ItemTitle>
            <code className="font-mono text-sm">
              {walletAddress.slice(0, 6)}…{walletAddress.slice(-4)}
            </code>
          </ItemTitle>
          <p className="mt-1 text-muted-foreground text-xs">
            Your verified identity will be attested to this wallet on{" "}
            {network.name}.
          </p>
        </ItemContent>
        <ItemActions>
          <Button
            onClick={() => {
              // wagmi v2 useDisconnect returns void synchronously; tsgolint
              // sees the underlying mutation Promise. Explicit ignore.
              // oxlint-disable-next-line typescript/no-floating-promises
              disconnect();
            }}
            size="sm"
            variant="outline"
          >
            <Wallet className="mr-2 h-3 w-3" />
            Change
          </Button>
        </ItemActions>
      </Item>

      {error ? (
        <Alert variant="destructive">
          <AlertTriangle className="h-4 w-4" />
          <AlertDescription>{getUserFriendlyError(error)}</AlertDescription>
        </Alert>
      ) : null}

      <Button
        className="w-full"
        disabled={isSubmitting || isChainMismatch}
        onClick={() => onSubmit()}
      >
        {isSubmitting ? (
          <Spinner aria-hidden="true" className="mr-2" />
        ) : (
          <Stamp className="mr-2 h-4 w-4" />
        )}
        Register on {network.name}
      </Button>
    </div>
  );
});
