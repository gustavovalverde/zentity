"use client";

import type { ProofResult, QueryResult } from "@zkpassport/sdk";
import type { FlowStage } from "./status-display";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import {
  useCallback,
  useEffect,
  useEffectEvent,
  useRef,
  useState,
} from "react";
import { toast } from "sonner";

import { env } from "@/env";
import { asyncHandler, reportRejection } from "@/lib/async-handler";
import { useSession } from "@/lib/auth/auth-client";
import {
  buildProfileSecretDataFromPassportDisclosure,
  storeProfileSecretWithMaterial,
} from "@/lib/identity/verification/profile-vault";
import { useVerificationBindingAuth } from "@/lib/identity/verification/state";
import {
  getCachedBindingMaterial,
  setCachedBindingMaterial,
} from "@/lib/privacy/credentials/cache";
import {
  acquirePasskeyMaterial,
  detectAuthMode,
} from "@/lib/privacy/zk/binding-context";
import { trpc as trpcClient, useTRPC } from "@/lib/trpc/client";

import { BindingAuthDialog } from "../binding-auth-dialog";
import { QrDisplay } from "./qr-display";
import { StatusDisplay } from "./status-display";

const TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes
const FHE_POLL_INITIAL_MS = 2000;
const FHE_POLL_MAX_MS = 8000;
const FHE_POLL_MAX_ATTEMPTS = 20;

interface DisclosedData {
  dateOfBirth: string | null;
  documentType: string | null;
  fullName: string | null;
  issuingCountry: string | null;
  nationality: string | null;
  nationalityCode: string | null;
}

interface ZkPassportFlowProps {
  onComplete?: () => void;
}

type VaultStoreOutcome = "stored" | "pending";

/**
 * Override the SDK's client-side verify() to skip expensive WASM proof
 * verification in the browser. The server re-verifies all proofs in
 * passportChip.submitResult, so the client-side check only duplicates
 * work and blocks the main thread.
 *
 * Uses Object.defineProperty because simple assignment may be silently
 * ignored if the bundler emits non-writable prototype descriptors.
 */
function bypassClientProofVerification(zkpassport: object): void {
  Object.defineProperty(zkpassport, "verify", {
    value: async () => ({ verified: true }),
    writable: true,
    configurable: true,
  });
}

export function ZkPassportFlow({ onComplete }: Readonly<ZkPassportFlowProps>) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const trpc = useTRPC();
  const { data: session } = useSession();
  const [stage, setStage] = useState<FlowStage>("connecting");
  const [url, setUrl] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [proofsGenerated, setProofsGenerated] = useState(0);
  const [proofsTotal, setProofsTotal] = useState(0);
  const [scanAttempt, setScanAttempt] = useState(0);
  const vaultSkippedRef = useRef(false);

  // Vault storage state
  const disclosedRef = useRef<DisclosedData | null>(null);
  const {
    bindingAuthMode,
    bindingAuthOpen,
    requestBindingAuth,
    setBindingAuthOpen,
  } = useVerificationBindingAuth();

  const enterFinalizing = useCallback(() => {
    queryClient
      .resetQueries(trpc.passportChip.status.queryFilter())
      .catch(reportRejection);
    setStage("finalizing");
  }, [queryClient, trpc]);

  const requestVaultRetry = useCallback(
    (disclosed: DisclosedData, message: string) => {
      disclosedRef.current = disclosed;
      toast.warning(message);
      setStage("vault_pending");
    },
    []
  );

  const persistProfileSecret = useCallback(
    async (
      disclosed: DisclosedData,
      cachedBindingMaterial: Parameters<
        typeof storeProfileSecretWithMaterial
      >[0]["cachedBindingMaterial"]
    ) => {
      const userId = session?.user?.id;
      if (!userId) {
        throw new Error(
          "The credential required to encrypt your identity data is unavailable."
        );
      }

      await storeProfileSecretWithMaterial({
        cachedBindingMaterial,
        profileData: buildProfileSecretDataFromPassportDisclosure(disclosed),
        userId,
      });
    },
    [session]
  );

  /**
   * Store profile secret in the user's encrypted vault.
   * Returns "stored" when persisted, "pending" when user action is still needed.
   */
  const storeVault = useCallback(
    async (disclosed: DisclosedData): Promise<VaultStoreOutcome> => {
      const userId = session?.user?.id;
      if (!userId) {
        requestVaultRetry(
          disclosed,
          "Your session expired before your identity data could be secured. Sign in again and retry."
        );
        return "pending";
      }

      vaultSkippedRef.current = false;
      let cached = getCachedBindingMaterial();

      if (!cached) {
        const authModeInfo = await detectAuthMode();
        if (!authModeInfo) {
          requestVaultRetry(
            disclosed,
            "No credential is available to encrypt your identity data. Retry after re-authenticating."
          );
          return "pending";
        }

        if (authModeInfo.mode === "passkey") {
          const material = await acquirePasskeyMaterial(
            authModeInfo.passkeyCreds
          );
          if (material) {
            setCachedBindingMaterial(material);
            cached = material;
          } else {
            requestVaultRetry(
              disclosed,
              "Passkey confirmation was cancelled before your identity data could be saved."
            );
            return "pending";
          }
        } else {
          // Password or recovery key: ask for it again
          disclosedRef.current = disclosed;
          requestBindingAuth(authModeInfo.mode);
          return "pending";
        }
      }

      if (!cached) {
        requestVaultRetry(
          disclosed,
          "The credential required to encrypt your identity data is unavailable. Retry to continue."
        );
        return "pending";
      }

      try {
        await persistProfileSecret(disclosed, cached);
        disclosedRef.current = null;
      } catch (error) {
        console.error("[passport-chip] Profile secret storage failed:", error);
        requestVaultRetry(
          disclosed,
          "Identity data could not be saved to your vault. Retry to enable identity sharing with applications."
        );
        return "pending";
      }
      return "stored";
    },
    [persistProfileSecret, requestBindingAuth, requestVaultRetry, session]
  );

  /**
   * Called when BindingAuthDialog succeeds — credential cache is now populated.
   */
  const handleBindingAuthSuccess = useCallback(async () => {
    setBindingAuthOpen(false);
    const disclosed = disclosedRef.current;
    const userId = session?.user?.id;

    if (disclosed && userId) {
      const cached = getCachedBindingMaterial();
      if (cached) {
        try {
          await persistProfileSecret(disclosed, cached);
          disclosedRef.current = null;
          vaultSkippedRef.current = false;
          enterFinalizing();
          return;
        } catch (error) {
          console.error(
            "[passport-chip] Profile secret storage failed:",
            error
          );
        }
      }

      requestVaultRetry(
        disclosed,
        "Identity data could not be saved to your vault. Retry to enable identity sharing with applications."
      );
      return;
    }

    setStage("vault_pending");
  }, [
    enterFinalizing,
    persistProfileSecret,
    requestVaultRetry,
    session,
    setBindingAuthOpen,
  ]);

  /**
   * If user closes the dialog without authenticating, show vault_pending
   * so they can retry. Preserve disclosedRef so PII isn't garbage-collected.
   */
  const handleBindingAuthOpenChange = useCallback(
    (open: boolean) => {
      if (!open) {
        setBindingAuthOpen(false);
        if (stage === "verifying" && disclosedRef.current) {
          setStage("vault_pending");
        }
      }
    },
    [stage, setBindingAuthOpen]
  );

  const handleRetryVault = useCallback(() => {
    const disclosed = disclosedRef.current;
    if (disclosed) {
      storeVault(disclosed)
        .then((stored) => {
          if (stored === "stored") {
            enterFinalizing();
          }
        })
        .catch(reportRejection);
    }
  }, [enterFinalizing, storeVault]);

  const handleSkipVault = useCallback(() => {
    vaultSkippedRef.current = true;
    setBindingAuthOpen(false);
    disclosedRef.current = null;
    enterFinalizing();
  }, [enterFinalizing, setBindingAuthOpen]);

  const submitResult = useMutation(
    trpc.passportChip.submitResult.mutationOptions({
      onSuccess: (data) => {
        storeVault(data.disclosed)
          .then((stored) => {
            // A successful vault write can move straight into finalizing.
            // Pending states keep the user in the vault flow until they retry or skip.
            if (stored === "stored") {
              enterFinalizing();
            }
          })
          .catch(reportRejection);
      },
      onError: (error: { message: string }) => {
        setErrorMessage(error.message);
        setStage("error");
      },
    })
  );

  const {
    data: fheStatus,
    dataUpdatedAt,
    errorUpdatedAt,
  } = useQuery(
    trpc.passportChip.status.queryOptions(undefined, {
      enabled: stage === "finalizing",
      refetchInterval: (query) => {
        const attempts =
          query.state.dataUpdateCount + query.state.errorUpdateCount;
        if (attempts >= FHE_POLL_MAX_ATTEMPTS) {
          return false;
        }
        return Math.min(FHE_POLL_INITIAL_MS * 1.5 ** attempts, FHE_POLL_MAX_MS);
      },
      refetchIntervalInBackground: true,
    })
  );

  useEffect(() => {
    if (stage !== "finalizing") {
      return;
    }

    if (fheStatus?.fheError) {
      setErrorMessage(
        "We couldn’t finish encrypting your verification data. Try again with the same passport."
      );
      setStage("error");
      return;
    }

    if (fheStatus) {
      if (!(fheStatus.profileSecretStored || vaultSkippedRef.current)) {
        setStage("vault_pending");
        return;
      }

      if (fheStatus.fheComplete) {
        setStage("success");
        return;
      }
    }

    // Update timestamps also change when structural sharing preserves the data.
    if (!(dataUpdatedAt || errorUpdatedAt)) {
      return;
    }
    const { dataUpdateCount = 0, errorUpdateCount = 0 } =
      queryClient.getQueryState(trpc.passportChip.status.queryKey()) ?? {};
    if (dataUpdateCount + errorUpdateCount >= FHE_POLL_MAX_ATTEMPTS) {
      setStage("finalization_timeout");
    }
  }, [dataUpdatedAt, errorUpdatedAt, fheStatus, queryClient, stage, trpc]);

  const startFlow = useEffectEvent(
    async (controller: AbortController, isRetry: boolean) => {
      const { signal } = controller;
      if (isRetry) {
        setStage("connecting");
        setUrl(null);
        setErrorMessage(null);
        setProofsGenerated(0);
        setProofsTotal(0);
        disclosedRef.current = null;
        vaultSkippedRef.current = false;
        setBindingAuthOpen(false);
      }

      try {
        const { NullifierType, VerificationMethod, ZKPassport } = await import(
          "@zkpassport/sdk"
        );
        if (signal.aborted) {
          return;
        }
        const verificationSession =
          await trpcClient.passportChip.createSession.mutate(undefined, {
            signal,
          });
        if (signal.aborted) {
          return;
        }
        const zkpassport = new ZKPassport(
          typeof window === "undefined" ? undefined : window.location.hostname
        );
        bypassClientProofVerification(zkpassport);
        signal.addEventListener("abort", () => zkpassport.clearAllRequests(), {
          once: true,
        });

        const isDevMode =
          env.NEXT_PUBLIC_APP_ENV === "development" ||
          env.NEXT_PUBLIC_APP_ENV === "test";

        const qb = await zkpassport.request({
          name: "Zentity",
          logo: `${env.NEXT_PUBLIC_APP_URL}/icon.png`,
          purpose:
            "Verify your document for the highest level of identity assurance",
          scope: verificationSession.proofScope,
          devMode: isDevMode,
          // The chip path accepts only documents read from their NFC chip; the
          // server rejects every other verification method too.
          allowedVerificationMethods: [VerificationMethod.ICAO_CHIP],
          // Sybil checks need a nullifier only the passport determines; the
          // server rejects salted (OPRF) nullifiers.
          uniqueIdentifierType: NullifierType.NON_SALTED,
        });
        if (signal.aborted) {
          zkpassport.clearAllRequests();
          return;
        }

        let builder = qb
          .gte("age", 18)
          .disclose("birthdate")
          .disclose("nationality")
          .disclose("fullname")
          .disclose("document_type")
          .disclose("issuing_country")
          .bind("custom_data", verificationSession.proofBinding)
          .sanctions("all", "all");

        try {
          builder = builder.facematch("strict");
        } catch {
          // Face match not available for this document — continue without it
        }

        const request = builder.done();

        setUrl(request.url);

        const errors: string[] = [];
        const timeout = setTimeout(() => {
          controller.abort();
          setStage("timeout");
        }, TIMEOUT_MS);
        signal.addEventListener("abort", () => clearTimeout(timeout), {
          once: true,
        });

        request.onRequestReceived(() => {
          if (!signal.aborted) {
            setStage("scanning");
          }
        });

        request.onGeneratingProof(() => {
          if (!signal.aborted) {
            setStage("generating");
          }
        });

        request.onProofGenerated((proof: ProofResult) => {
          if (signal.aborted) {
            return;
          }
          setProofsGenerated((prev) => prev + 1);
          if (proof.total) {
            setProofsTotal(proof.total);
          }
        });

        // The proofs are unverified here; passportChip.submitResult verifies
        // them server-side before anything is recorded.
        request.onSuccess(
          (response: { proofs: ProofResult[]; result: QueryResult }) => {
            if (signal.aborted) {
              return false;
            }
            controller.abort();

            if (response.proofs.length === 0) {
              const detail =
                errors.length > 0
                  ? `Mobile app errors: ${errors.join("; ")}`
                  : "Verification failed. The app returned no proofs.";
              setErrorMessage(detail);
              setStage("error");
              return false;
            }

            setStage("verifying");

            submitResult.mutate({
              verificationSessionId: verificationSession.verificationSessionId,
              requestId: request.requestId,
              proofs: response.proofs as unknown as Record<string, unknown>[],
              result: response.result as unknown as Record<string, unknown>,
            });
            return true;
          }
        );

        request.onReject(() => {
          if (signal.aborted) {
            return;
          }
          controller.abort();
          setErrorMessage("Request was rejected in the ZKPassport app.");
          setStage("error");
        });

        // Non-fatal: collect errors and let onSuccess report the full picture.
        request.onError((error: string) => {
          if (!signal.aborted) {
            console.warn("[zkpassport-bridge] onError (non-fatal)", error);
            errors.push(error);
          }
        });
      } catch (error) {
        if (signal.aborted) {
          return;
        }
        controller.abort();
        setErrorMessage(
          error instanceof Error
            ? error.message
            : "Something went wrong loading the verification app. Please refresh and try again."
        );
        setStage("error");
      }
    }
  );

  useEffect(() => {
    const controller = new AbortController();
    startFlow(controller, scanAttempt > 0).catch(reportRejection);
    return () => controller.abort();
  }, [scanAttempt]);

  const userId = session?.user?.id;

  if (stage === "success") {
    return (
      <StatusDisplay
        onNavigate={() => {
          if (onComplete) {
            onComplete();
          } else {
            router.push("/dashboard");
          }
        }}
        stage="success"
      />
    );
  }

  if (stage === "vault_pending") {
    return (
      <div className="space-y-6">
        <StatusDisplay
          onRetryVault={handleRetryVault}
          onSkipVault={handleSkipVault}
          stage="vault_pending"
        />
        {userId && (
          <BindingAuthDialog
            authMode={bindingAuthMode}
            onOpenChange={handleBindingAuthOpenChange}
            onSuccess={asyncHandler(handleBindingAuthSuccess)}
            open={bindingAuthOpen}
            userId={userId}
          />
        )}
      </div>
    );
  }

  if (stage === "finalization_timeout") {
    return <StatusDisplay onRetry={enterFinalizing} stage={stage} />;
  }

  if (stage === "error" || stage === "timeout") {
    return (
      <StatusDisplay
        errorMessage={errorMessage}
        onRetry={() => setScanAttempt((attempt) => attempt + 1)}
        stage={stage}
      />
    );
  }

  return (
    <div className="space-y-6">
      <StatusDisplay
        proofsGenerated={proofsGenerated}
        proofsTotal={proofsTotal}
        stage={stage}
      />
      {url && stage === "connecting" && <QrDisplay url={url} />}

      {userId && (
        <BindingAuthDialog
          authMode={bindingAuthMode}
          onOpenChange={handleBindingAuthOpenChange}
          onSuccess={asyncHandler(handleBindingAuthSuccess)}
          open={bindingAuthOpen}
          userId={userId}
        />
      )}
    </div>
  );
}
