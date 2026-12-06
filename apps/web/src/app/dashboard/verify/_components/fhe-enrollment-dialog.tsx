"use client";

import type { EnrollmentCredential } from "@/lib/privacy/secrets/catalog";
import type { VaultKey } from "@/lib/privacy/secrets/vault";
import type { VaultAccess } from "@/lib/privacy/secrets/vault-access";

import { TRPCClientError } from "@trpc/client";
import { FileKey, Fingerprint, KeyRound, Loader2 } from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";

import {
  addRecoveryKey,
  RecoveryKeySetup,
} from "@/components/recovery-key-setup";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import {
  hasVaultUnlockMethod,
  VaultUnlockOptions,
  vaultUnlockMethods,
} from "@/components/vault-unlock";
import { asyncHandler, reportRejection } from "@/lib/async-handler";
import { authClient } from "@/lib/auth/auth-client";
import {
  listUserPasskeys,
  registerPasskeyWithPrf,
  signInWithPasskey,
  withPasskeyConfirmation,
} from "@/lib/auth/passkey/client";
import { checkPrfSupport } from "@/lib/auth/passkey/prf";
import { recordClientMetric } from "@/lib/observability/client-metrics";
import { setCachedBindingMaterial } from "@/lib/privacy/credentials/cache";
import { generatePrfSalt } from "@/lib/privacy/credentials/derivation";
import { startBackgroundKeygen } from "@/lib/privacy/fhe/background-keygen";
import {
  completeSavedFheEnrollment,
  enrollFheKeys,
  resumeFheEnrollment,
  VaultEnrollmentConflictError,
} from "@/lib/privacy/fhe/enrollment";
import { prewarmTfheWorker } from "@/lib/privacy/fhe/keygen-client";
import {
  VaultCredentialMismatchError,
  vaultPasskeySalts,
} from "@/lib/privacy/secrets/vault";
import { trpc } from "@/lib/trpc/client";

const WalletConfirmationButton = dynamic(
  () =>
    import("@/components/wallet-confirmation-button").then(
      (module) => module.WalletConfirmationButton
    ),
  { ssr: false }
);

type EnrollmentMethod =
  | "passkey"
  | "password"
  | "create-password"
  | "new-passkey"
  | "recovery-key";
type EnrollmentStage =
  | "idle"
  | "checking"
  | "unlocking"
  | "generating"
  | "encrypting"
  | "uploading"
  | "registering"
  | "finalizing"
  | "done";

const STAGE_LABELS: Record<EnrollmentStage, string> = {
  idle: "",
  checking: "Checking for existing keys...",
  unlocking: "Confirming your identity...",
  generating: "Generating encryption keys (this may take up to a minute)...",
  encrypting: "Encrypting keys on your device...",
  uploading: "Storing encrypted keys...",
  registering: "Connecting to the encryption service...",
  finalizing: "Finishing setup...",
  done: "Ready!",
};

function formatEnrollmentError(err: unknown): string {
  const message = err instanceof Error ? err.message : "Enrollment failed.";
  const lowerMessage = message.toLowerCase();
  if (
    lowerMessage.includes("cancel") ||
    lowerMessage.includes("aborted") ||
    lowerMessage.includes("rejected")
  ) {
    return "Key setup was cancelled. Try again when ready.";
  }
  if (
    lowerMessage === "failed to fetch" ||
    lowerMessage.includes("fhe key generation timed out") ||
    lowerMessage.includes("zk proof generation timed out") ||
    lowerMessage.includes("failed to load noir wasm") ||
    lowerMessage.includes("failed to compile bb wasm")
  ) {
    return "Could not load the local verification assets needed to set up encryption keys. Refresh the page and try again.";
  }

  return message;
}

interface FheEnrollmentDialogProps {
  hasPasskeys: boolean;
  hasPassword: boolean;
  inline?: boolean;
  onComplete?: () => void;
  onOpenChange?: (open: boolean) => void;
  open?: boolean;
  vaultAccess: VaultAccess | null;
}

export function FheEnrollmentDialog({
  open = true,
  onOpenChange,
  inline,
  onComplete,
  hasPasskeys: initialHasPasskeys,
  hasPassword: initialHasPassword,
  vaultAccess: initialVaultAccess,
}: Readonly<FheEnrollmentDialogProps>) {
  const router = useRouter();
  const [refetchedAccess, setRefetchedAccess] = useState<VaultAccess | null>();
  const [refetchedFactors, setRefetchedFactors] = useState<{
    hasPasskey: boolean;
    hasPassword: boolean;
  }>();
  const [accessUnavailable, setAccessUnavailable] = useState(false);
  const [loadingAccess, setLoadingAccess] = useState(false);
  const vaultAccess =
    refetchedAccess === undefined ? initialVaultAccess : refetchedAccess;
  const hasPasskeys = vaultAccess
    ? vaultAccess.passkeys.length > 0
    : (refetchedFactors?.hasPasskey ?? initialHasPasskeys);
  const hasPassword = vaultAccess
    ? vaultAccess.password !== null
    : (refetchedFactors?.hasPassword ?? initialHasPassword);
  const refreshVaultAccess = useCallback(async () => {
    setLoadingAccess(true);
    try {
      const access = await trpc.secrets.access.query();
      setRefetchedAccess(access);
      if (!access) {
        const factors = await trpc.account.recoveryOptions.query();
        if (!factors) {
          throw new Error("Sign in again to check your encryption setup.");
        }
        setRefetchedFactors(factors);
      }
      setAccessUnavailable(false);
      return access;
    } catch (error) {
      setAccessUnavailable(true);
      reportRejection(error);
      return undefined;
    } finally {
      setLoadingAccess(false);
    }
  }, []);
  const pendingRecoveryKey = Boolean(vaultAccess?.recoveryKey);
  const [stage, setStage] = useState<EnrollmentStage>("idle");
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [prfSupported, setPrfSupported] = useState<boolean | null>(null);
  const [recoveryOffer, setRecoveryOffer] = useState<{
    vaultKey: VaultKey;
    creating: boolean;
  } | null>(null);
  const [creatingRecoveryKey, setCreatingRecoveryKey] = useState(false);
  const [needsWalletConfirmation, setNeedsWalletConfirmation] = useState(false);

  const timingRef = useRef<{
    method: string;
    totalStart: number;
    lastAt: number;
    currentStage: EnrollmentStage;
  } | null>(null);

  const advanceStage = useCallback((next: EnrollmentStage) => {
    const timing = timingRef.current;
    if (timing && timing.currentStage !== next) {
      const now = performance.now();
      recordClientMetric({
        name: "client.fhe.enrollment.stage.duration",
        value: now - timing.lastAt,
        attributes: { stage: timing.currentStage, method: timing.method },
      });
      timing.lastAt = now;
      timing.currentStage = next;
    }
    setStage(next);
  }, []);

  const finishTiming = useCallback((result: "ok" | "error") => {
    const timing = timingRef.current;
    if (!timing) {
      return;
    }
    const now = performance.now();
    recordClientMetric({
      name: "client.fhe.enrollment.stage.duration",
      value: now - timing.lastAt,
      attributes: {
        stage: timing.currentStage,
        method: timing.method,
        result,
      },
    });
    recordClientMetric({
      name: "client.fhe.enrollment.total.duration",
      value: now - timing.totalStart,
      attributes: { method: timing.method, result },
    });
    timingRef.current = null;
  }, []);

  useEffect(() => {
    if (inline && (hasPasskeys || hasPassword) && !vaultAccess) {
      startBackgroundKeygen();
    }
  }, [inline, hasPasskeys, hasPassword, vaultAccess]);

  useEffect(() => {
    if (inline || open) {
      prewarmTfheWorker();
      checkPrfSupport()
        .then((r) => setPrfSupported(r.supported))
        .catch(reportRejection);
    }
  }, [inline, open]);

  const savedUnlockMethods = useMemo(() => {
    if (!vaultAccess) {
      return null;
    }
    const methods = vaultUnlockMethods(vaultAccess);
    return {
      ...methods,
      passkeyCredentialIds: prfSupported ? methods.passkeyCredentialIds : [],
    };
  }, [vaultAccess, prfSupported]);

  const availableMethods = useMemo(() => {
    const methods: EnrollmentMethod[] = [];
    const canUsePasskey = savedUnlockMethods
      ? savedUnlockMethods.passkeyCredentialIds.length > 0
      : hasPasskeys && prfSupported !== false;
    if (canUsePasskey) {
      methods.push("passkey");
    }
    if (savedUnlockMethods ? savedUnlockMethods.password : hasPassword) {
      methods.push("password");
    }
    return methods;
  }, [hasPasskeys, hasPassword, prfSupported, savedUnlockMethods]);

  const enrollPasskey = useCallback(
    async (userId: string) => {
      if (!hasPasskeys || prfSupported === false) {
        throw new Error(
          "This passkey doesn't support the encryption features needed. Please try a different passkey or use a password instead."
        );
      }

      const passkeys = await listUserPasskeys();
      if (passkeys.error || !passkeys.data?.length) {
        throw new Error("No passkeys registered.");
      }

      advanceStage("unlocking");
      const availableSalts = await vaultPasskeySalts();
      const salts = savedUnlockMethods
        ? Object.fromEntries(
            Object.entries(availableSalts).filter(([id]) =>
              savedUnlockMethods.passkeyCredentialIds.includes(id)
            )
          )
        : availableSalts;
      const newSalt =
        !savedUnlockMethods && Object.keys(salts).length === 0
          ? generatePrfSalt()
          : null;
      if (!(newSalt || Object.keys(salts).length)) {
        throw new VaultEnrollmentConflictError(
          "Your vault changed. Continue with the credential that opens it."
        );
      }
      const signInResult = await signInWithPasskey(
        newSalt
          ? { prfSalt: newSalt, requirePrf: true }
          : { credentialIdToSalt: salts }
      );
      if (!signInResult.ok) {
        throw new Error(signInResult.message);
      }
      if (!signInResult.credentialId) {
        throw new Error("Missing passkey credential ID.");
      }

      const credentialId = signInResult.credentialId;
      const prfSalt = newSalt ?? salts[credentialId];
      if (!prfSalt) {
        throw new Error(
          "Use a passkey that already opens your encrypted data."
        );
      }
      if (!signInResult.prfOutput) {
        throw new Error(
          "Your passkey didn't return the expected data. Please try again or use a different sign-in method."
        );
      }
      const prfOutput = signInResult.prfOutput;

      setCachedBindingMaterial({
        mode: "passkey",
        prfOutput,
        credentialId,
        prfSalt,
      });

      const credential: EnrollmentCredential = {
        type: "passkey",
        context: { userId, credentialId, prfOutput, prfSalt },
      };
      return await enrollFheKeys({ credential, onStage: advanceStage });
    },
    [hasPasskeys, prfSupported, savedUnlockMethods, advanceStage]
  );

  const enrollOpaque = useCallback(
    async (userId: string) => {
      if (!password.trim()) {
        throw new Error("Enter your password to continue.");
      }

      advanceStage("unlocking");
      const opaqueStart = performance.now();
      const result = await authClient.opaque.verifyPassword({ password });
      recordClientMetric({
        name: "client.opaque.duration",
        value: performance.now() - opaqueStart,
        attributes: { result: result.error ? "error" : "ok" },
      });
      if (!result.data || result.error) {
        throw new Error(
          result.error?.message || "Password verification failed."
        );
      }

      setCachedBindingMaterial({
        mode: "opaque",
        exportKey: result.data.exportKey,
      });

      const credential: EnrollmentCredential = {
        type: "opaque",
        context: {
          userId,
          exportKey: result.data.exportKey,
          credentialVersion: result.data.credentialVersion,
        },
      };
      return await enrollFheKeys({ credential, onStage: advanceStage });
    },
    [password, advanceStage]
  );

  const enrollNewPassword = useCallback(
    async (userId: string) => {
      if (password.trim().length < 10) {
        throw new Error("Password must be at least 10 characters.");
      }

      advanceStage("unlocking");
      const opaqueStart = performance.now();
      // Only a passkey account whose browser lacks PRF gets here, so setting
      // the password needs a passkey sign-in (`recovery-factors.ts`).
      const result = await withPasskeyConfirmation(() =>
        authClient.opaque.setPassword({ password })
      );
      recordClientMetric({
        name: "client.opaque.duration",
        value: performance.now() - opaqueStart,
        attributes: { result: result.error ? "error" : "ok" },
      });
      if (!result.data || result.error) {
        throw new Error(result.error?.message || "Password creation failed.");
      }

      setCachedBindingMaterial({
        mode: "opaque",
        exportKey: result.data.exportKey,
      });

      const credential: EnrollmentCredential = {
        type: "opaque",
        context: {
          userId,
          exportKey: result.data.exportKey,
          credentialVersion: result.data.credentialVersion,
        },
      };
      return await enrollFheKeys({ credential, onStage: advanceStage });
    },
    [password, advanceStage]
  );

  const enrollNewPasskey = useCallback(
    async (userId: string) => {
      advanceStage("unlocking");
      const prfSalt = generatePrfSalt();
      const registration = await registerPasskeyWithPrf({
        name: "Passkey 1",
        prfSalt,
      });
      if (!registration.ok) {
        throw new Error(registration.message);
      }

      const { credentialId, prfOutput } = registration;
      setCachedBindingMaterial({
        mode: "passkey",
        prfOutput,
        credentialId,
        prfSalt,
      });

      const credential: EnrollmentCredential = {
        type: "passkey",
        context: { userId, credentialId, prfOutput, prfSalt },
      };
      return await enrollFheKeys({ credential, onStage: advanceStage });
    },
    [advanceStage]
  );

  const enrollRecoveryKey = useCallback(
    async (userId: string, recoveryKey: Uint8Array) => {
      const credential: EnrollmentCredential = {
        type: "recovery_key",
        context: { userId, recoveryKey },
      };
      const vaultKey = await enrollFheKeys({
        credential,
        onStage: advanceStage,
      });
      setCachedBindingMaterial({
        mode: "recovery_key",
        recoveryKey: recoveryKey.slice(),
      });
      return vaultKey;
    },
    [advanceStage]
  );

  const completeEnrollment = useCallback(() => {
    setRecoveryOffer(null);
    if (onComplete) {
      onComplete();
    } else {
      router.refresh();
      onOpenChange?.(false);
    }
  }, [onComplete, onOpenChange, router]);

  /** Runs one enrollment attempt and rethrows its failure. */
  const runEnrollment = useCallback(
    async (method: EnrollmentMethod, recoveryKey?: Uint8Array) => {
      setError(null);
      const now = performance.now();
      timingRef.current = {
        method,
        totalStart: now,
        lastAt: now,
        currentStage: "checking",
      };
      setStage("checking");

      try {
        const session = await authClient.getSession();
        const userId = session.data?.user?.id;
        if (!userId) {
          throw new Error("Please sign in to continue.");
        }

        if (method !== "recovery-key" && (await completeSavedFheEnrollment())) {
          finishTiming("ok");
          setStage("done");
          toast.success("Encryption keys secured.");
          completeEnrollment();
          return;
        }

        if (
          (method === "create-password" || method === "new-passkey") &&
          (await trpc.credentialBindings.enrollmentStatus.query())
        ) {
          throw new VaultEnrollmentConflictError(
            "Your vault changed. Continue with the credential that opens it."
          );
        }

        let vaultKey: VaultKey;
        if (method === "passkey") {
          vaultKey = await enrollPasskey(userId);
        } else if (method === "password") {
          vaultKey = await enrollOpaque(userId);
        } else if (method === "create-password") {
          vaultKey = await enrollNewPassword(userId);
        } else if (method === "new-passkey") {
          vaultKey = await enrollNewPasskey(userId);
        } else if (recoveryKey) {
          vaultKey = await enrollRecoveryKey(userId, recoveryKey);
        } else {
          throw new Error("Create a recovery key to continue.");
        }

        finishTiming("ok");
        setStage("done");
        toast.success("Encryption keys secured.");
        if (method === "recovery-key") {
          completeEnrollment();
        } else {
          setRecoveryOffer({ vaultKey, creating: false });
        }
      } catch (err) {
        finishTiming("error");
        setStage("idle");
        throw err;
      }
    },
    [
      enrollPasskey,
      enrollOpaque,
      enrollNewPassword,
      enrollNewPasskey,
      enrollRecoveryKey,
      finishTiming,
      completeEnrollment,
    ]
  );

  const handleEnroll = useCallback(
    async (method: EnrollmentMethod) => {
      if (stage !== "idle") {
        return;
      }
      try {
        await runEnrollment(method);
      } catch (err) {
        setError(formatEnrollmentError(err));
        await refreshVaultAccess();
      }
    },
    [stage, runEnrollment, refreshVaultAccess]
  );

  const beginRecoveryKeySetup = async () => {
    setError(null);
    setStage("checking");
    try {
      const { confirmed } =
        await trpc.credentialBindings.recoveryKeyConfirmation.query();
      setNeedsWalletConfirmation(!confirmed);
      if (confirmed) {
        setCreatingRecoveryKey(true);
      }
    } catch (err) {
      setError(formatEnrollmentError(err));
      await refreshVaultAccess();
    } finally {
      setStage("idle");
    }
  };

  const saveRecoveryKey = useCallback(
    async (recoveryKey: Uint8Array) => {
      try {
        const { confirmed } =
          await trpc.credentialBindings.recoveryKeyConfirmation.query();
        if (!confirmed) {
          setNeedsWalletConfirmation(true);
          throw new Error(
            "Confirm with your wallet, then save your recovery key."
          );
        }
        await runEnrollment("recovery-key", recoveryKey);
      } catch (err) {
        const access = await refreshVaultAccess();
        if (
          !access &&
          err instanceof TRPCClientError &&
          err.data?.code === "FORBIDDEN"
        ) {
          const confirmation =
            await trpc.credentialBindings.recoveryKeyConfirmation
              .query()
              .catch(() => null);
          if (confirmation?.confirmed === false) {
            setNeedsWalletConfirmation(true);
            throw new Error(
              "Confirm with your wallet, then save your recovery key.",
              {
                cause: err,
              }
            );
          }
        }
        if (
          creatingRecoveryKey &&
          (err instanceof VaultCredentialMismatchError ||
            err instanceof VaultEnrollmentConflictError)
        ) {
          const message =
            "These recovery words aren't active. Continue with the credential that opens your existing vault.";
          setCreatingRecoveryKey(false);
          setError(message);
          toast.error(message);
          router.refresh();
          throw new Error(message, { cause: err });
        }
        if (access) {
          setCreatingRecoveryKey(false);
          setNeedsWalletConfirmation(false);
          setError(formatEnrollmentError(err));
        }
        throw new Error(formatEnrollmentError(err), { cause: err });
      }
    },
    [creatingRecoveryKey, refreshVaultAccess, router, runEnrollment]
  );

  useEffect(() => {
    if (!(inline || open)) {
      setStage("idle");
      setError(null);
      setPassword("");
      setCreatingRecoveryKey(false);
      setNeedsWalletConfirmation(false);
    }
  }, [inline, open]);

  const isRunning = stage !== "idle" && stage !== "done";
  const stageLabel = STAGE_LABELS[stage];
  const needsPasswordFallback =
    !vaultAccess &&
    availableMethods.length === 0 &&
    hasPasskeys &&
    prfSupported === false;
  const needsVaultCredential =
    !vaultAccess && availableMethods.length === 0 && !needsPasswordFallback;
  const noSavedUnlockMethod =
    savedUnlockMethods && !hasVaultUnlockMethod(savedUnlockMethods);
  const checkingPasskeyForVault =
    prfSupported === null &&
    vaultAccess?.passkeys.some((passkey) => passkey.connected);

  let title = isRunning
    ? "Setting up encryption keys..."
    : "Set up encryption keys";
  let description = isRunning
    ? stageLabel
    : "Before verification, we need to generate your personal encryption keys. This is a one-time setup that can take up to a minute depending on your device.";
  if (vaultAccess && !isRunning) {
    title = "Resume encryption key setup";
    description = "Open your encrypted data to finish setup.";
  }
  if (creatingRecoveryKey && !isRunning) {
    title = "Save your recovery key";
    description =
      "This is the only time these words are shown. Your encryption keys are set up once you save it.";
  }
  if (needsWalletConfirmation && !creatingRecoveryKey) {
    title = "Confirm your wallet";
    description = "Sign with the wallet linked to this account to continue.";
  }
  if (recoveryOffer) {
    title = "Save a recovery key";
    description = recoveryOffer.creating
      ? "This is the only time these words are shown."
      : "Your encryption keys are set up. A recovery key lets you open them and your verified profile if you lose this sign-in method.";
  }

  const titleIcon = isRunning ? (
    <Loader2 className="h-5 w-5 animate-spin" />
  ) : (
    <KeyRound className="h-5 w-5" />
  );

  let recoveryBody: React.ReactNode = null;
  if (loadingAccess) {
    recoveryBody = <Spinner aria-label="Loading vault options" />;
  } else if (accessUnavailable) {
    recoveryBody = (
      <Button onClick={asyncHandler(refreshVaultAccess)} variant="outline">
        Retry loading vault
      </Button>
    );
  } else if (recoveryOffer?.creating) {
    const { vaultKey } = recoveryOffer;
    recoveryBody = (
      <RecoveryKeySetup
        onCancel={completeEnrollment}
        onSaved={() => {
          toast.success("Recovery key saved");
          completeEnrollment();
        }}
        save={(key) => addRecoveryKey(vaultKey, key)}
      />
    );
  } else if (recoveryOffer) {
    recoveryBody = (
      <div className="flex flex-col gap-2 sm:flex-row sm:justify-end">
        <Button onClick={completeEnrollment} variant="ghost">
          Not now
        </Button>
        <Button
          onClick={() => setRecoveryOffer({ ...recoveryOffer, creating: true })}
        >
          <FileKey />
          Create recovery key
        </Button>
      </div>
    );
  } else if (creatingRecoveryKey) {
    // Keep the words visible while the initial vault write is pending.
    recoveryBody = (
      <RecoveryKeySetup
        onCancel={() => {
          setCreatingRecoveryKey(false);
          setNeedsWalletConfirmation(false);
          router.refresh();
        }}
        onSaved={() => setCreatingRecoveryKey(false)}
        save={saveRecoveryKey}
      />
    );
  } else if (noSavedUnlockMethod) {
    recoveryBody = checkingPasskeyForVault ? (
      <Spinner size="lg" />
    ) : (
      <p className="text-muted-foreground text-sm">
        None of your saved credentials can open this vault on this device. Try
        another device or reset your encrypted data.
      </p>
    );
  } else if (savedUnlockMethods?.recoveryKey) {
    recoveryBody = (
      <VaultUnlockOptions
        disabled={isRunning}
        methods={savedUnlockMethods}
        onUnlocked={async (vaultKey, unlock) => {
          setError(null);
          try {
            await resumeFheEnrollment(vaultKey, advanceStage);
            if (unlock.type === "recovery_key") {
              setCachedBindingMaterial({
                mode: "recovery_key",
                recoveryKey: unlock.recoveryKey.slice(),
              });
            } else if (unlock.type === "opaque") {
              setCachedBindingMaterial({
                mode: "opaque",
                exportKey: unlock.exportKey,
              });
            }
            setStage("done");
            toast.success("Encryption keys secured.");
            completeEnrollment();
          } catch (err) {
            setStage("idle");
            await refreshVaultAccess();
            throw new Error(formatEnrollmentError(err), { cause: err });
          }
        }}
      />
    );
  }

  const enrollmentError = error ? (
    <Alert variant="destructive">
      <AlertDescription>{error}</AlertDescription>
    </Alert>
  ) : null;
  const walletConfirmation = needsWalletConfirmation ? (
    <div className="space-y-2">
      <WalletConfirmationButton
        onConfirmed={() => {
          setNeedsWalletConfirmation(false);
          setError(null);
          if (!pendingRecoveryKey) {
            setCreatingRecoveryKey(true);
          }
        }}
        onError={setError}
      />
      {!(creatingRecoveryKey || pendingRecoveryKey) && (
        <Button
          onClick={() => {
            setNeedsWalletConfirmation(false);
            setError(null);
          }}
          variant="ghost"
        >
          Back
        </Button>
      )}
    </div>
  ) : null;
  const body = recoveryBody ?? walletConfirmation ?? (
    <>
      {enrollmentError}

      {isRunning ? (
        <div className="flex items-center justify-center py-8">
          <Spinner size="lg" />
        </div>
      ) : (
        <div className="space-y-3">
          {availableMethods.includes("passkey") && (
            <Button
              className="w-full justify-start gap-3"
              disabled={isRunning}
              onClick={asyncHandler(() => handleEnroll("passkey"))}
              variant="outline"
            >
              <Fingerprint className="h-4 w-4" />
              Continue with Passkey
            </Button>
          )}

          {availableMethods.includes("password") && (
            <div className="space-y-2">
              <Input
                autoComplete="current-password"
                disabled={isRunning}
                onChange={(e) => setPassword(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && password.trim()) {
                    handleEnroll("password").catch(reportRejection);
                  }
                }}
                placeholder="Enter your password"
                type="password"
                value={password}
              />
              <Button
                className="w-full justify-start gap-3"
                disabled={isRunning || !password.trim()}
                onClick={asyncHandler(() => handleEnroll("password"))}
                variant="outline"
              >
                <KeyRound className="h-4 w-4" />
                Continue with Password
              </Button>
            </div>
          )}

          {needsPasswordFallback && (
            <div className="space-y-3">
              <p className="text-muted-foreground text-sm">
                Your passkey doesn't support the encryption extensions needed on
                this device. Create a password to secure your keys instead.
              </p>
              <Input
                autoComplete="new-password"
                disabled={isRunning}
                minLength={10}
                onChange={(e) => setPassword(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && password.trim().length >= 10) {
                    handleEnroll("create-password").catch(reportRejection);
                  }
                }}
                placeholder="Create a password (min 10 characters)"
                type="password"
                value={password}
              />
              <Button
                className="w-full justify-start gap-3"
                disabled={isRunning || password.trim().length < 10}
                onClick={asyncHandler(() => handleEnroll("create-password"))}
                variant="outline"
              >
                <KeyRound className="h-4 w-4" />
                Create Password & Continue
              </Button>
            </div>
          )}

          {needsVaultCredential && (
            <div className="space-y-3">
              <p className="text-muted-foreground text-sm">
                Choose what opens your encryption keys: a passkey on this
                device, or a recovery key you write down.
              </p>
              {prfSupported === false ? null : (
                <Button
                  className="w-full justify-start gap-3"
                  disabled={isRunning}
                  onClick={asyncHandler(() => handleEnroll("new-passkey"))}
                  variant="outline"
                >
                  <Fingerprint className="h-4 w-4" />
                  Add a passkey
                </Button>
              )}
              <Button
                className="w-full justify-start gap-3"
                disabled={isRunning}
                onClick={asyncHandler(beginRecoveryKeySetup)}
                variant="outline"
              >
                <FileKey className="h-4 w-4" />
                Create a recovery key
              </Button>
            </div>
          )}
        </div>
      )}
    </>
  );

  const content = (
    <>
      {(recoveryBody || walletConfirmation) && enrollmentError}
      {recoveryBody && walletConfirmation}
      {body}
      {(vaultAccess || accessUnavailable) && !isRunning && (
        <Button asChild variant="outline">
          <Link href="/recovery/vault?intent=reset">Reset encrypted data</Link>
        </Button>
      )}
    </>
  );

  if (inline) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            {titleIcon}
            {title}
          </CardTitle>
          <CardDescription>{description}</CardDescription>
        </CardHeader>
        <CardContent>{content}</CardContent>
      </Card>
    );
  }

  return (
    <Dialog {...(isRunning ? {} : { onOpenChange })} open={open}>
      <DialogContent showCloseButton={!isRunning}>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {titleIcon}
            {title}
          </DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {content}
      </DialogContent>
    </Dialog>
  );
}
