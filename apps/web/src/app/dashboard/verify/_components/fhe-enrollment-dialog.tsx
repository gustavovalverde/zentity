"use client";

import type { VaultKey } from "@/lib/privacy/secrets/vault";

import { FileKey, Fingerprint, KeyRound, Loader2 } from "lucide-react";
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
import { VaultUnlockOptions } from "@/components/vault-unlock";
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
  enrollFheKeys,
  setFheEnrollmentComplete,
} from "@/lib/privacy/fhe/enrollment";
import {
  getStoredFheKeys,
  persistFheKeyId,
  registerFheKeys,
} from "@/lib/privacy/fhe/key-store";
import { prewarmTfheWorker } from "@/lib/privacy/fhe/keygen-client";
import {
  type EnrollmentCredential,
  SECRET_TYPES,
} from "@/lib/privacy/secrets/catalog";
import { trpc } from "@/lib/trpc/client";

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
  pendingRecoveryKey: boolean;
}

async function checkExistingEnrollment(): Promise<boolean> {
  const bundle = await trpc.secrets.getSecretBundle.query({
    secretType: SECRET_TYPES.FHE_KEYS,
  });

  const existingKeyId =
    bundle?.secret?.metadata && typeof bundle.secret.metadata.keyId === "string"
      ? bundle.secret.metadata.keyId
      : null;

  if (existingKeyId && bundle?.wrappers?.length) {
    await setFheEnrollmentComplete(existingKeyId);
    return true;
  }

  if (bundle?.secret) {
    try {
      const existingKeys = await getStoredFheKeys();
      if (existingKeys) {
        const keyId =
          existingKeys.keyId || (await registerFheKeys(existingKeys));

        await persistFheKeyId(keyId, existingKeys.publicKeyFingerprint);
        await setFheEnrollmentComplete(keyId);
        return true;
      }
    } catch (loadError) {
      const message = loadError instanceof Error ? loadError.message : "";
      if (
        !(
          message.includes("No credentials are registered") ||
          message.includes("Missing envelope format") ||
          message.includes("Secret envelope format mismatch")
        )
      ) {
        throw loadError;
      }
    }
  }

  return false;
}

export function FheEnrollmentDialog({
  open = true,
  onOpenChange,
  inline,
  onComplete,
  hasPasskeys,
  hasPassword,
  pendingRecoveryKey,
}: Readonly<FheEnrollmentDialogProps>) {
  const router = useRouter();
  const [stage, setStage] = useState<EnrollmentStage>("idle");
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [prfSupported, setPrfSupported] = useState<boolean | null>(null);
  const [recoveryOffer, setRecoveryOffer] = useState<{
    vaultKey: VaultKey;
    creating: boolean;
  } | null>(null);
  const [creatingRecoveryKey, setCreatingRecoveryKey] = useState(false);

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
    if (inline) {
      startBackgroundKeygen();
    }
  }, [inline]);

  useEffect(() => {
    if (inline || open) {
      prewarmTfheWorker();
      checkPrfSupport()
        .then((r) => setPrfSupported(r.supported))
        .catch(reportRejection);
    }
  }, [inline, open]);

  const availableMethods = useMemo(() => {
    const methods: EnrollmentMethod[] = [];
    if (hasPasskeys && prfSupported !== false) {
      methods.push("passkey");
    }
    if (hasPassword) {
      methods.push("password");
    }
    return methods;
  }, [hasPasskeys, hasPassword, prfSupported]);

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
      const prfSalt = generatePrfSalt();
      const signInResult = await signInWithPasskey({
        prfSalt,
        requirePrf: true,
        allowPrfFallback: true,
      });
      if (!signInResult.ok) {
        throw new Error(signInResult.message);
      }
      if (!signInResult.prfOutput) {
        throw new Error(
          "Your passkey didn't return the expected data. Please try again or use a different sign-in method."
        );
      }
      if (!signInResult.credentialId) {
        throw new Error("Missing passkey credential ID.");
      }

      const credentialId = signInResult.credentialId;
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
    [hasPasskeys, prfSupported, advanceStage]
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
        context: { userId, exportKey: result.data.exportKey },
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
        context: { userId, exportKey: result.data.exportKey },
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
      setCachedBindingMaterial({
        mode: "recovery_key",
        recoveryKey: recoveryKey.slice(),
      });

      const credential: EnrollmentCredential = {
        type: "recovery_key",
        context: { userId, recoveryKey },
      };
      return await enrollFheKeys({ credential, onStage: advanceStage });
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

        const alreadyEnrolled =
          method !== "recovery-key" && (await checkExistingEnrollment());
        if (alreadyEnrolled) {
          setStage("done");
          toast.success("Encryption keys already secured.");
          completeEnrollment();
          return;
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
      }
    },
    [stage, runEnrollment]
  );

  const saveRecoveryKey = useCallback(
    async (recoveryKey: Uint8Array) => {
      try {
        await runEnrollment("recovery-key", recoveryKey);
      } catch (err) {
        throw new Error(formatEnrollmentError(err));
      }
    },
    [runEnrollment]
  );

  useEffect(() => {
    if (!(inline || open)) {
      setStage("idle");
      setError(null);
      setPassword("");
      setCreatingRecoveryKey(false);
    }
  }, [inline, open]);

  const isRunning = stage !== "idle" && stage !== "done";
  const stageLabel = STAGE_LABELS[stage];
  // Passkey exists but PRF unsupported — offer password creation as fallback
  const needsPasswordFallback =
    availableMethods.length === 0 && hasPasskeys && prfSupported === false;
  // A wallet signs in but can't open the vault, so wallet-only accounts add
  // a passkey or a recovery key here.
  const needsVaultCredential =
    availableMethods.length === 0 && !needsPasswordFallback;

  let title = isRunning
    ? "Setting up encryption keys..."
    : "Set up encryption keys";
  let description = isRunning
    ? stageLabel
    : "Before verification, we need to generate your personal encryption keys. This is a one-time setup that can take up to a minute depending on your device.";
  if (creatingRecoveryKey && !isRunning) {
    title = "Save your recovery key";
    description =
      "This is the only time these words are shown. Your encryption keys are set up once you save it.";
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
  if (recoveryOffer?.creating) {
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
    // Stays mounted while enrolling, so a failed save keeps the same words.
    recoveryBody = (
      <RecoveryKeySetup
        onCancel={() => {
          setCreatingRecoveryKey(false);
          router.refresh();
        }}
        onSaved={() => setCreatingRecoveryKey(false)}
        save={saveRecoveryKey}
      />
    );
  } else if (pendingRecoveryKey) {
    recoveryBody = (
      <VaultUnlockOptions
        disabled={isRunning}
        methods={{
          passkeyCredentialIds: [],
          password: false,
          recoveryKey: true,
        }}
        onUnlocked={async (_vaultKey, unlock) => {
          if (unlock.type === "recovery_key") {
            await saveRecoveryKey(unlock.recoveryKey);
          }
        }}
      />
    );
  }

  const body = recoveryBody ?? (
    <>
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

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
                onClick={() => {
                  setError(null);
                  setCreatingRecoveryKey(true);
                }}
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
        <CardContent>{body}</CardContent>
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
        {body}
      </DialogContent>
    </Dialog>
  );
}
