"use client";

import type { VerificationBindingAuthMode } from "@/lib/identity/verification/state";

import { FileKey, KeyRound } from "lucide-react";
import { useCallback, useState } from "react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { asyncHandler, reportRejection } from "@/lib/async-handler";
import { authClient } from "@/lib/auth/auth-client";
import { setCachedBindingMaterial } from "@/lib/privacy/credentials/cache";
import { parseRecoveryKey } from "@/lib/privacy/credentials/recovery-key";
import { unlockVaultKey } from "@/lib/privacy/secrets/vault";

type Stage = "idle" | "verifying" | "done";

interface BindingAuthDialogProps {
  authMode: VerificationBindingAuthMode;
  onOpenChange: (open: boolean) => void;
  onSuccess: () => void;
  open: boolean;
  userId: string;
}

async function confirmPassword(password: string): Promise<void> {
  const result = await authClient.opaque.verifyPassword({ password });
  if (!result.data || result.error) {
    throw new Error(result.error?.message || "Password verification failed.");
  }
  setCachedBindingMaterial({
    mode: "opaque",
    exportKey: result.data.exportKey,
  });
}

async function confirmRecoveryKey(
  words: string,
  userId: string
): Promise<void> {
  const recoveryKey = parseRecoveryKey(words);
  if (!recoveryKey) {
    throw new Error(
      "Enter all 24 words of your recovery key, separated by spaces."
    );
  }
  // Opening the vault checks the words before the flow continues with them.
  await unlockVaultKey({ type: "recovery_key", recoveryKey }, { userId });
  setCachedBindingMaterial({ mode: "recovery_key", recoveryKey });
}

export function BindingAuthDialog({
  open,
  onOpenChange,
  authMode,
  userId,
  onSuccess,
}: Readonly<BindingAuthDialogProps>) {
  const [stage, setStage] = useState<Stage>("idle");
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<string | null>(null);

  const isRunning = stage === "verifying";

  const handleSubmit = useCallback(async () => {
    if (!secret.trim()) {
      setError(
        authMode === "opaque"
          ? "Enter your password to continue."
          : "Enter your recovery key to continue."
      );
      return;
    }

    setError(null);
    setStage("verifying");
    try {
      if (authMode === "opaque") {
        await confirmPassword(secret);
      } else {
        await confirmRecoveryKey(secret, userId);
      }

      setStage("done");
      setSecret("");
      onSuccess();
    } catch (err) {
      setStage("idle");
      setError(err instanceof Error ? err.message : "Verification failed");
    }
  }, [authMode, secret, userId, onSuccess]);

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (e.key === "Enter" && !isRunning) {
        e.preventDefault();
        handleSubmit().catch(reportRejection);
      }
    },
    [isRunning, handleSubmit]
  );

  return (
    <Dialog {...(isRunning ? {} : { onOpenChange })} open={open}>
      <DialogContent showCloseButton={!isRunning}>
        <DialogHeader>
          <DialogTitle>Confirm Your Identity</DialogTitle>
          <DialogDescription>
            {authMode === "opaque"
              ? "Your session credential expired. Enter your password to securely store your verification data."
              : "Enter your recovery key to securely store your verification data."}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 pt-2">
          <div className="space-y-2">
            {authMode === "opaque" ? (
              <Input
                aria-label="Password"
                autoFocus
                disabled={isRunning}
                onChange={(e) => {
                  setSecret(e.target.value);
                  setError(null);
                }}
                onKeyDown={handleKeyDown}
                placeholder="Your password"
                type="password"
                value={secret}
              />
            ) : (
              <Textarea
                aria-label="Recovery key"
                autoCapitalize="none"
                autoComplete="off"
                autoFocus
                disabled={isRunning}
                onChange={(e) => {
                  setSecret(e.target.value);
                  setError(null);
                }}
                onKeyDown={handleKeyDown}
                placeholder="Enter the 24 words, separated by spaces"
                rows={4}
                spellCheck={false}
                value={secret}
              />
            )}
            {error && <p className="text-destructive text-sm">{error}</p>}
          </div>
          <Button
            className="w-full"
            disabled={isRunning || !secret.trim()}
            onClick={asyncHandler(handleSubmit)}
            size="lg"
          >
            {isRunning ? <Spinner className="mr-2 size-4" /> : null}
            {!isRunning && authMode === "opaque" ? (
              <KeyRound className="mr-2 size-4" />
            ) : null}
            {!isRunning && authMode === "recovery_key" ? (
              <FileKey className="mr-2 size-4" />
            ) : null}
            {isRunning ? "Verifying..." : "Confirm"}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
