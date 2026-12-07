"use client";

import type { PasswordResetVault } from "@/lib/auth/opaque/client";

import { useForm } from "@tanstack/react-form";
import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";
import { toast } from "sonner";

import { PasswordRequirements } from "@/components/password-requirements";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { reportRejection } from "@/lib/async-handler";
import { authClient } from "@/lib/auth/auth-client";
import {
  signInWithPasskey,
  withPasskeyConfirmation,
} from "@/lib/auth/passkey/client";
import {
  getPasswordLengthError,
  PASSWORD_MIN_LENGTH,
} from "@/lib/auth/password";
import { parseRecoveryKey } from "@/lib/privacy/credentials/recovery-key";
import { base64ToBytes } from "@/lib/privacy/primitives/symmetric";
import {
  preparePasswordVaultWrapper,
  rewrapVaultForPasswordReset,
  unlockVaultKey,
  type VaultKey,
} from "@/lib/privacy/secrets/vault";

interface ResetPasswordFormProps {
  token: string;
}

export function ResetPasswordForm({ token }: Readonly<ResetPasswordFormProps>) {
  const router = useRouter();
  const passwordId = useId();
  const confirmPasswordId = useId();
  const recoveryKeyId = useId();
  const [vault, setVault] = useState<PasswordResetVault | null>(null);
  const [vaultKey, setVaultKey] = useState<VaultKey | null>(null);
  const [inspecting, setInspecting] = useState(true);
  const [recoveryWords, setRecoveryWords] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [breachCheckKey, setBreachCheckKey] = useState(0);
  const [breachStatus, setBreachStatus] = useState<
    "idle" | "checking" | "safe" | "compromised" | "error"
  >("idle");

  useEffect(() => {
    let active = true;
    authClient.opaque
      .inspectResetVault(token)
      .then((result) => {
        if (active) {
          setVault(result.data?.vault ?? null);
          setError(result.error?.message ?? null);
          setInspecting(false);
        }
      })
      .catch(reportRejection);
    return () => {
      active = false;
    };
  }, [token]);

  const openWithPasskey = async () => {
    if (!vault) {
      return;
    }
    setIsLoading(true);
    setError(null);
    try {
      const byCredential = Object.fromEntries(
        vault.passkeys.map(({ credentialId, prfSalt }) => [
          credentialId,
          base64ToBytes(prfSalt),
        ])
      );
      const confirmation = await signInWithPasskey({
        credentialIdToSalt: byCredential,
      });
      if (!confirmation.ok) {
        throw new Error(confirmation.message);
      }
      const user = (confirmation.data as { user?: { id: string } } | undefined)
        ?.user;
      const credentialId = confirmation.credentialId;
      if (
        user?.id !== vault.userId ||
        !credentialId ||
        !confirmation.prfOutput ||
        !byCredential[credentialId]
      ) {
        throw new Error("That passkey could not open this vault.");
      }
      const key = await unlockVaultKey(
        {
          type: "passkey",
          credentialId,
          prfOutput: confirmation.prfOutput,
          prfSalt: byCredential[credentialId],
        },
        { userId: vault.userId }
      );
      if (!key || key.secretId !== vault.secretId) {
        throw new Error("That passkey could not open this vault.");
      }
      setVaultKey(key);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey sign-in failed.");
    } finally {
      setIsLoading(false);
    }
  };

  const form = useForm({
    defaultValues: {
      password: "",
      confirmPassword: "",
    },
    onSubmit: async ({ value }) => {
      if (value.password !== value.confirmPassword) {
        setError("Passwords do not match");
        return;
      }

      setIsLoading(true);
      setError(null);

      try {
        const words =
          vault?.recoveryWrappedDek && !vaultKey ? recoveryWords.trim() : "";
        const key = words ? parseRecoveryKey(words) : null;
        if (words && !key) {
          throw new Error("Enter all 24 words of your recovery key.");
        }
        let prepareWrapper: Parameters<
          typeof authClient.opaque.resetPassword
        >[0]["prepareWrapper"];
        if (vault && vaultKey) {
          prepareWrapper = (exportKey, version) =>
            preparePasswordVaultWrapper(
              vaultKey,
              vault.credentialVersion,
              exportKey,
              version
            );
        } else if (vault?.recoveryWrappedDek && key) {
          prepareWrapper = (exportKey, version) =>
            rewrapVaultForPasswordReset(vault, key, exportKey, version);
        }
        const result = await withPasskeyConfirmation(() =>
          authClient.opaque.resetPassword({
            newPassword: value.password,
            token,
            prepareWrapper,
          })
        ).finally(() => key?.fill(0));

        if (!result.data || result.error) {
          const message = result.error?.message || "Failed to reset password.";
          setError(message);
          toast.error("Reset failed", {
            description: message,
          });
          return;
        }

        toast.success("Password reset", {
          description: "Sign in with your new password.",
        });
        router.push(
          vaultKey
            ? "/dashboard/settings"
            : "/sign-in?callbackURL=/recovery/vault"
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "An unexpected error occurred. Please try again."
        );
        toast.error("Reset failed");
      } finally {
        setIsLoading(false);
      }
    },
  });

  const handleSubmit: React.SubmitEventHandler<HTMLFormElement> = (e) => {
    e.preventDefault();
    e.stopPropagation();
    form.handleSubmit().catch(reportRejection);
  };

  const triggerBreachCheckIfConfirmed = () => {
    const password = form.getFieldValue("password");
    const confirmPassword = form.getFieldValue("confirmPassword");
    if (!password || password !== confirmPassword) {
      return;
    }
    if (getPasswordLengthError(password)) {
      return;
    }
    setBreachStatus("checking");
    setBreachCheckKey((k) => k + 1);
  };

  const validateConfirmPassword = (value: string) => {
    if (!value) {
      return "Please confirm your password";
    }
    if (value !== form.getFieldValue("password")) {
      return "Passwords do not match";
    }
    return;
  };

  return (
    <form className="space-y-6" onSubmit={handleSubmit}>
      {/* Helps password managers associate the new-password fields to a username. */}
      <input
        aria-hidden="true"
        autoComplete="username"
        className="hidden"
        name="username"
        tabIndex={-1}
        type="text"
      />
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      {vault?.passwordConnected && !vaultKey && (
        <Alert>
          <AlertDescription>
            An email-only reset changes your sign-in password. Your encrypted
            data stays locked until you open it or reset the vault.
          </AlertDescription>
        </Alert>
      )}
      {vault && vault.passkeys.length > 0 && !vaultKey && (
        <Button
          disabled={isLoading}
          onClick={() => openWithPasskey().catch(reportRejection)}
          type="button"
          variant="outline"
        >
          Sign in with a connected passkey
        </Button>
      )}
      {vaultKey && (
        <p className="text-sm">Your passkey opened your encrypted data.</p>
      )}
      {vault?.recoveryWrappedDek && !vaultKey && (
        <Field>
          <FieldLabel htmlFor={recoveryKeyId}>Recovery key</FieldLabel>
          <Textarea
            aria-describedby={`${recoveryKeyId}-description`}
            autoComplete="off"
            disabled={isLoading}
            id={recoveryKeyId}
            onChange={(event) => setRecoveryWords(event.target.value)}
            spellCheck={false}
            value={recoveryWords}
          />
          <FieldDescription id={`${recoveryKeyId}-description`}>
            Enter the 24 words to connect your new password to your encrypted
            data.
          </FieldDescription>
        </Field>
      )}

      <FieldGroup>
        <form.Field
          name="password"
          validators={{
            onBlur: ({ value }) => getPasswordLengthError(value),
            onSubmit: ({ value }) => getPasswordLengthError(value),
          }}
        >
          {(field) => {
            const isInvalid =
              field.state.meta.isTouched && !field.state.meta.isValid;
            const errorMessage = isInvalid
              ? (field.state.meta.errors?.[0] as string | undefined)
              : undefined;
            return (
              <Field data-invalid={isInvalid}>
                <FieldLabel htmlFor={passwordId}>New Password</FieldLabel>
                <InputGroup>
                  <InputGroupInput
                    aria-invalid={isInvalid}
                    autoComplete="new-password"
                    disabled={isLoading}
                    id={passwordId}
                    name={field.name}
                    onBlur={field.handleBlur}
                    onChange={(e) => field.handleChange(e.target.value)}
                    placeholder="Enter new password"
                    type="password"
                    value={field.state.value}
                  />
                </InputGroup>
                <FieldError>{errorMessage}</FieldError>
                <PasswordRequirements
                  breachCheckKey={breachCheckKey}
                  onBreachStatusChange={(status) => setBreachStatus(status)}
                  password={field.state.value}
                />
              </Field>
            );
          }}
        </form.Field>

        <form.Field
          name="confirmPassword"
          validators={{
            onBlur: ({ value }) => validateConfirmPassword(value),
            onSubmit: ({ value }) => validateConfirmPassword(value),
          }}
        >
          {(field) => {
            const isInvalid =
              field.state.meta.isTouched && !field.state.meta.isValid;
            const errorMessage = isInvalid
              ? (field.state.meta.errors?.[0] as string | undefined)
              : undefined;
            return (
              <Field data-invalid={isInvalid}>
                <FieldLabel htmlFor={confirmPasswordId}>
                  Confirm Password
                </FieldLabel>
                <InputGroup>
                  <InputGroupInput
                    aria-invalid={isInvalid}
                    autoComplete="new-password"
                    disabled={isLoading}
                    id={confirmPasswordId}
                    name={field.name}
                    onBlur={() => {
                      field.handleBlur();
                      triggerBreachCheckIfConfirmed();
                    }}
                    onChange={(e) => field.handleChange(e.target.value)}
                    placeholder="Confirm new password"
                    type="password"
                    value={field.state.value}
                  />
                </InputGroup>
                <FieldError>{errorMessage}</FieldError>
              </Field>
            );
          }}
        </form.Field>
      </FieldGroup>

      <p className="text-muted-foreground text-xs">
        Password must be at least {PASSWORD_MIN_LENGTH} characters. We block
        passwords found in known data breaches.
      </p>

      <Button
        className="w-full"
        disabled={
          isLoading ||
          inspecting ||
          breachStatus === "checking" ||
          breachStatus === "compromised"
        }
        type="submit"
      >
        {isLoading ? <Spinner aria-hidden="true" className="mr-2" /> : null}
        Reset Password
      </Button>
    </form>
  );
}
