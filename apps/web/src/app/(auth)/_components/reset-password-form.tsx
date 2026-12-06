"use client";

import { useForm } from "@tanstack/react-form";
import { useRouter } from "next/navigation";
import { useId, useState } from "react";
import { toast } from "sonner";

import { PasswordRequirements } from "@/components/password-requirements";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Field,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { reportRejection } from "@/lib/async-handler";
import { authClient } from "@/lib/auth/auth-client";
import { withPasskeyConfirmation } from "@/lib/auth/passkey/client";
import {
  getPasswordLengthError,
  PASSWORD_MIN_LENGTH,
} from "@/lib/auth/password";
import { parseRecoveryKey } from "@/lib/privacy/credentials/recovery-key";
import { rewrapVaultForPasswordReset } from "@/lib/privacy/secrets/vault";

interface ResetPasswordFormProps {
  token: string;
}

export function ResetPasswordForm({ token }: Readonly<ResetPasswordFormProps>) {
  const router = useRouter();
  const passwordId = useId();
  const confirmPasswordId = useId();
  const recoveryKeyId = useId();
  const [needsRecoveryKey, setNeedsRecoveryKey] = useState(false);
  const [recoveryWords, setRecoveryWords] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [breachCheckKey, setBreachCheckKey] = useState(0);
  const [breachStatus, setBreachStatus] = useState<
    "idle" | "checking" | "safe" | "compromised" | "error"
  >("idle");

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
        const result = await withPasskeyConfirmation(() =>
          authClient.opaque.resetPassword({
            newPassword: value.password,
            token,
            prepareWrapper: (vault, exportKey) => {
              if (!vault.recoveryWrappedDek) {
                throw new Error(
                  "This password opens your encrypted data. Sign in with a credential that can open the vault before changing it."
                );
              }
              setNeedsRecoveryKey(true);
              const key = parseRecoveryKey(recoveryWords);
              if (!key) {
                throw new Error(
                  "Enter your 24-word recovery key to reset this password."
                );
              }
              return rewrapVaultForPasswordReset(vault, key, exportKey);
            },
          })
        );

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
        router.push("/sign-in?callbackURL=/recovery/vault");
      } catch {
        setError("An unexpected error occurred. Please try again.");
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

      {needsRecoveryKey && (
        <Field>
          <FieldLabel htmlFor={recoveryKeyId}>Recovery key</FieldLabel>
          <Textarea
            autoComplete="off"
            disabled={isLoading}
            id={recoveryKeyId}
            onChange={(event) => setRecoveryWords(event.target.value)}
            spellCheck={false}
            value={recoveryWords}
          />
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
