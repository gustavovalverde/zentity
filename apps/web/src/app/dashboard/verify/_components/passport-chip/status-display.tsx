"use client";

import { AlertTriangle, CheckCircle, Clock, Loader2 } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

import { VerificationFinalizationNotice } from "../verification-finalization-notice";

export type FlowStage =
  | "connecting"
  | "scanning"
  | "generating"
  | "verifying"
  | "vault_pending"
  | "finalizing"
  | "finalization_timeout"
  | "success"
  | "error"
  | "timeout";

interface StatusDisplayProps {
  errorMessage?: string | null;
  onNavigate?: () => void;
  onRetry?: () => void;
  onRetryVault?: () => void;
  onSkipVault?: () => void;
  proofsGenerated?: number;
  proofsTotal?: number;
  stage: FlowStage;
}

export function StatusDisplay({
  stage,
  errorMessage,
  proofsGenerated = 0,
  proofsTotal = 0,
  onRetry,
  onRetryVault,
  onSkipVault,
  onNavigate,
}: Readonly<StatusDisplayProps>) {
  if (stage === "connecting") {
    return (
      <Alert>
        <Loader2 className="h-4 w-4 animate-spin" />
        <AlertTitle>Waiting for connection</AlertTitle>
        <AlertDescription>
          Scan the QR code below with the ZKPassport app, or tap the button if
          you&apos;re on your phone.
        </AlertDescription>
      </Alert>
    );
  }

  if (stage === "scanning") {
    return (
      <Alert>
        <Loader2 className="h-4 w-4 animate-spin" />
        <AlertTitle>Phone connected</AlertTitle>
        <AlertDescription>
          Reading your document&apos;s NFC chip. Hold your document flat against
          the back of your phone and keep it still until the scan completes.
        </AlertDescription>
      </Alert>
    );
  }

  if (stage === "generating") {
    return (
      <Alert>
        <Loader2 className="h-4 w-4 animate-spin" />
        <AlertTitle>Generating zero-knowledge proofs</AlertTitle>
        <AlertDescription>
          Your phone is generating cryptographic proofs. This may take a moment.
          {proofsTotal > 0 && (
            <span className="mt-1 block font-medium">
              Progress: {proofsGenerated}/{proofsTotal} proofs generated
            </span>
          )}
        </AlertDescription>
      </Alert>
    );
  }

  if (stage === "verifying") {
    return (
      <Alert>
        <Loader2 className="h-4 w-4 animate-spin" />
        <AlertTitle>Verifying results</AlertTitle>
        <AlertDescription>
          Processing your verification results...
        </AlertDescription>
      </Alert>
    );
  }

  if (stage === "vault_pending") {
    return (
      <Alert variant="warning">
        <AlertTriangle className="h-4 w-4" />
        <AlertTitle>Save your identity data</AlertTitle>
        <AlertDescription className="space-y-3">
          <p>
            Your verified identity data needs to be secured in your encrypted
            vault. Without this step, you won&apos;t be able to share identity
            details with applications.
          </p>
          <div className="flex gap-2">
            {onRetryVault && (
              <Button onClick={onRetryVault} size="sm" variant="default">
                Retry
              </Button>
            )}
            {onSkipVault && (
              <Button onClick={onSkipVault} size="sm" variant="ghost">
                Skip for now
              </Button>
            )}
          </div>
        </AlertDescription>
      </Alert>
    );
  }

  if (stage === "finalizing") {
    return (
      <VerificationFinalizationNotice
        description="Your verification checks are complete. Encryption is being finalized in the background. This page will update automatically."
        title="Finalizing Verification"
      />
    );
  }

  if (stage === "success") {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-success">
            <CheckCircle className="h-5 w-5" />
            Verification Complete
          </CardTitle>
          <CardDescription>
            Your document&apos;s NFC chip has been cryptographically verified.
            You&apos;ve reached the Chip Verified tier, the highest level of
            identity assurance.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button className="w-full" onClick={onNavigate} size="lg">
            Go to Dashboard
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (stage === "timeout" || stage === "finalization_timeout") {
    const finalizationTimedOut = stage === "finalization_timeout";
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-warning">
            <Clock className="h-5 w-5" />
            {finalizationTimedOut
              ? "Encryption Status Unavailable"
              : "Connection Timed Out"}
          </CardTitle>
          <CardDescription>
            {finalizationTimedOut
              ? "We couldn’t confirm that encryption finished. Check the status again."
              : "No response within 5 minutes. Make sure the ZKPassport app is installed and your phone is connected to the internet."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button className="w-full" onClick={onRetry} variant="outline">
            {finalizationTimedOut ? "Check Status" : "Try Again"}
          </Button>
        </CardContent>
      </Card>
    );
  }

  // Error state
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-destructive">
          <AlertTriangle className="h-5 w-5" />
          Verification Failed
        </CardTitle>
        <CardDescription>
          {errorMessage ?? "An unexpected error occurred during verification."}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Button className="w-full" onClick={onRetry} variant="outline">
          Try Again
        </Button>
      </CardContent>
    </Card>
  );
}
