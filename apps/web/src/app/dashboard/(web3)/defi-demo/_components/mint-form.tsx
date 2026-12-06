"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
/**
 * Mint Form Component
 *
 * Allows attested users to request token minting.
 * Tokens are minted by the server (owner) to the user's wallet.
 */
import { CheckCircle, Coins, ExternalLink } from "lucide-react";
import { useEffect, useState } from "react";
import { parseUnits } from "viem";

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
  Field,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { asyncHandler, reportRejection } from "@/lib/async-handler";
import { useTRPC } from "@/lib/trpc/client";

const DECIMAL_AMOUNT_PATTERN = /^\d+(\.\d+)?$/;
const TOKEN_DECIMALS = 18;

interface MintFormProps {
  networkId: string;
  walletAddress: string;
}

export function MintForm({
  networkId,
  walletAddress,
}: Readonly<MintFormProps>) {
  const [amount, setAmount] = useState("");
  const [amountError, setAmountError] = useState<string | null>(null);
  const trpc = useTRPC();
  const queryClient = useQueryClient();

  // Query token info for remaining supply
  const { data: tokenInfo } = useQuery(
    trpc.compliantToken.info.queryOptions(
      { networkId },
      { staleTime: 30_000 } // Refresh every 30s
    )
  );

  const mintMutation = useMutation(
    trpc.compliantToken.mint.mutationOptions({
      onSuccess: (reservation) => {
        queryClient.setQueryData(
          trpc.compliantToken.mintStatus.queryKey(),
          reservation
        );
      },
      onSettled: () => {
        mintStatus.refetch().catch(reportRejection);
      },
    })
  );
  const mintStatus = useQuery(
    trpc.compliantToken.mintStatus.queryOptions(undefined, {
      refetchInterval: (query) =>
        query.state.data?.status === "pending" ? 2000 : false,
    })
  );
  const mint = mintStatus.data;
  const isPending = mintMutation.isPending || mint?.status === "pending";

  useEffect(() => {
    if (mint?.status === "succeeded" && mint.networkId === networkId) {
      Promise.all([
        queryClient.invalidateQueries(
          trpc.compliantToken.info.queryFilter({ networkId })
        ),
        queryClient.invalidateQueries(
          trpc.compliantToken.history.queryFilter({ networkId, walletAddress })
        ),
      ]).catch(reportRejection);
    }
  }, [
    mint?.status,
    mint?.networkId,
    networkId,
    queryClient,
    trpc,
    walletAddress,
  ]);

  const remainingTokens = tokenInfo?.remainingTokens ?? 18.4;
  const isSupplyExhausted = remainingTokens <= 0;

  const validateAmount = (value: string) => {
    const trimmed = value.trim();
    if (!trimmed) {
      return "Amount is required";
    }
    if (
      !DECIMAL_AMOUNT_PATTERN.test(trimmed) ||
      Number.parseFloat(trimmed) <= 0
    ) {
      return "Amount must be greater than 0";
    }
    return null;
  };

  const handleMint = async () => {
    const trimmed = amount.trim();
    const validationError = validateAmount(trimmed);
    if (validationError) {
      setAmountError(validationError);
      return;
    }

    await mintMutation.mutateAsync({
      networkId,
      walletAddress,
      amount: parseUnits(trimmed, TOKEN_DECIMALS).toString(),
    });

    setAmount("");
    setAmountError(null);
  };

  const handleSubmit = async (event: React.SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    await handleMint();
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center gap-2">
          <Coins className="h-5 w-5 text-primary" />
          <CardTitle className="text-lg">Mint Tokens</CardTitle>
        </div>
        <CardDescription>Request test tokens for your wallet</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form className="space-y-2" onSubmit={asyncHandler(handleSubmit)}>
          <FieldGroup>
            <Field data-invalid={Boolean(amountError)}>
              <FieldLabel htmlFor="mint-amount">Amount</FieldLabel>
              <div className="flex gap-2">
                <Input
                  aria-invalid={Boolean(amountError)}
                  autoComplete="off"
                  disabled={isPending}
                  id="mint-amount"
                  inputMode="decimal"
                  max="10"
                  min="0"
                  name="amount"
                  onBlur={() => setAmountError(validateAmount(amount))}
                  onChange={(e) => {
                    setAmount(e.target.value);
                    if (amountError) {
                      setAmountError(null);
                    }
                  }}
                  placeholder="5"
                  spellCheck={false}
                  step="0.1"
                  type="number"
                  value={amount}
                />
                <Button disabled={isPending || isSupplyExhausted} type="submit">
                  {isPending ? (
                    <Spinner aria-hidden="true" className="mr-2" />
                  ) : null}
                  Mint
                </Button>
              </div>
              <FieldError>{amountError}</FieldError>
            </Field>
          </FieldGroup>
          <p className="text-muted-foreground text-xs">
            {isSupplyExhausted ? (
              <span className="text-destructive">
                Supply cap reached. No more tokens can be minted (~18.4 max
                tokens).
              </span>
            ) : (
              <>
                {remainingTokens.toFixed(2)} tokens remaining. Up to 3 new
                requests per hour.
              </>
            )}
          </p>
        </form>

        {mint?.status === "pending" ? (
          <Alert variant="info">
            <AlertDescription>
              Mint queued. Waiting for confirmation.
            </AlertDescription>
          </Alert>
        ) : null}
        {mint?.status === "reverted" ? (
          <Alert variant="destructive">
            <AlertDescription>The mint transaction reverted.</AlertDescription>
          </Alert>
        ) : null}
        {mint?.status === "failed" ? (
          <Alert variant="destructive">
            <AlertDescription>
              {mint.failureReason ?? "The mint could not be prepared."}
            </AlertDescription>
          </Alert>
        ) : null}
        {mint?.status === "succeeded" &&
        !mintStatus.isFetching &&
        !mintMutation.isPending ? (
          <Alert variant="success">
            <CheckCircle className="h-4 w-4" />
            <AlertDescription>
              <p className="font-medium">Tokens minted successfully!</p>
              {mint.explorerUrl ? (
                <a
                  className="mt-1 flex items-center gap-1 text-xs hover:underline"
                  href={mint.explorerUrl}
                  rel="noopener noreferrer"
                  target="_blank"
                >
                  View transaction
                  <ExternalLink className="h-3 w-3" />
                </a>
              ) : null}
            </AlertDescription>
          </Alert>
        ) : null}

        {mintMutation.error &&
        !mintStatus.isFetching &&
        mint?.status !== "pending" ? (
          <Alert variant="destructive">
            <AlertDescription>{mintMutation.error.message}</AlertDescription>
          </Alert>
        ) : null}
      </CardContent>
    </Card>
  );
}
