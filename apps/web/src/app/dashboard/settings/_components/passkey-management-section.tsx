"use client";

import type { VaultAccess } from "@/lib/privacy/secrets/vault-access";

import {
  Check,
  Edit2,
  Fingerprint,
  Monitor,
  Plus,
  Smartphone,
  Trash2,
  TriangleAlert,
  X,
} from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useOptimistic, useState } from "react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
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
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import {
  Item,
  ItemActions,
  ItemContent,
  ItemGroup,
  ItemMedia,
  ItemTitle,
} from "@/components/ui/item";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { useVaultKeyPrompt } from "@/components/vault-unlock";
import { asyncHandler, reportRejection } from "@/lib/async-handler";
import { authClient } from "@/lib/auth/auth-client";
import {
  listUserPasskeys,
  registerPasskeyWithPrf,
  renamePasskey,
  withPasskeyConfirmation,
} from "@/lib/auth/passkey/client";
import { checkPrfSupport } from "@/lib/auth/passkey/prf";
import { formatDate } from "@/lib/date-format";
import { generatePrfSalt } from "@/lib/privacy/credentials/derivation";
import {
  addVaultCredential,
  removePasskey,
  unlockVaultKey,
  type VaultKey,
  vaultPasskeySalts,
} from "@/lib/privacy/secrets/vault";

interface PasskeyCredential {
  backedUp?: boolean | undefined;
  createdAt?: string | Date | null | undefined;
  credentialID: string;
  deviceType?: string | null | undefined;
  id: string;
  name?: string | null | undefined;
  [key: string]: unknown;
}

function DeviceIcon({
  deviceType,
}: Readonly<{ deviceType?: string | null | undefined }>) {
  if (deviceType === "platform" || deviceType === "singleDevice") {
    return <Monitor className="h-4 w-4" />;
  }
  return <Smartphone className="h-4 w-4" />;
}

type OptimisticAction =
  | { type: "delete"; id: string }
  | { type: "rename"; id: string; name: string };

// Grouped editing state to reduce cognitive load
interface EditState {
  id: string | null;
  name: string;
}

const INITIAL_EDIT_STATE: EditState = { id: null, name: "" };

interface PasskeyConfirmation {
  credentialId: string | null;
  prfOutput: Uint8Array | null;
}
const SESSION_NOT_FRESH_CODE = "SESSION_NOT_FRESH";

export function PasskeyManagementSection({
  access,
}: Readonly<{ access: VaultAccess | null }>) {
  const router = useRouter();
  const { dialog: vaultKeyDialog, requestVaultKey } = useVaultKeyPrompt();
  const [passkeys, setPasskeys] = useState<PasskeyCredential[] | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isAdding, setIsAdding] = useState(false);
  const [prfSupported, setPrfSupported] = useState<boolean | null>(null);
  const [passwordPromptOpen, setPasswordPromptOpen] = useState(false);
  const [passwordValue, setPasswordValue] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [pendingVaultKey, setPendingVaultKey] = useState<VaultKey | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<string | null>(null);
  const [editState, setEditState] = useState<EditState>(INITIAL_EDIT_STATE);

  // Optimistic state for instant feedback on delete and rename
  const [optimisticPasskeys, applyOptimistic] = useOptimistic(
    passkeys ?? [],
    (currentPasskeys, action: OptimisticAction) => {
      if (action.type === "delete") {
        return currentPasskeys.filter((p) => p.id !== action.id);
      }
      // Rename
      return currentPasskeys.map((p) =>
        p.id === action.id ? { ...p, name: action.name } : p
      );
    }
  );

  const loadPasskeys = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const result = await listUserPasskeys();
      if (result.error || !result.data) {
        throw new Error(result.error?.message || "Failed to load passkeys");
      }
      setPasskeys(result.data);
    } catch (err) {
      setPasskeys(null);
      setError(err instanceof Error ? err.message : "Failed to load passkeys");
    } finally {
      setIsLoading(false);
    }
  }, []);

  // Load passkeys on mount
  useEffect(() => {
    loadPasskeys().catch(() => {
      // Error is already handled in loadPasskeys via setError
    });
    checkPrfSupport()
      .then((result) => setPrfSupported(result.supported))
      .catch(() => setPrfSupported(false));
  }, [loadPasskeys]);

  /**
   * Opens the vault after a passkey was added: with the confirming passkey's
   * PRF output when it opens the vault, or by asking the user.
   */
  const openVaultAfterRegistration = async (
    confirmation: PasskeyConfirmation | null,
    salts: Record<string, Uint8Array>
  ): Promise<VaultKey | null> => {
    const prfSalt = confirmation?.credentialId
      ? salts[confirmation.credentialId]
      : undefined;
    if (confirmation?.credentialId && confirmation.prfOutput && prfSalt) {
      const vaultKey = await unlockVaultKey({
        type: "passkey",
        credentialId: confirmation.credentialId,
        prfOutput: confirmation.prfOutput,
        prfSalt,
      }).catch(() => null);
      if (vaultKey) {
        return vaultKey;
      }
    }
    const request = await requestVaultKey();
    return request.status === "unlocked" ? request.vaultKey : null;
  };

  const registerPasskey = async (
    vaultKey: VaultKey | null
  ): Promise<"registered" | "needs_password"> => {
    const prfSalt = generatePrfSalt();
    const name = `Passkey ${optimisticPasskeys.length + 1}`;
    const hasPasskey = optimisticPasskeys.length > 0;
    // On an account with a passkey, the server asks for a passkey sign-in
    // first; one prompt then also opens the vault.
    const salts = hasPasskey ? await vaultPasskeySalts() : {};
    let confirmation: PasskeyConfirmation | null = null;
    const registration = await withPasskeyConfirmation(
      () => registerPasskeyWithPrf({ name, prfSalt }),
      {
        credentialIdToSalt: salts,
        onPasskeyConfirmed: (confirmed) => {
          confirmation = confirmed;
        },
      }
    );

    if (
      !registration.ok &&
      registration.error?.code === SESSION_NOT_FRESH_CODE
    ) {
      setPendingVaultKey(vaultKey);
      setPasswordPromptOpen(true);
      return "needs_password";
    }
    if (!registration.ok) {
      throw new Error(registration.message);
    }

    const opened =
      vaultKey ??
      (hasPasskey
        ? await openVaultAfterRegistration(confirmation, salts)
        : null);
    if (opened) {
      const material = {
        type: "passkey",
        credentialId: registration.credentialId,
        prfOutput: registration.prfOutput,
        prfSalt,
      } as const;
      await addVaultCredential(opened, material);
    }
    router.refresh();
    return "registered";
  };

  const handleAddPasskey = async () => {
    if (!prfSupported) {
      toast.error("Your device doesn't support the required passkey features.");
      return;
    }

    setError(null);
    setPasswordError(null);
    setIsAdding(true);
    try {
      // Open an existing vault so the first passkey can open it too.
      let vaultKey: VaultKey | null = null;
      if (optimisticPasskeys.length === 0) {
        const request = await requestVaultKey();
        if (request.status === "cancelled") {
          return;
        }
        vaultKey = request.status === "unlocked" ? request.vaultKey : null;
      }

      const outcome = await registerPasskey(vaultKey);
      if (outcome === "needs_password") {
        return;
      }

      toast.success("Passkey added successfully!");
      await loadPasskeys();
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : "Failed to add passkey. Please try again.";

      if (
        message.includes("NotAllowedError") ||
        message.includes("cancelled") ||
        message === "Nothing was changed."
      ) {
        setIsAdding(false);
        return; // User cancelled
      }

      setError(message);
      toast.error("Failed to add passkey", { description: message });
    } finally {
      setIsAdding(false);
    }
  };

  const handleConfirmPassword = async () => {
    if (!passwordValue) {
      setPasswordError("Password is required");
      return;
    }

    setIsAdding(true);
    setPasswordError(null);
    setError(null);

    try {
      const sessionResult = await authClient.getSession();
      const identifier = sessionResult.data?.user?.email ?? null;

      if (!identifier) {
        throw new Error("Unable to determine account identifier.");
      }

      const result = await authClient.signIn.opaque({
        identifier,
        password: passwordValue,
      });

      if (!result.data || result.error) {
        throw new Error("Password verification failed. Please try again.");
      }

      await registerPasskey(pendingVaultKey);

      setPendingVaultKey(null);
      setPasswordPromptOpen(false);
      setPasswordValue("");
      toast.success("Passkey added successfully!");
      await loadPasskeys();
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : "Failed to verify password. Please try again.";

      setPasswordError(message);
      toast.error("Failed to verify password", { description: message });
    } finally {
      setIsAdding(false);
    }
  };

  const handleDeletePasskey = async (id: string) => {
    // Close dialog immediately for instant feedback
    setDeleteConfirm(null);

    const credentialId = passkeys?.find((p) => p.id === id)?.credentialID ?? "";
    const opensVault = Boolean(
      credentialId &&
        access?.passkeys.some(
          (p) => p.credentialId === credentialId && p.connected
        )
    );

    // Apply optimistic update - item disappears instantly
    applyOptimistic({ type: "delete", id });

    try {
      const request = opensVault ? await requestVaultKey() : null;
      if (request && request.status !== "unlocked") {
        await loadPasskeys();
        return;
      }
      const result = await removePasskey(
        { id, credentialId, opensVault },
        request?.vaultKey
      );
      if (result.error) {
        throw new Error(result.error.message || "Failed to remove passkey");
      }
      toast.success("Passkey removed successfully");
      await loadPasskeys();
      router.refresh();
    } catch (err) {
      // On error, loadPasskeys will restore the item
      toast.error("Failed to remove passkey", {
        description: err instanceof Error ? err.message : "Please try again",
      });
      await loadPasskeys();
    }
  };

  const handleStartEdit = useCallback((passkey: PasskeyCredential) => {
    setEditState({ id: passkey.id, name: passkey.name || "" });
  }, []);

  const handleCancelEdit = useCallback(() => {
    setEditState(INITIAL_EDIT_STATE);
  }, []);

  const handleSaveEdit = useCallback(async () => {
    const { id: passkeyId, name } = editState;
    const newName = name.trim();

    if (!(passkeyId && newName)) {
      return;
    }

    // Close edit mode immediately for instant feedback
    setEditState(INITIAL_EDIT_STATE);

    // Apply optimistic update - name changes instantly
    applyOptimistic({ type: "rename", id: passkeyId, name: newName });

    try {
      const result = await renamePasskey(passkeyId, newName);
      if (result.error) {
        throw new Error(result.error.message || "Failed to rename passkey");
      }
      toast.success("Passkey renamed successfully");
      await loadPasskeys();
    } catch (err) {
      // On error, loadPasskeys will restore the original name
      toast.error("Failed to rename passkey", {
        description: err instanceof Error ? err.message : "Please try again",
      });
      await loadPasskeys();
    }
  }, [editState, applyOptimistic, loadPasskeys]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Fingerprint className="h-5 w-5" />
          Passkeys
        </CardTitle>
        <CardDescription>
          Manage your passkeys for secure passwordless authentication
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}

        {(() => {
          if (isLoading) {
            return (
              <div className="space-y-3">
                <Skeleton className="h-16 w-full" />
                <Skeleton className="h-16 w-full" />
              </div>
            );
          }

          if (optimisticPasskeys.length === 0) {
            return (
              <Empty>
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <Fingerprint />
                  </EmptyMedia>
                  <EmptyTitle>No Passkeys Registered</EmptyTitle>
                  <EmptyDescription>
                    Add a passkey for secure, passwordless sign-in.
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            );
          }

          return (
            <ItemGroup>
              {optimisticPasskeys.map((passkey) => (
                <Item key={passkey.id} size="sm" variant="outline">
                  <ItemMedia variant="icon">
                    <DeviceIcon deviceType={passkey.deviceType} />
                  </ItemMedia>
                  <ItemContent>
                    {editState.id === passkey.id ? (
                      <div className="flex items-center gap-2">
                        <Input
                          aria-label="Passkey name"
                          autoFocus
                          className="h-7 w-40"
                          name="passkeyName"
                          onChange={(e) =>
                            setEditState((prev) => ({
                              ...prev,
                              name: e.target.value,
                            }))
                          }
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              handleSaveEdit().catch(() => {
                                // Error feedback provided by handleSaveEdit() internally
                              });
                            }
                            if (e.key === "Escape") {
                              handleCancelEdit();
                            }
                          }}
                          value={editState.name}
                        />
                        <Button
                          aria-label="Save passkey name"
                          disabled={!editState.name.trim()}
                          onClick={asyncHandler(handleSaveEdit)}
                          size="sm"
                          variant="ghost"
                        >
                          <Check className="h-3 w-3" />
                        </Button>
                        <Button
                          aria-label="Cancel editing passkey name"
                          onClick={handleCancelEdit}
                          size="sm"
                          variant="ghost"
                        >
                          <X className="h-3 w-3" />
                        </Button>
                      </div>
                    ) : (
                      <ItemTitle className="flex items-center gap-2">
                        {passkey.name || "Unnamed Passkey"}
                        <Button
                          aria-label="Edit passkey name"
                          className="h-6 w-6 p-0"
                          onClick={() => handleStartEdit(passkey)}
                          size="sm"
                          variant="ghost"
                        >
                          <Edit2 className="h-3 w-3" />
                        </Button>
                      </ItemTitle>
                    )}
                    <p className="text-muted-foreground text-xs">
                      Added {formatDate(passkey.createdAt, "Never")}
                    </p>
                  </ItemContent>
                  <ItemActions>
                    {passkey.backedUp ? (
                      <Badge className="text-xs" variant="secondary">
                        Synced
                      </Badge>
                    ) : null}
                    <Button
                      aria-label={
                        optimisticPasskeys.length <= 1
                          ? "Cannot remove your only passkey"
                          : "Remove passkey"
                      }
                      className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                      disabled={optimisticPasskeys.length <= 1}
                      onClick={() => setDeleteConfirm(passkey.id)}
                      size="sm"
                      title={
                        optimisticPasskeys.length <= 1
                          ? "Cannot remove your only passkey"
                          : "Remove passkey"
                      }
                      variant="ghost"
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </ItemActions>
                </Item>
              ))}
            </ItemGroup>
          );
        })()}

        {/* Add passkey button */}
        <Button
          className="w-full"
          disabled={isAdding || isLoading || !passkeys || prfSupported !== true}
          onClick={asyncHandler(handleAddPasskey)}
          variant="outline"
        >
          {isAdding ? (
            <Spinner aria-hidden="true" className="mr-2" size="sm" />
          ) : (
            <Plus className="mr-2 h-4 w-4" />
          )}
          Add Passkey
        </Button>

        {optimisticPasskeys.length > 0 ? (
          <p className="text-center text-muted-foreground text-xs">
            Don't have your passkey here?{" "}
            <Link
              className="font-medium text-primary hover:underline"
              href="/recovery/passkey"
            >
              Recover your account
            </Link>
          </p>
        ) : null}

        {prfSupported === false && (
          <Alert>
            <TriangleAlert className="h-4 w-4" />
            <AlertDescription className="ml-2 text-xs">
              Your device doesn't support the required passkey security
              features.
            </AlertDescription>
          </Alert>
        )}

        {vaultKeyDialog}

        {/* Password confirmation dialog (first passkey for password-only users) */}
        <AlertDialog
          onOpenChange={(open: boolean) => {
            setPasswordPromptOpen(open);
            if (!open) {
              setPasswordValue("");
              setPasswordError(null);
              setPendingVaultKey(null);
            }
          }}
          open={passwordPromptOpen}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Confirm your password</AlertDialogTitle>
              <AlertDialogDescription>
                To add your first passkey, confirm your password. This prevents
                someone with a stolen session from adding their own passkey.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <div className="space-y-2">
              <Input
                autoComplete="current-password"
                disabled={isAdding}
                onChange={(event) => setPasswordValue(event.target.value)}
                placeholder="Enter your password"
                type="password"
                value={passwordValue}
              />
              {passwordError ? (
                <p className="text-destructive text-sm">{passwordError}</p>
              ) : null}
            </div>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={isAdding}>Cancel</AlertDialogCancel>
              <AlertDialogAction
                disabled={isAdding}
                onClick={(event) => {
                  event.preventDefault();
                  handleConfirmPassword().catch(() => {
                    // handled via state
                  });
                }}
              >
                {isAdding ? (
                  <Spinner aria-hidden="true" className="mr-2" size="sm" />
                ) : null}
                Verify & Add Passkey
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        {/* Delete confirmation dialog */}
        <AlertDialog
          onOpenChange={(open: boolean) => !open && setDeleteConfirm(null)}
          open={deleteConfirm !== null}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Remove Passkey?</AlertDialogTitle>
              <AlertDialogDescription>
                This passkey will be removed from your account. You'll need to
                use another passkey or recovery method to sign in.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                onClick={() => {
                  if (deleteConfirm) {
                    handleDeletePasskey(deleteConfirm).catch(reportRejection);
                  }
                }}
              >
                Remove Passkey
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </CardContent>
    </Card>
  );
}
