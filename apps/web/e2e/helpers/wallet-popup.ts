import type { BrowserContext } from "@playwright/test";
import type { Dappwright } from "@tenkeylabs/dappwright";

const POLL_INTERVAL_MS = 100;
const WALLET_HOME_PATHS = new Set(["/home.html", "/index.html"]);

function walletBase(url: string) {
  // `URL.origin` is opaque for chrome-extension: URLs, so build it by hand.
  const { host, protocol } = new URL(url);
  return `${protocol}//${host}`;
}

/**
 * Approves the two prompts that submitting an on-chain attestation raises: the
 * EIP-712 consent signature, then the `attestWithPermit` transaction. Both
 * calls wait for their prompt, so a missing one fails the step instead of
 * surfacing later as a missing "Attested" state.
 */
export async function approveAttestationPrompts(wallet: Dappwright) {
  await wallet.sign();
  await wallet.confirmTransaction();
}

/**
 * MetaMask can open a transaction confirmation on the extension's home route
 * with a hash. Look for its controls instead of relying on the popup URL.
 */
export async function confirmTransactionIfPrompted(
  wallet: Dappwright,
  context: BrowserContext,
  timeoutMs: number
): Promise<boolean> {
  const walletOrigin = walletBase(wallet.page.url());
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    for (const candidate of context.pages()) {
      if (
        candidate.isClosed() ||
        walletBase(candidate.url()) !== walletOrigin
      ) {
        continue;
      }
      const url = new URL(candidate.url());
      const isPopup =
        candidate !== wallet.page &&
        (!WALLET_HOME_PATHS.has(url.pathname) || url.search !== "");
      const isTransactionRequest =
        isPopup ||
        (await candidate
          .getByText("Transaction request", { exact: true })
          .isVisible());
      const confirm = candidate.getByTestId("confirm-footer-button");
      if (isTransactionRequest && (await confirm.isVisible())) {
        await confirm.click({ timeout: Math.max(1, deadline - Date.now()) });
        return true;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }
  return false;
}
