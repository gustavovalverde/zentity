/**
 * MetaMask wallet E2E test against the local Hardhat node
 *
 * Drives the real MetaMask extension through dappwright: connecting through
 * AppKit, signing a message, confirming a transaction, submitting an
 * attestation (a consent signature, then a transaction), and signing up with
 * a wallet, whose account then opens its vault with a recovery key. It covers the
 * fixture and helpers that the Sepolia workflow relies on, without needing
 * testnet funds. MetaMask is downloaded into the system temp directory on the
 * first run.
 *
 * To run locally:
 * E2E_RUN_WEB3=true pnpm test:e2e --project=web3-hardhat e2e/web3/metamask-hardhat.spec.ts
 */
import type { RouterOutputs } from "../../src/lib/trpc/client";

import { createClient } from "@libsql/client";
import { expect, type Page, request } from "@playwright/test";
import { mnemonicToAccount } from "viem/accounts";

import { appUrl, test } from "../fixtures/metamask";
import {
  connectWalletIfNeeded,
  revokeWalletConnection,
  waitForWalletConnectionModalToClose,
} from "../helpers/connect-wallet";
import { confirmTransactionIfPrompted } from "../helpers/wallet-popup";

const BINDING_COMMITMENT_PATTERN = /^0x[0-9a-f]+$/;
const WELCOME_HEADING_PATTERN = /welcome/i;
const SIGNATURE_PATTERN = /^0x[0-9a-f]{130}$/;
const TRANSACTION_HASH_PATTERN = /^0x[0-9a-f]{64}$/;
const LOCAL_HARDHAT_BUTTON = /Local \(Hardhat\) Encrypted/i;
const REGISTER_ON_BUTTON = /Register on/i;
const UPDATE_ATTESTATION_BUTTON = /Update Attestation/i;
const ATTESTED_ON_TEXT = /Attested on/i;
const TRANSACTION_PENDING_TEXT = /Submitted, waiting for finality/i;
const ATTESTATION_NETWORKS_REQUEST = /\/api\/trpc\/[^?]*attestation\.networks/;

interface NetworkResponse {
  result?: { data?: RouterOutputs["attestation"]["networks"] };
}
const WALLET_OPTION_PATTERN = /Wallet Use your crypto wallet/i;
const PASSKEY_SUPPORT_PATTERN = /Checking passkey support/i;
const WALLET_MODAL_OPTION = /MetaMask|Browser Wallet|Injected/i;
const SIGN_AND_CREATE_BUTTON = /Sign & Create Account/i;
const DASHBOARD_URL_PATTERN = /\/dashboard(?:$|[/?#])/;
const SET_UP_KEYS_HEADING = /Set up encryption keys/i;
const CREATE_RECOVERY_KEY_BUTTON = /Create a recovery key/i;
const SAVED_RECOVERY_KEY_CHECKBOX = /I saved my recovery key somewhere safe/i;
const SAVE_RECOVERY_KEY_BUTTON = /Save recovery key/i;
const KEYS_SECURED_TEXT = /Encryption keys secured/i;
const WALLET_BUTTON = /wallet/i;
const CONNECT_WALLET_BUTTON = /^Use your wallet$/i;
const CONFIRM_WALLET_BUTTON = /^Confirm with wallet /i;

const HARDHAT_NETWORK = {
  chainId: 31_337,
  networkName: "Hardhat Local",
  rpc: `http://127.0.0.1:${process.env.E2E_HARDHAT_PORT ?? 8545}`,
  symbol: "ETH",
};
const HARDHAT_SECOND_ACCOUNT_NAME = "Account 2";
const HARDHAT_SIGNUP_ACCOUNT_NAME = "Account 3";
// Account 1 of Hardhat's public mnemonic.
const HARDHAT_ACCOUNT = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

interface EthereumRequest {
  method: string;
  params?: unknown[];
}

function ethereumRequest(page: Page, payload: EthereumRequest) {
  return page.evaluate(
    (args) =>
      (
        globalThis as unknown as {
          ethereum: { request: (req: EthereumRequest) => Promise<unknown> };
        }
      ).ethereum.request(args),
    payload
  );
}

interface VaultRecord {
  bindingCommitment: string | null;
  fheKeyId: string | null;
  secretId: string | null;
  wrappers: { kekSource: string; hasVerifier: boolean }[];
}

function openE2eDatabase() {
  const url =
    process.env.E2E_TURSO_DATABASE_URL ?? process.env.TURSO_DATABASE_URL;
  if (!url) {
    throw new Error("E2E database URL is not configured.");
  }
  return createClient({ url });
}

async function ageWalletSession(address: string) {
  const client = openE2eDatabase();
  try {
    const { rowsAffected } = await client.execute({
      sql: `UPDATE authentication_context SET authenticated_at = ?
            WHERE login_method = 'eip712' AND user_id IN (
              SELECT user_id FROM wallet_address WHERE lower(address) = lower(?)
            )`,
      args: [Date.now() - 6 * 60 * 1000, address],
    });
    expect(rowsAffected).toBe(1);
  } finally {
    client.close();
  }
}

/** What the database holds for the account a wallet address signed up. */
async function readVaultRecord(address: string): Promise<VaultRecord> {
  const client = openE2eDatabase();
  try {
    const user = await client.execute({
      sql: "SELECT user_id FROM wallet_address WHERE lower(address) = lower(?)",
      args: [address],
    });
    const userId = user.rows[0]?.user_id;
    if (typeof userId !== "string") {
      throw new Error(`No account for wallet ${address}`);
    }
    const [wrappers, bundle, root] = await Promise.all([
      client.execute({
        sql: `SELECT kek_source, verifier_hash FROM secret_wrappers
              WHERE user_id = ? AND secret_id IN (
                SELECT id FROM encrypted_secrets
                WHERE user_id = ? AND secret_type = 'fhe_keys'
              )`,
        args: [userId, userId],
      }),
      client.execute({
        sql: "SELECT fhe_key_id FROM identity_bundles WHERE user_id = ?",
        args: [userId],
      }),
      client.execute({
        sql: "SELECT id, binding_commitment FROM encrypted_secrets WHERE user_id = ? AND secret_type = 'fhe_keys'",
        args: [userId],
      }),
    ]);
    const fheKeyId = bundle.rows[0]?.fhe_key_id;
    const secretId = root.rows[0]?.id;
    return {
      bindingCommitment:
        typeof root.rows[0]?.binding_commitment === "string"
          ? root.rows[0].binding_commitment
          : null,
      fheKeyId: typeof fheKeyId === "string" ? fheKeyId : null,
      secretId: typeof secretId === "string" ? secretId : null,
      wrappers: wrappers.rows.map((row) => ({
        kekSource: String(row.kek_source),
        hasVerifier: typeof row.verifier_hash === "string",
      })),
    };
  } finally {
    client.close();
  }
}

test.describe("MetaMask wallet (Hardhat)", () => {
  test.skip(
    () => process.env.E2E_RUN_WEB3 !== "true",
    "Set E2E_RUN_WEB3=true to run. See file header for instructions."
  );

  test("connects, signs, and sends a transaction", async ({
    context,
    page,
    wallet,
  }) => {
    test.setTimeout(300_000);

    await wallet.addNetwork(HARDHAT_NETWORK);

    await page.goto(appUrl("/dashboard"));
    await expect(
      page.getByRole("heading", { name: WELCOME_HEADING_PATTERN })
    ).toBeVisible({ timeout: 60_000 });

    await page.goto(appUrl("/dashboard/attestation"));
    await expect(page.locator("appkit-button").first()).toBeVisible({
      timeout: 60_000,
    });
    await connectWalletIfNeeded({ page, wallet });

    const request = (payload: EthereumRequest) =>
      ethereumRequest(page, payload);

    const accounts = (await request({ method: "eth_accounts" })) as string[];
    expect(accounts.map((account) => account.toLowerCase())).toEqual([
      HARDHAT_ACCOUNT,
    ]);

    // With no pending request, the helper reports that no prompt appeared
    // instead of waiting for dappwright's two-minute popup timeout.
    expect(await confirmTransactionIfPrompted(wallet, context, 2000)).toBe(
      false
    );

    const signature = request({
      method: "personal_sign",
      params: ["0x68656c6c6f", HARDHAT_ACCOUNT],
    });
    await wallet.sign();
    expect(await signature).toMatch(SIGNATURE_PATTERN);

    const transactionHash = request({
      method: "eth_sendTransaction",
      params: [{ from: HARDHAT_ACCOUNT, to: HARDHAT_ACCOUNT, value: "0x1" }],
    });
    expect(await confirmTransactionIfPrompted(wallet, context, 15_000)).toBe(
      true
    );
    expect(await transactionHash).toMatch(TRANSACTION_HASH_PATTERN);
  });

  test("attests and revokes an identity in a MetaMask SIWE session", async ({
    context,
    page,
    wallet,
  }) => {
    test.setTimeout(300_000);

    if (!(await wallet.hasNetwork(HARDHAT_NETWORK.networkName))) {
      await wallet.addNetwork(HARDHAT_NETWORK);
    }
    // The workflow specs attest Account 1. Account 2 is a different wallet, so
    // the page offers "Register" or "Update Attestation", whichever state the
    // database is in. MetaMask lists the mnemonic's first accounts after the
    // import, so this needs no account creation.
    await wallet.switchAccount(HARDHAT_SECOND_ACCOUNT_NAME);

    const signer = mnemonicToAccount(
      process.env.E2E_WALLET_SEED_PHRASE ??
        "test test test test test test test test test test test junk",
      { addressIndex: 1 }
    );
    const origin = new URL(appUrl("/")).origin;
    const api = await request.newContext({
      baseURL: origin,
      extraHTTPHeaders: { Origin: origin },
    });
    try {
      const challenge = await api.post("/api/auth/sign-in/siwe/challenge", {
        data: { address: signer.address, chainId: HARDHAT_NETWORK.chainId },
      });
      expect(challenge.ok()).toBe(true);
      const { message } = await challenge.json();
      const signature = await signer.signMessage({ message });
      const signIn = await api.post("/api/auth/sign-in/siwe/complete", {
        data: { message, signature },
      });
      expect(signIn.ok()).toBe(true);
      await context.clearCookies();
      await context.addCookies((await api.storageState()).cookies);
    } finally {
      await api.dispose();
    }

    await page.goto(appUrl("/dashboard/attestation"));
    // The first test connected Account 1, so drop that connection and connect
    // the second account instead.
    await revokeWalletConnection(page);
    await expect(page.locator("appkit-button").first()).toBeVisible({
      timeout: 60_000,
    });
    await connectWalletIfNeeded({ page, wallet });

    const hardhatNetworkButton = page.getByRole("button", {
      name: LOCAL_HARDHAT_BUTTON,
    });
    if (await hardhatNetworkButton.isVisible().catch(() => false)) {
      await hardhatNetworkButton.click();
    }

    const submitButton = page
      .getByRole("button", { name: REGISTER_ON_BUTTON })
      .or(page.getByRole("button", { name: UPDATE_ATTESTATION_BUTTON }));
    await expect(submitButton).toBeVisible({ timeout: 60_000 });
    await submitButton.click();
    await wallet.sign();
    expect(await confirmTransactionIfPrompted(wallet, context, 30_000)).toBe(
      true
    );

    await expect(
      page
        .getByText(ATTESTED_ON_TEXT, { exact: false })
        .or(page.getByText(TRANSACTION_PENDING_TEXT, { exact: false }))
    ).toBeVisible({ timeout: 120_000 });

    const registryStatus = () =>
      page.request.get(appUrl("/api/trpc/compliantToken.isAttested"), {
        params: {
          input: JSON.stringify({
            networkId: "hardhat",
            address: signer.address,
          }),
        },
      });
    const active = await registryStatus();
    expect(active.ok()).toBe(true);
    expect(await active.json()).toMatchObject({
      result: { data: { status: "attested" } },
    });

    let reported = false;
    let showConfirmed = false;
    const reportedHash = `0x${"a".repeat(64)}`;
    const reportedExplorerUrl = `https://explorer.example/tx/${reportedHash}`;
    await page.route(ATTESTATION_NETWORKS_REQUEST, async (route) => {
      const response = await route.fetch();
      const batch = (await response.json()) as NetworkResponse[];
      for (const { result } of batch) {
        const network = result?.data?.networks?.find(
          ({ id }) => id === "hardhat"
        );
        if (network?.attestation) {
          if (showConfirmed) {
            network.openPermit = {
              id: "new-open",
              submissionHash: reportedHash,
              submissionExplorerUrl: reportedExplorerUrl,
            };
            continue;
          }
          network.attestation.status = reported ? "submitted" : "pending";
          network.attestation.submissionHash = reported ? reportedHash : null;
          network.attestation.submissionExplorerUrl = reported
            ? reportedExplorerUrl
            : undefined;
        }
      }
      await route.fulfill({ response, json: batch });
    });
    try {
      await page.reload();
      await expect(
        page.getByText("Your wallet hasn’t sent the transaction yet.")
      ).toBeVisible();
      await expect(page.getByText(TRANSACTION_PENDING_TEXT)).toHaveCount(0);
      reported = true;
      await page.reload();
      await expect(page.getByText(TRANSACTION_PENDING_TEXT)).toBeVisible();
      await expect(page.getByText(reportedHash, { exact: true })).toBeVisible();
      await expect(
        page.getByRole("link", { name: "View reported transaction" })
      ).toHaveAttribute("href", reportedExplorerUrl);
      await expect(
        page.getByRole("button", { name: "Retry Attestation" })
      ).toHaveCount(0);
      showConfirmed = true;
      await page.reload();
      await expect(page.getByText(ATTESTED_ON_TEXT)).toBeVisible();
      await expect(
        page.getByText("New submission waiting for finality")
      ).toBeVisible();
      await expect(
        page.getByRole("link", { name: "View reported transaction" })
      ).toHaveAttribute("href", reportedExplorerUrl);
    } finally {
      await page.unroute(ATTESTATION_NETWORKS_REQUEST);
    }

    const revoked = await page.request.post(
      appUrl("/api/trpc/identity.selfRevoke"),
      {
        data: { reason: "Hardhat revocation test" },
        headers: { Origin: origin },
      }
    );
    expect(revoked.ok()).toBe(true);
    await expect
      .poll(
        async () => {
          const inactive = await registryStatus();
          expect(inactive.ok()).toBe(true);
          return await inactive.json();
        },
        { timeout: 75_000 }
      )
      .toMatchObject({
        result: { data: { status: "not_attested" } },
      });
  });

  test("confirms a stale wallet session before recovery-key enrollment", async ({
    context,
    page,
    wallet,
  }) => {
    // Key generation runs TFHE in the browser, which takes up to a minute.
    test.setTimeout(420_000);

    // The first two tests use accounts 1 and 2. Account 3 signs up in the
    // fresh application database that the Hardhat runner creates.
    await test.step(
      "Select the MetaMask sign-up account",
      () => wallet.switchAccount(HARDHAT_SIGNUP_ACCOUNT_NAME),
      {
        timeout: 30_000,
      }
    );

    // Sign-up needs a signed-out browser. The worker's other tests use the
    // seeded session, so it comes back afterwards.
    const seededCookies = await context.cookies();
    await context.clearCookies();
    let stalePage: Page | undefined;
    try {
      await page.bringToFront();
      await page.goto(appUrl("/sign-up"));
      // Earlier tests connected other accounts. Revoking them makes AppKit
      // ask MetaMask again, which offers the new account.
      await revokeWalletConnection(page);
      await expect(page.getByText(PASSKEY_SUPPORT_PATTERN)).toHaveCount(0, {
        timeout: 30_000,
      });

      await page.getByRole("button", { name: WALLET_OPTION_PATTERN }).click();
      await page
        .getByRole("button", { name: WALLET_MODAL_OPTION })
        .first()
        .click({ timeout: 15_000 });
      await test.step("Approve the wallet connection", () => wallet.approve(), {
        timeout: 30_000,
      });

      const signButton = page.getByRole("button", {
        name: SIGN_AND_CREATE_BUTTON,
      });
      await expect(signButton).toBeVisible({ timeout: 30_000 });
      await waitForWalletConnectionModalToClose(page);
      const [address] = (await ethereumRequest(page, {
        method: "eth_accounts",
      })) as string[];
      expect(address).toBeDefined();
      expect(address?.toLowerCase()).not.toBe(HARDHAT_ACCOUNT);

      await signButton.click({ timeout: 15_000 });
      await test.step("Sign the sign-up message", () => wallet.sign(), {
        timeout: 30_000,
      });
      await expect(page).toHaveURL(DASHBOARD_URL_PATTERN, { timeout: 60_000 });
      await ageWalletSession(address ?? "");

      await page.goto(appUrl("/dashboard/verify"));
      const enrollment = page
        .locator('[data-slot="card"]')
        .filter({ hasText: SET_UP_KEYS_HEADING });
      await expect(enrollment).toBeVisible({ timeout: 60_000 });
      await expect(
        enrollment.getByRole("button", { name: WALLET_BUTTON })
      ).toHaveCount(0);
      await enrollment
        .getByRole("button", { name: CREATE_RECOVERY_KEY_BUTTON })
        .click();

      const connectWallet = page.getByRole("button", {
        name: CONNECT_WALLET_BUTTON,
      });
      const confirmWallet = page.getByRole("button", {
        name: CONFIRM_WALLET_BUTTON,
      });
      await expect(connectWallet.or(confirmWallet)).toBeVisible();
      await expect(page.getByTestId("recovery-key-words")).toHaveCount(0);
      expect(await readVaultRecord(address ?? "")).toEqual({
        bindingCommitment: null,
        fheKeyId: null,
        secretId: null,
        wrappers: [],
      });
      if (await connectWallet.isVisible()) {
        await connectWallet.click();
        await page
          .getByRole("button", { name: WALLET_MODAL_OPTION })
          .first()
          .click({ timeout: 15_000 });
        await test.step("Connect the linked wallet", () => wallet.approve(), {
          timeout: 30_000,
        });
        await waitForWalletConnectionModalToClose(page);
      }
      const confirmation = page.waitForResponse(
        (response) =>
          new URL(response.url()).pathname ===
          "/api/auth/wallet/siwe/verify/complete"
      );
      await confirmWallet.click();
      await test.step(
        "Confirm the wallet in the same session",
        () => wallet.sign(),
        {
          timeout: 30_000,
        }
      );
      expect((await confirmation).ok()).toBe(true);
      await expect(
        page.getByTestId("recovery-key-words").getByRole("listitem")
      ).toHaveCount(24);
      await page
        .getByRole("checkbox", { name: SAVED_RECOVERY_KEY_CHECKBOX })
        .click();
      stalePage = await context.newPage();
      await stalePage.goto(appUrl("/dashboard/verify"));
      await stalePage
        .getByRole("button", { name: CREATE_RECOVERY_KEY_BUTTON })
        .click({ timeout: 60_000 });
      await expect(
        stalePage.getByTestId("recovery-key-words").getByRole("listitem")
      ).toHaveCount(24);
      await stalePage
        .getByRole("checkbox", { name: SAVED_RECOVERY_KEY_CHECKBOX })
        .click();
      await page.bringToFront();

      const words = await page
        .getByTestId("recovery-key-words")
        .locator("li span:last-child")
        .allTextContents();
      const saveRecoveryKey = page.getByRole("button", {
        name: SAVE_RECOVERY_KEY_BUTTON,
      });
      const secured = page.getByText(KEYS_SECURED_TEXT);
      const enrollmentError = enrollment.locator(
        '[role="alert"].border-l-destructive [data-slot="alert-description"]'
      );
      await page.route("**/api/fhe/keys/register", (route) => route.abort(), {
        times: 1,
      });
      await saveRecoveryKey.click();
      await expect(enrollmentError).toBeVisible({ timeout: 240_000 });
      const pending = await readVaultRecord(address ?? "");
      expect(pending.fheKeyId).toBeNull();
      expect(pending.wrappers).toEqual([
        { kekSource: "recovery_key", hasVerifier: true },
      ]);
      expect(pending.bindingCommitment).toMatch(BINDING_COMMITMENT_PATTERN);

      await expect(
        page.getByRole("link", { name: "Reset encrypted data" })
      ).toBeVisible();
      await page.getByRole("button", { name: "Use your recovery key" }).click();
      await page.getByLabel("Recovery key").fill(words.join(" "));
      await page
        .getByRole("button", { name: "Unlock with recovery key" })
        .click();
      await expect(enrollmentError).toBeHidden({ timeout: 60_000 });
      await expect(secured.or(enrollmentError)).toBeVisible({
        timeout: 240_000,
      });
      if (await enrollmentError.isVisible()) {
        throw new Error(
          (await enrollmentError.textContent()) ?? "FHE enrollment failed."
        );
      }
      await expect(page.getByTestId("recovery-key-words")).toHaveCount(0);

      const record = await readVaultRecord(address ?? "");
      expect(record.fheKeyId).not.toBeNull();
      expect(record.wrappers).toEqual([
        { kekSource: "recovery_key", hasVerifier: true },
      ]);
      expect(record.bindingCommitment).toBe(pending.bindingCommitment);

      await stalePage.bringToFront();
      await stalePage
        .getByRole("button", { name: SAVE_RECOVERY_KEY_BUTTON })
        .click();
      await expect(
        stalePage
          .getByText("These recovery words aren't active.", { exact: false })
          .first()
      ).toBeVisible();
      await expect(stalePage.getByTestId("recovery-key-words")).toHaveCount(0);
      await expect(
        stalePage.getByRole("button", { name: CREATE_RECOVERY_KEY_BUTTON })
      ).toHaveCount(0);
      await expect(stalePage.getByText(KEYS_SECURED_TEXT)).toHaveCount(0);
      expect(await readVaultRecord(address ?? "")).toEqual(record);
    } finally {
      await stalePage?.close();
      await context.clearCookies();
      await context.addCookies(seededCookies);
    }
  });
});
