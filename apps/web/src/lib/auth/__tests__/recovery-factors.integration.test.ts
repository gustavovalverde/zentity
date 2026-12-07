import type { Session } from "@/lib/auth/auth-config";

import crypto from "node:crypto";

import {
  client as opaqueClient,
  ready as opaqueReady,
} from "@serenity-kit/opaque";
import { createEmailVerificationToken } from "better-auth/api";
import { makeSignature } from "better-auth/crypto";
import { and, eq } from "drizzle-orm";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { env } from "@/env";
import { auth, runAuthWriteTransaction } from "@/lib/auth/auth-config";
import {
  createSessionAuthenticationContext,
  replaceSessionAuthenticationContext,
} from "@/lib/auth/auth-context";
import { REVERIFICATION_REQUIRED } from "@/lib/auth/recovery-factors";
import { db } from "@/lib/db/connection";
import {
  accounts,
  authenticationContexts,
  passkeys,
  sessions,
  users,
  verifications,
  walletAddresses,
} from "@/lib/db/schema/auth";
import {
  encryptedSecrets,
  pendingSecretUploads,
  secretWrappers,
  usedIntentJtis,
} from "@/lib/db/schema/privacy";
import { deriveKekFromPrf } from "@/lib/privacy/credentials/derivation";
import { unwrapDek, wrapDek } from "@/lib/privacy/credentials/wrap";
import {
  computeSecretBlobRef,
  secretBlobExists,
} from "@/lib/privacy/secrets/storage.server";
import { receiveSecretBlob } from "@/lib/privacy/secrets/uploads.server";
import {
  deriveVaultSigningSeed,
  signWrapperChange,
  vaultSigningPublicKey,
  type WrapperChange,
} from "@/lib/privacy/secrets/wrapper-proof";
import { accountRouter } from "@/lib/trpc/routers/account";
import { secretsRouter } from "@/lib/trpc/routers/secrets";
import { createTrpcContext } from "@/lib/trpc/server";
import { createTestUser, resetDatabase } from "@/test-utils/db-test-utils";
import { mintOpaqueAccessToken } from "@/test-utils/opaque-access-token";
import { TestAuthenticator } from "@/test-utils/webauthn-test-utils";

// A configured social provider, so `/link-social` reaches the provider.
vi.hoisted(() => {
  process.env.GITHUB_CLIENT_ID = "test-github-client";
  process.env.GITHUB_CLIENT_SECRET = "test-github-secret";
});

async function resetCurrentVault(
  caller: ReturnType<typeof secretsRouter.createCaller>
) {
  const { secret } = await caller.getSecretBundle({ secretType: "fhe_keys" });
  return caller.resetVault(
    secret
      ? { rootId: secret.id, expectedVersion: secret.wrapperVersion }
      : { rootId: null, expectedVersion: null }
  );
}

const mockSendEmail = vi.fn();
const mockSendWebPush = vi.fn();

vi.mock("@/lib/email/transport", () => ({
  sendEmail: (...args: unknown[]) => mockSendEmail(...args),
}));

vi.mock("@/lib/agents/push-sender", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/agents/push-sender")>()),
  sendWebPush: (...args: unknown[]) => mockSendWebPush(...args),
}));

const APP = "http://localhost:3000";
const AUTH = `${APP}/api/auth`;
const SESSION_COOKIE = "better-auth.session_token";
const WRAPPED_DEK = JSON.stringify({
  alg: "A256GCM",
  iv: "aa",
  ciphertext: "bb",
});
const PRF_SALT = Buffer.alloc(32, 7).toString("base64");
const BLOB_HASH = "a".repeat(64);
const SIX_MINUTES_MS = 6 * 60 * 1000;

interface TestSession {
  cookie: string;
  sessionId: string;
}

async function signedCookie(token: string): Promise<string> {
  return `${SESSION_COOKIE}=${token}.${await makeSignature(token, env.BETTER_AUTH_SECRET)}`;
}

/** A session whose sign-in was the given method, at `createdAt`. */
async function sessionSignedInWith(
  userId: string,
  loginMethod: "opaque" | "passkey",
  options: { amr?: string[]; createdAt?: Date } = {}
): Promise<TestSession> {
  const sessionId = crypto.randomUUID();
  const token = crypto.randomUUID();
  const createdAt = options.createdAt ?? new Date();
  await db
    .insert(sessions)
    .values({
      id: sessionId,
      token,
      userId,
      expiresAt: new Date(Date.now() + 3_600_000),
      createdAt,
      updatedAt: createdAt,
    })
    .run();
  await createSessionAuthenticationContext({
    userId,
    loginMethod,
    sourceKind: "better_auth",
    sessionId,
    ...(options.amr ? { amr: options.amr } : {}),
  });
  return { cookie: await signedCookie(token), sessionId };
}

function sessionFrom(response: Response, sessionId: string): TestSession {
  const cookie = (response.headers.getSetCookie?.() ?? [])
    .map((value) => value.split(";")[0] ?? "")
    .find((value) => value.startsWith(`${SESSION_COOKIE}=`));
  if (!cookie) {
    throw new Error(`No session cookie (status ${response.status})`);
  }
  return { cookie, sessionId };
}

async function passkeySignIn(
  authenticator: TestAuthenticator,
  userVerified: boolean,
  previousCookie?: string
): Promise<TestSession> {
  const options = await auth.handler(
    new Request(`${AUTH}/passkey/generate-authenticate-options`)
  );
  const { challenge } = (await options.json()) as { challenge: string };
  const challengeCookie = (options.headers.getSetCookie?.() ?? [])
    .map((value) => value.split(";")[0])
    .join("; ");
  const verified = await auth.handler(
    new Request(`${AUTH}/passkey/verify-authentication`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: previousCookie
          ? `${previousCookie}; ${challengeCookie}`
          : challengeCookie,
        origin: APP,
      },
      body: JSON.stringify({
        response: authenticator.assert({ challenge, userVerified }),
      }),
    })
  );
  const { session } = (await verified.json()) as { session: { id: string } };
  return sessionFrom(verified, session.id);
}

async function magicLinkSignIn(email: string): Promise<TestSession> {
  const token = crypto.randomUUID();
  await db
    .insert(verifications)
    .values({
      id: crypto.randomUUID(),
      identifier: `magic-link:${token}`,
      value: JSON.stringify({ type: "magic-link", email }),
      expiresAt: new Date(Date.now() + 300_000),
      createdAt: new Date(),
      updatedAt: new Date(),
    })
    .run();
  const response = await auth.handler(
    new Request(`${AUTH}/magic-link/verify?token=${token}`)
  );
  const { session } = (await response.json()) as { session: { id: string } };
  return sessionFrom(response, session.id);
}

function post(path: string, body: unknown, cookie?: string) {
  return auth.handler(
    new Request(`${AUTH}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        origin: APP,
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify(body),
    })
  );
}

async function registrationRequest(): Promise<string> {
  await opaqueReady;
  return opaqueClient.startRegistration({ password: "correct horse battery" })
    .registrationRequest;
}

function secrets(
  userId: string,
  session: TestSession,
  authenticatedWith: "session_cookie" | "access_token" = "session_cookie"
) {
  return secretsRouter.createCaller({
    authContext: null,
    authenticatedWith,
    flowId: null,
    flowIdSource: "none",
    req: new Request(`${APP}/api/trpc`),
    requestId: "test-request-id",
    session: {
      user: { id: userId, email: "owner@example.com" },
      session: { id: session.sessionId },
    } as unknown as Session,
  });
}

function account(userId: string, session: TestSession) {
  return accountRouter.createCaller({
    authContext: null,
    authenticatedWith: "session_cookie",
    flowId: null,
    flowIdSource: "none",
    req: new Request(`${APP}/api/trpc`, {
      headers: { cookie: session.cookie, origin: APP },
    }),
    requestId: "test-request-id",
    session: {
      user: { id: userId, email: "owner@example.com" },
      session: { id: session.sessionId },
    } as unknown as Session,
  });
}

async function userExists(userId: string): Promise<boolean> {
  const row = await db
    .select({ id: users.id })
    .from(users)
    .where(eq(users.id, userId))
    .get();
  return Boolean(row);
}

async function wrapperIds(rootId: string): Promise<string[]> {
  const rows = await db
    .select({ credentialId: secretWrappers.credentialId })
    .from(secretWrappers)
    .where(eq(secretWrappers.secretId, rootId))
    .all();
  return rows.map((row) => row.credentialId).sort();
}

/** Lets the password open the vault too. */
async function addPasswordWrapper(
  userId: string,
  rootId: string
): Promise<void> {
  const credential = await db
    .select()
    .from(accounts)
    .where(and(eq(accounts.userId, userId), eq(accounts.providerId, "opaque")))
    .get();
  await db
    .insert(secretWrappers)
    .values({
      secretId: rootId,
      userId,
      credentialId: "opaque",
      passwordAccountId: credential?.id,
      credentialVersion: credential?.registrationVersion,
      wrappedDek: WRAPPED_DEK,
      kekSource: "opaque",
    })
    .run();
}

/** A vault root opened by a passkey and the recovery key. */
async function connectFixturePasskey(userId: string, rootId: string) {
  const credential = await db
    .select({ id: passkeys.credentialID })
    .from(passkeys)
    .where(eq(passkeys.userId, userId))
    .get();
  if (!credential) {
    throw new Error("The fixture has no passkey.");
  }
  await db
    .update(secretWrappers)
    .set({ credentialId: credential.id })
    .where(
      and(
        eq(secretWrappers.secretId, rootId),
        eq(secretWrappers.kekSource, "prf")
      )
    )
    .run();
}

const FIXTURE_DEK = new Uint8Array(32).fill(126);

async function fixtureProof(
  input: Omit<WrapperChange, "userId"> & { userId?: string },
  expectedVersion = 0,
  credentialVersion = input.credentialId
) {
  const rootId = input.rootId ?? input.secretId;
  const seed = await deriveVaultSigningSeed(FIXTURE_DEK, rootId);
  const userId =
    input.userId ??
    (
      await db
        .select({ userId: encryptedSecrets.userId })
        .from(encryptedSecrets)
        .where(eq(encryptedSecrets.id, rootId))
        .get()
    )?.userId;
  if (!userId) {
    throw new Error("Missing test vault owner");
  }
  return signWrapperChange(
    seed,
    {
      ...input,
      userId,
      vaultSigningPublicKey:
        input.secretType === "fhe_keys"
          ? await vaultSigningPublicKey(seed)
          : undefined,
    },
    {
      expectedVersion,
      credentialVersion,
    }
  );
}

async function fixtureRemoval(
  secretId: string,
  credentialId: string,
  expectedVersion = 0
) {
  return {
    credentialId,
    proof: await fixtureProof({ secretId, credentialId }, expectedVersion),
  };
}

async function fixtureRecoveryWrapper(
  secretId: string,
  expectedVersion = 0,
  verifierHash = RECOVERY_KEY_WRAPPER.verifierHash
) {
  const change = { secretId, ...RECOVERY_KEY_WRAPPER, verifierHash };
  return { ...change, proof: await fixtureProof(change, expectedVersion) };
}

async function createVault(userId: string): Promise<string> {
  const rootId = crypto.randomUUID();
  await db
    .insert(encryptedSecrets)
    .values({
      id: rootId,
      userId,
      secretType: "fhe_keys",
      blobRef: computeSecretBlobRef(rootId),
      blobHash: BLOB_HASH,
      blobSize: 1,
      vaultSigningPublicKey: await vaultSigningPublicKey(
        await deriveVaultSigningSeed(FIXTURE_DEK, rootId)
      ),
    })
    .run();
  await db
    .insert(secretWrappers)
    .values([
      {
        secretId: rootId,
        userId,
        credentialId: "passkey-credential",
        wrappedDek: WRAPPED_DEK,
        prfSalt: PRF_SALT,
        kekSource: "prf",
      },
      {
        secretId: rootId,
        userId,
        credentialId: "recovery_key",
        wrappedDek: WRAPPED_DEK,
        kekSource: "recovery_key",
      },
    ])
    .run();
  return rootId;
}

/** Adds a sign-in account for each provider; returns their ids by provider. */
async function addAccounts(
  userId: string,
  providers: string[]
): Promise<Record<string, string>> {
  const now = new Date();
  const ids = Object.fromEntries(
    providers.map((providerId) => [providerId, crypto.randomUUID()])
  );
  await db
    .insert(accounts)
    .values(
      providers.map((providerId) => ({
        id: ids[providerId] ?? "",
        accountId: userId,
        providerId,
        userId,
        createdAt: now,
        updatedAt: now,
      }))
    )
    .run();
  return ids;
}

async function providerIds(userId: string): Promise<string[]> {
  const rows = await db
    .select({ providerId: accounts.providerId })
    .from(accounts)
    .where(eq(accounts.userId, userId))
    .all();
  return rows.map((row) => row.providerId).sort();
}

async function passkeyCount(userId: string): Promise<number> {
  const rows = await db
    .select({ id: passkeys.id })
    .from(passkeys)
    .where(eq(passkeys.userId, userId))
    .all();
  return rows.length;
}

async function vaultRootId(userId: string): Promise<string | undefined> {
  const row = await db
    .select({ id: encryptedSecrets.id })
    .from(encryptedSecrets)
    .where(eq(encryptedSecrets.userId, userId))
    .get();
  return row?.id;
}

async function userEmail(userId: string): Promise<string | undefined> {
  const row = await db
    .select({ email: users.email })
    .from(users)
    .where(eq(users.id, userId))
    .get();
  return row?.email;
}

function newRoot() {
  const secretId = crypto.randomUUID();
  return {
    secretId,
    secretType: "fhe_keys" as const,
    bundleFingerprint: "a".repeat(64),
    credentialBindingCommitment: "0x01",
    blobRef: computeSecretBlobRef(secretId),
    blobHash: BLOB_HASH,
    blobSize: 1,
    wrappedDek: WRAPPED_DEK,
    prfSalt: PRF_SALT,
    credentialId: "new-passkey-credential",
    kekSource: "prf" as const,
  };
}

async function uploadNewRoot(userId: string) {
  const root = newRoot();
  const upload = await receiveSecretBlob({
    secretId: root.secretId,
    userId,
    body: new Blob(["encrypted"]).stream(),
  });
  if (!upload) {
    throw new Error("Vault upload failed.");
  }
  return { ...root, ...upload };
}

const RECOVERY_KEY_WRAPPER = {
  credentialId: "recovery_key",
  wrappedDek: WRAPPED_DEK,
  kekSource: "recovery_key" as const,
  verifierHash: "d".repeat(64),
};

async function refusal(response: Response) {
  return {
    status: response.status,
    code: ((await response.json()) as { code?: string }).code,
  };
}

const REFUSED = { status: 403, code: REVERIFICATION_REQUIRED };
const LAST_PASSKEY_REFUSED = { status: 400, code: "LAST_PASSKEY" };
const GITHUB_AUTHORIZE = "https://github.com/login/oauth/authorize";

function linkGithub(cookie: string) {
  return post(
    "/link-social",
    {
      provider: "github",
      callbackURL: "/dashboard/settings?tab=account",
      disableRedirect: true,
    },
    cookie
  );
}

describe("recovery factor changes on a passkey account", () => {
  const email = "owner@example.com";
  let userId: string;
  let authenticator: TestAuthenticator;

  beforeEach(async () => {
    await resetDatabase();
    mockSendEmail.mockResolvedValue("sent");
    userId = await createTestUser({ email, emailVerified: true });
    authenticator = await new TestAuthenticator().register(userId);
  });

  describe("from a password session", () => {
    let session: TestSession;

    beforeEach(async () => {
      session = await sessionSignedInWith(userId, "opaque");
    });

    it("refuses an email change", async () => {
      expect(
        await refusal(
          await post(
            "/change-email",
            { newEmail: "new@example.com" },
            session.cookie
          )
        )
      ).toEqual(REFUSED);
      expect(await userEmail(userId)).toBe(email);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("refuses to send a verification link", async () => {
      await db
        .update(users)
        .set({ emailVerified: false })
        .where(eq(users.id, userId))
        .run();

      expect(
        await refusal(
          await post("/send-verification-email", { email }, session.cookie)
        )
      ).toEqual(REFUSED);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("refuses to set or replace the password", async () => {
      expect(
        await refusal(
          await post(
            "/password/opaque/registration/challenge",
            { registrationRequest: await registrationRequest() },
            session.cookie
          )
        )
      ).toEqual(REFUSED);
      expect(
        await refusal(
          await post(
            "/password/opaque/registration/complete",
            { registrationRecord: "AAAA" },
            session.cookie
          )
        )
      ).toEqual(REFUSED);
    });

    it("refuses to create, replace, or remove the recovery key", async () => {
      const rootId = await createVault(userId);
      const caller = secrets(userId, session);

      await expect(
        caller.addWrapper({ secretId: rootId, ...RECOVERY_KEY_WRAPPER })
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      await expect(
        caller.removeCredential({ credentialId: "recovery_key" })
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      const wrappers = await db
        .select({ credentialId: secretWrappers.credentialId })
        .from(secretWrappers)
        .where(eq(secretWrappers.secretId, rootId))
        .all();
      expect(wrappers).toHaveLength(2);
    });

    it("refuses to overwrite a passkey or password vault wrapper without confirmation", async () => {
      const rootId = await createVault(userId);
      await addPasswordWrapper(userId, rootId);
      const caller = secrets(userId, session);

      for (const wrapper of [
        {
          credentialId: "passkey-credential",
          kekSource: "prf",
          prfSalt: PRF_SALT,
        },
        { credentialId: "opaque", kekSource: "opaque" },
      ] as const) {
        await expect(
          caller.addWrapper({
            secretId: rootId,
            wrappedDek: WRAPPED_DEK,
            ...wrapper,
          })
        ).rejects.toMatchObject({ code: "FORBIDDEN" });
      }
    });

    it("refuses a passkey wrapper under a reserved credential id", async () => {
      const rootId = await createVault(userId);
      const caller = secrets(userId, session);
      const before = await db
        .select()
        .from(secretWrappers)
        .where(eq(secretWrappers.secretId, rootId))
        .all();

      for (const credentialId of ["recovery_key", "opaque", "vault"]) {
        await expect(
          caller.addWrapper({
            secretId: rootId,
            credentialId,
            wrappedDek: WRAPPED_DEK,
            prfSalt: PRF_SALT,
            kekSource: "prf",
          })
        ).rejects.toMatchObject({ code: "BAD_REQUEST" });
      }
      expect(
        await db
          .select()
          .from(secretWrappers)
          .where(eq(secretWrappers.secretId, rootId))
          .all()
      ).toEqual(before);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("refuses to detach a passkey or the password from the vault", async () => {
      const rootId = await createVault(userId);
      await addPasswordWrapper(userId, rootId);
      const before = await wrapperIds(rootId);
      const caller = secrets(userId, session);

      for (const credentialId of ["passkey-credential", "opaque"]) {
        await expect(
          caller.removeCredential({ credentialId })
        ).rejects.toMatchObject({ code: "FORBIDDEN" });
      }
      expect(await wrapperIds(rootId)).toEqual(before);
    });

    it("refuses to delete the account before erasing anything", async () => {
      const rootId = await createVault(userId);

      await expect(
        account(userId, session).deleteAccount({ confirmEmail: email })
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
      expect(
        await refusal(await post("/delete-user", {}, session.cookie))
      ).toEqual(REFUSED);
      expect(await userExists(userId)).toBe(true);
      expect(await vaultRootId(userId)).toBe(rootId);
      expect(await wrapperIds(rootId)).toHaveLength(2);
    });

    it("refuses to remove the only passkey, so the rule still holds", async () => {
      expect(
        await refusal(
          await post(
            "/passkey/delete-passkey",
            { id: authenticator.passkeyId },
            session.cookie
          )
        )
      ).toEqual(LAST_PASSKEY_REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
      expect(
        await refusal(
          await post(
            "/change-email",
            { newEmail: "new@example.com" },
            session.cookie
          )
        )
      ).toEqual(REFUSED);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("refuses to unlink the password, a wallet, or a social sign-in account", async () => {
      const ids = await addAccounts(userId, ["eip712", "github", "opaque"]);

      for (const accountId of Object.values(ids)) {
        expect(
          await refusal(
            await post("/unlink-account", { accountId }, session.cookie)
          )
        ).toEqual(REFUSED);
      }
      expect(await providerIds(userId)).toEqual(["eip712", "github", "opaque"]);
    });

    it("refuses to link a social sign-in account", async () => {
      expect(await refusal(await linkGithub(session.cookie))).toEqual(REFUSED);
    });

    it("refuses to reset the vault", async () => {
      const rootId = await createVault(userId);
      const caller = secrets(userId, session);

      await expect(resetCurrentVault(caller)).rejects.toMatchObject({
        code: "FORBIDDEN",
      });
      expect(await vaultRootId(userId)).toBe(rootId);
    });
  });

  describe("from a session with a user-verified passkey sign-in", () => {
    let session: TestSession;

    beforeEach(async () => {
      session = await passkeySignIn(authenticator, true);
    });

    it("allows an email change", async () => {
      const response = await post(
        "/change-email",
        { newEmail: "new@example.com" },
        session.cookie
      );

      expect(response.status).toBe(200);
      await vi.waitFor(() => expect(mockSendEmail).toHaveBeenCalledOnce());
    });

    it("allows a verification link for an unverified address", async () => {
      await db
        .update(users)
        .set({ emailVerified: false })
        .where(eq(users.id, userId))
        .run();

      const response = await post(
        "/send-verification-email",
        { email },
        session.cookie
      );

      expect(response.status).toBe(200);
      await vi.waitFor(() => expect(mockSendEmail).toHaveBeenCalledOnce());
    });

    it("allows a password to be set", async () => {
      const response = await post(
        "/password/opaque/registration/challenge",
        { registrationRequest: await registrationRequest() },
        session.cookie
      );

      expect(response.status).toBe(200);
    });

    it("keeps the existing password when its replacement vault wrapper is missing", async () => {
      const current = "old password for encrypted data";
      const next = "new password for encrypted data";
      async function finish(password: string) {
        const { clientRegistrationState, registrationRequest } =
          opaqueClient.startRegistration({ password });
        const challenge = await post(
          "/password/opaque/registration/challenge",
          { registrationRequest },
          session.cookie
        );
        const { challenge: registrationResponse } =
          (await challenge.json()) as { challenge: string };
        return opaqueClient.finishRegistration({
          password,
          clientRegistrationState,
          registrationResponse,
        }).registrationRecord;
      }

      const original = await finish(current);
      const first = await post(
        "/password/opaque/registration/complete",
        { registrationRecord: original },
        session.cookie
      );
      expect(first.status).toBe(200);
      const { credentialVersion } = (await first.json()) as {
        credentialVersion: string;
      };
      const rootId = await createVault(userId);
      await addPasswordWrapper(userId, rootId);

      const other = await sessionSignedInWith(userId, "opaque");
      await passwordResetToken(userId);
      const nextRecord = await finish(next);
      const refused = await post(
        "/password/opaque/registration/complete",
        { registrationRecord: nextRecord },
        session.cookie
      );
      expect(refused.status).toBe(409);
      const [account] = await db
        .select()
        .from(accounts)
        .where(eq(accounts.userId, userId));
      expect(account?.registrationRecord).toBe(original);
      expect(await wrapperIds(rootId)).toContain("opaque");

      const wrappedDek = JSON.stringify({
        alg: "A256GCM",
        iv: "new",
        ciphertext: "wrapper",
      });
      const rotated = await post(
        "/password/opaque/registration/complete",
        {
          registrationRecord: nextRecord,
          vaultWrapper: {
            secretId: rootId,
            wrappedDek,
            proof: await fixtureProof(
              {
                secretId: rootId,
                credentialId: "opaque",
                kekSource: "opaque",
                wrappedDek,
                replacementRegistrationDigest: crypto
                  .createHash("sha256")
                  .update(nextRecord)
                  .digest("hex"),
              },
              0,
              credentialVersion
            ),
          },
        },
        session.cookie
      );
      expect(rotated.status).toBe(200);
      expect(
        await db
          .select()
          .from(sessions)
          .where(eq(sessions.id, other.sessionId))
          .get()
      ).toBeUndefined();
      expect(
        await db
          .select()
          .from(verifications)
          .where(eq(verifications.value, userId))
          .all()
      ).toEqual([]);

      const [updated] = await db
        .select()
        .from(accounts)
        .where(eq(accounts.userId, userId));
      expect(updated?.registrationRecord).toBe(nextRecord);
      expect(updated?.registrationVersion).not.toBe(credentialVersion);
      const wrapper = await db
        .select()
        .from(secretWrappers)
        .where(
          and(
            eq(secretWrappers.secretId, rootId),
            eq(secretWrappers.credentialId, "opaque")
          )
        )
        .get();
      expect(wrapper?.wrappedDek).toBe(wrappedDek);
      expect(wrapper?.credentialVersion).toBe(updated?.registrationVersion);
    });

    it("allows recovery key and vault changes", async () => {
      const rootId = await createVault(userId);
      await connectFixturePasskey(userId, rootId);
      const caller = secrets(userId, session);

      await caller.addWrapper(await fixtureRecoveryWrapper(rootId));
      await caller.removeCredential(
        await fixtureRemoval(rootId, "recovery_key", 1)
      );
      const abandoned = await uploadNewRoot(userId);
      await resetCurrentVault(caller);
      await expect(secretBlobExists(abandoned.blobRef)).resolves.toBe(false);

      expect(await vaultRootId(userId)).toBeUndefined();
    });

    it("allows a passkey to be removed and the password unlinked", async () => {
      const ids = await addAccounts(userId, ["eip712", "opaque"]);
      const other = await new TestAuthenticator().register(userId);

      const unlinked = await post(
        "/unlink-account",
        { accountId: ids.opaque },
        session.cookie
      );
      expect(unlinked.status).toBe(200);
      const removed = await post(
        "/passkey/delete-passkey",
        { id: other.passkeyId },
        session.cookie
      );
      expect(removed.status).toBe(200);

      expect(await providerIds(userId)).toEqual(["eip712"]);
      expect(await passkeyCount(userId)).toBe(1);
    });

    it("keeps the last passkey, which only an account recovery removes", async () => {
      expect(
        await refusal(
          await post(
            "/passkey/delete-passkey",
            { id: authenticator.passkeyId },
            session.cookie
          )
        )
      ).toEqual(LAST_PASSKEY_REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
    });

    it("allows a social sign-in account to be linked and unlinked", async () => {
      const linked = await linkGithub(session.cookie);
      expect(linked.status).toBe(200);
      expect(((await linked.json()) as { url: string }).url).toMatch(
        GITHUB_AUTHORIZE
      );

      const ids = await addAccounts(userId, ["github", "opaque"]);
      const unlinked = await post(
        "/unlink-account",
        { accountId: ids.github },
        session.cookie
      );
      expect(unlinked.status).toBe(200);
      expect(await providerIds(userId)).toEqual(["opaque"]);
    });

    it("refuses direct deletion of a vault-connected passkey", async () => {
      const connected = new TestAuthenticator();
      await connected.register(userId);
      const rootId = await createVault(userId);
      await db
        .update(secretWrappers)
        .set({ credentialId: connected.credentialId })
        .where(
          and(
            eq(secretWrappers.secretId, rootId),
            eq(secretWrappers.kekSource, "prf")
          )
        )
        .run();
      const response = await post(
        "/passkey/delete-passkey",
        { id: connected.passkeyId },
        session.cookie
      );
      expect(response.status).toBe(409);
      expect(await passkeyCount(userId)).toBe(2);
      expect(await wrapperIds(rootId)).toContain(connected.credentialId);
    });

    it("keeps the only passkey opening the vault when it refuses to remove it", async () => {
      const rootId = await createVault(userId);
      await db
        .update(secretWrappers)
        .set({ credentialId: authenticator.credentialId })
        .where(eq(secretWrappers.credentialId, "passkey-credential"))
        .run();

      await expect(
        secrets(userId, session).removeCredential({
          credentialId: authenticator.credentialId,
        })
      ).rejects.toMatchObject({
        code: "BAD_REQUEST",
        message: "Add another passkey before you remove this one.",
      });
      expect(
        await refusal(
          await post(
            "/passkey/delete-passkey",
            { id: authenticator.passkeyId },
            session.cookie
          )
        )
      ).toEqual(LAST_PASSKEY_REFUSED);
      expect(await wrapperIds(rootId)).toEqual(
        [authenticator.credentialId, "recovery_key"].sort()
      );

      await new TestAuthenticator().register(userId);
      await secrets(userId, session).removeCredential(
        await fixtureRemoval(rootId, authenticator.credentialId)
      );
      expect(await wrapperIds(rootId)).toEqual(["recovery_key"]);
    });

    it("rejects detaching the recovery key when only a missing passkey remains", async () => {
      const rootId = await createVault(userId);
      await expect(
        secrets(userId, session).removeCredential(
          await fixtureRemoval(rootId, "recovery_key")
        )
      ).rejects.toMatchObject({ code: "BAD_REQUEST" });
      expect(await wrapperIds(rootId)).toContain("recovery_key");
    });

    it("keeps an unlocking wrapper after concurrent detachments", async () => {
      const rootId = await createVault(userId);
      const other = new TestAuthenticator();
      await other.register(userId);
      await db
        .update(secretWrappers)
        .set({ credentialId: other.credentialId })
        .where(
          and(
            eq(secretWrappers.secretId, rootId),
            eq(secretWrappers.kekSource, "prf")
          )
        )
        .run();
      const caller = secrets(userId, session);
      const results = await Promise.allSettled([
        caller.removeCredential(
          await fixtureRemoval(rootId, other.credentialId)
        ),
        caller.removeCredential(await fixtureRemoval(rootId, "recovery_key")),
      ]);
      expect(
        results.filter((result) => result.status === "fulfilled")
      ).toHaveLength(1);
      expect(await wrapperIds(rootId)).toHaveLength(1);
    });

    it("allows a passkey to be detached from the vault", async () => {
      const rootId = await createVault(userId);
      const connected = await new TestAuthenticator().register(userId);
      await db
        .update(secretWrappers)
        .set({ credentialId: connected.credentialId })
        .where(
          and(
            eq(secretWrappers.secretId, rootId),
            eq(secretWrappers.kekSource, "prf")
          )
        )
        .run();
      await secrets(userId, session).removeCredential(
        await fixtureRemoval(rootId, connected.credentialId)
      );
      expect(await wrapperIds(rootId)).toEqual(["recovery_key"]);
    });

    it("allows the account to be deleted", async () => {
      await createVault(userId);
      const pending = await uploadNewRoot(userId);

      await expect(
        account(userId, session).deleteAccount({ confirmEmail: email })
      ).resolves.toEqual({ success: true });
      expect(await userExists(userId)).toBe(false);
      expect(await vaultRootId(userId)).toBeUndefined();
      const reservation = await db
        .select()
        .from(pendingSecretUploads)
        .where(eq(pendingSecretUploads.secretId, pending.secretId))
        .get();
      expect(reservation).toBeUndefined();
      await expect(secretBlobExists(pending.blobRef)).resolves.toBe(false);
    });

    it("does not lend the sign-in to an OAuth access token", async () => {
      const rootId = await createVault(userId);

      await expect(
        secrets(userId, session, "access_token").addWrapper({
          secretId: rootId,
          ...RECOVERY_KEY_WRAPPER,
        })
      ).rejects.toMatchObject({ code: "FORBIDDEN" });
    });
  });

  it("never rewrites the vault root under its own id", async () => {
    const rootId = await createVault(userId);
    const rewrite = {
      ...newRoot(),
      secretId: rootId,
      blobRef: computeSecretBlobRef(rootId),
      blobHash: "c".repeat(64),
    };

    for (const session of [
      await sessionSignedInWith(userId, "opaque"),
      await passkeySignIn(authenticator, true),
    ]) {
      await expect(
        secrets(userId, session).storeSecret(rewrite)
      ).rejects.toMatchObject({ code: "CONFLICT" });
    }

    const root = await db
      .select({ blobHash: encryptedSecrets.blobHash })
      .from(encryptedSecrets)
      .where(eq(encryptedSecrets.id, rootId))
      .get();
    expect(root?.blobHash).toBe(BLOB_HASH);
    const wrappers = await db
      .select({ credentialId: secretWrappers.credentialId })
      .from(secretWrappers)
      .where(eq(secretWrappers.secretId, rootId))
      .all();
    expect(wrappers.map((wrapper) => wrapper.credentialId).sort()).toEqual([
      "passkey-credential",
      "recovery_key",
    ]);
    expect(mockSendEmail).not.toHaveBeenCalled();
  });

  it("refuses a passkey sign-in that did not verify the user", async () => {
    const session = await passkeySignIn(authenticator, false);

    expect(
      await refusal(
        await post(
          "/change-email",
          { newEmail: "new@example.com" },
          session.cookie
        )
      )
    ).toEqual(REFUSED);
  });

  it("refuses a user-verified passkey sign-in older than 5 minutes", async () => {
    const session = await sessionSignedInWith(userId, "passkey", {
      amr: ["pop", "user", "mfa"],
      createdAt: new Date(Date.now() - SIX_MINUTES_MS),
    });

    expect(
      await refusal(
        await post(
          "/change-email",
          { newEmail: "new@example.com" },
          session.cookie
        )
      )
    ).toEqual(REFUSED);
  });

  it("allows a magic-link sign-in to an account with nothing else", async () => {
    const session = await magicLinkSignIn(email);

    const response = await post(
      "/change-email",
      { newEmail: "new@example.com" },
      session.cookie
    );

    expect(response.status).toBe(200);
  });

  it("lets a magic-link sign-in remove a lost passkey, but not the last one", async () => {
    const replacement = await new TestAuthenticator().register(userId);
    const session = await magicLinkSignIn(email);

    const response = await post(
      "/passkey/delete-passkey",
      { id: authenticator.passkeyId },
      session.cookie
    );
    expect(response.status).toBe(200);
    expect(
      await refusal(
        await post(
          "/passkey/delete-passkey",
          { id: replacement.passkeyId },
          session.cookie
        )
      )
    ).toEqual(LAST_PASSKEY_REFUSED);
    expect(await passkeyCount(userId)).toBe(1);
  });

  it("refuses a magic-link sign-in alone once the account has a password", async () => {
    await addAccounts(userId, ["opaque"]);
    const session = await magicLinkSignIn(email);

    expect(
      await refusal(
        await post(
          "/change-email",
          { newEmail: "new@example.com" },
          session.cookie
        )
      )
    ).toEqual(REFUSED);
  });

  it("refuses a magic-link sign-in that verified the address itself", async () => {
    await db
      .update(users)
      .set({ emailVerified: false })
      .where(eq(users.id, userId))
      .run();
    const session = await magicLinkSignIn(email);
    const rootId = await createVault(userId);

    await expect(
      secrets(userId, session).addWrapper({
        secretId: rootId,
        ...RECOVERY_KEY_WRAPPER,
      })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  describe("an email-change link", () => {
    async function changeLink() {
      const token = await createEmailVerificationToken(
        env.BETTER_AUTH_SECRET,
        email,
        "new@example.com",
        undefined,
        { requestType: "change-email-verification", userId }
      );
      return `${AUTH}/verify-email?token=${token}`;
    }

    it("no longer changes the address when it predates the passkey", async () => {
      const link = await changeLink();
      await db
        .update(passkeys)
        .set({ createdAt: new Date(Date.now() + 120_000) })
        .where(eq(passkeys.userId, userId))
        .run();

      const redirected = await auth.handler(
        new Request(`${link}&callbackURL=%2Fdashboard%2Fsettings`, {
          redirect: "manual",
        })
      );
      expect(redirected.status).toBe(302);
      const location = new URL(redirected.headers.get("location") ?? "");
      expect(location.pathname).toBe("/dashboard/settings");
      expect(location.searchParams.get("error")).toBe(REVERIFICATION_REQUIRED);

      expect(await refusal(await auth.handler(new Request(link)))).toEqual(
        REFUSED
      );
      expect(await userEmail(userId)).toBe(email);
    });

    it("changes the address when the passkey account asked for it", async () => {
      const response = await auth.handler(new Request(await changeLink()));

      expect(response.status).toBe(200);
      expect(await userEmail(userId)).toBe("new@example.com");
    });
  });

  it("sends no verification link to a session-less request", async () => {
    await db
      .update(users)
      .set({ emailVerified: false })
      .where(eq(users.id, userId))
      .run();

    const response = await post("/send-verification-email", { email });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: true });
    expect(mockSendEmail).not.toHaveBeenCalled();
  });
});

describe("recovery factor changes on an account without a passkey", () => {
  beforeEach(async () => {
    await resetDatabase();
    mockSendEmail.mockResolvedValue("sent");
  });

  it("keeps today's rules for a password session", async () => {
    const userId = await createTestUser({
      email: "owner@example.com",
      emailVerified: true,
    });
    const session = await sessionSignedInWith(userId, "opaque");
    const rootId = await createVault(userId);

    const response = await post(
      "/change-email",
      { newEmail: "new@example.com" },
      session.cookie
    );
    expect(response.status).toBe(200);
    await secrets(userId, session).addWrapper(
      await fixtureRecoveryWrapper(rootId)
    );
    expect((await linkGithub(session.cookie)).status).toBe(200);
  });

  it("rejects an OAuth token on every vault mutation", async () => {
    const userId = await createTestUser();
    const session = await sessionSignedInWith(userId, "opaque");
    const clientId = "vault-resource-client";
    const { oauthClients } = await import("@/lib/db/schema/oauth-provider");
    await db
      .insert(oauthClients)
      .values({ clientId, redirectUris: "[]" })
      .run();
    const token = await mintOpaqueAccessToken({
      clientId,
      expiresAt: new Date(Date.now() + 60_000),
      referenceId: crypto.randomUUID(),
      scopes: ["openid"],
      sessionId: session.sessionId,
      userId,
    });
    const ctx = await createTrpcContext({
      req: new Request(`${APP}/api/trpc`, {
        headers: { authorization: `Bearer ${token}` },
      }),
    });
    expect(ctx.session?.user.id).toBe(userId);
    expect(ctx.authenticatedWith).toBe("access_token");
    const caller = secretsRouter.createCaller(ctx);
    const input = await uploadNewRoot(userId);
    await expect(caller.storeSecret(input)).rejects.toMatchObject({
      code: "FORBIDDEN",
    });

    const rootId = await createVault(userId);
    await expect(
      caller.addWrapper(await fixtureRecoveryWrapper(rootId))
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      caller.removeCredential(await fixtureRemoval(rootId, "recovery_key"))
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      caller.resetVault({ rootId, expectedVersion: 0 })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(await vaultRootId(userId)).toBe(rootId);
  });

  it("checks recovery authorization before creating the first vault root", async () => {
    const userId = await createTestUser();
    const authenticator = await new TestAuthenticator().register(userId);
    const unconfirmed = await sessionSignedInWith(userId, "opaque");
    const input = {
      ...(await uploadNewRoot(userId)),
      credentialId: authenticator.credentialId,
    };
    const write = {
      ...input,
      vaultSigningPublicKey: await vaultSigningPublicKey(
        await deriveVaultSigningSeed(FIXTURE_DEK, input.secretId)
      ),
      proof: await fixtureProof({ ...input, userId }),
    };
    await expect(
      secrets(userId, unconfirmed).storeSecret(write)
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(await vaultRootId(userId)).toBeUndefined();

    const confirmed = await passkeySignIn(authenticator, true);
    await expect(
      secrets(userId, confirmed).storeSecret(write)
    ).resolves.toMatchObject({
      secret: { id: input.secretId },
    });
  });

  it.each([false, true])(
    "rejects a pending OPAQUE login after password rotation (same record: %s)",
    async (sameRecord) => {
      const email = "rotate@example.com";
      const userId = await createTestUser({ email, emailVerified: true });
      const retained = await sessionSignedInWith(userId, "opaque");
      expect((await setPassword(retained.cookie)).status).toBe(200);
      const startLogin = async () => {
        const start = opaqueClient.startLogin({ password: PASSWORD });
        const response = await post("/sign-in/opaque/challenge", {
          identifier: email,
          loginRequest: start.startLoginRequest,
        });
        expect(response.status).toBe(200);
        const { challenge, state } = (await response.json()) as {
          challenge: string;
          state: string;
        };
        const login = opaqueClient.finishLogin({
          clientLoginState: start.clientLoginState,
          loginResponse: challenge,
          password: PASSWORD,
        });
        if (!login) {
          throw new Error("The fixture password did not authenticate.");
        }
        return {
          encryptedServerState: state,
          loginResult: login.finishLoginRequest,
        };
      };

      const stale = await startLogin();
      if (sameRecord) {
        const account = await db
          .select()
          .from(accounts)
          .where(eq(accounts.userId, userId))
          .get();
        expect(
          (
            await post(
              "/password/opaque/registration/complete",
              {
                registrationRecord: account?.registrationRecord,
              },
              retained.cookie
            )
          ).status
        ).toBe(200);
      } else {
        expect((await setPassword(retained.cookie)).status).toBe(200);
      }
      const refused = await post("/sign-in/opaque/complete", stale);
      expect(refused.status).toBe(401);
      expect(
        (await post("/sign-in/opaque/complete", await startLogin())).status
      ).toBe(200);
    }
  );

  it("leaves a completed account intact when incomplete signup cleanup runs", async () => {
    const { deleteIncompleteSignup } = await import("@/lib/db/queries/auth");
    const userId = await createTestUser({ emailVerified: false });
    await db
      .update(users)
      .set({ isAnonymous: false })
      .where(eq(users.id, userId))
      .run();
    await deleteIncompleteSignup(userId, runAuthWriteTransaction);
    expect(await userExists(userId)).toBe(true);
  });

  it.each([{ email: "changed@example.com" }, { emailVerified: false }])(
    "refuses an administrative email edit %o",
    async (data) => {
      const email = "owner@example.com";
      const userId = await createTestUser({ email, emailVerified: true });
      await new TestAuthenticator().register(userId);
      const adminId = await createTestUser();
      await db
        .update(users)
        .set({ role: "admin" })
        .where(eq(users.id, adminId))
        .run();
      const admin = await sessionSignedInWith(adminId, "opaque");
      expect(
        (await post("/admin/update-user", { userId, data }, admin.cookie))
          .status
      ).toBe(403);
      await expect(
        db
          .select({ email: users.email, verified: users.emailVerified })
          .from(users)
          .where(eq(users.id, userId))
          .get()
      ).resolves.toEqual({ email, verified: true });
    }
  );

  it("erases an anonymous password vault when its browser signs in to another account", async () => {
    const anonymousId = await createTestUser();
    await db
      .update(users)
      .set({ isAnonymous: true })
      .where(eq(users.id, anonymousId))
      .run();
    const anonymous = await sessionSignedInWith(anonymousId, "opaque");
    expect((await setPassword(anonymous.cookie)).status).toBe(200);
    const rootId = await createVault(anonymousId);
    await addPasswordWrapper(anonymousId, rootId);

    const otherId = await createTestUser();
    const authenticator = await new TestAuthenticator().register(otherId);
    const signedIn = await passkeySignIn(authenticator, true, anonymous.cookie);

    expect(await userExists(anonymousId)).toBe(false);
    expect(await vaultRootId(anonymousId)).toBeUndefined();
    expect(await wrapperIds(rootId)).toEqual([]);
    expect(await providerIds(anonymousId)).toEqual([]);
    await expect(
      db.select().from(sessions).where(eq(sessions.userId, anonymousId)).all()
    ).resolves.toEqual([]);
    await expect(
      db
        .select({ userId: sessions.userId })
        .from(sessions)
        .where(eq(sessions.id, signedIn.sessionId))
        .get()
    ).resolves.toEqual({ userId: otherId });
  });

  it("offers a recovery wrapper for password reset only while its verifier is live", async () => {
    const userId = await createTestUser();
    const session = await sessionSignedInWith(userId, "opaque");
    expect((await setPassword(session.cookie)).status).toBe(200);
    const { rootId } = await createVaultWithVerifier(userId);
    await addPasswordWrapper(userId, rootId);
    const token = await passwordResetToken(userId);

    const inspect = async () => {
      const response = await post("/password-reset/opaque/vault", { token });
      expect(response.status).toBe(200);
      return response.json();
    };
    await expect(inspect()).resolves.toMatchObject({
      vault: { passwordConnected: true, recoveryWrappedDek: WRAPPED_DEK },
    });
    await db
      .update(secretWrappers)
      .set({ verifierHash: null })
      .where(
        and(
          eq(secretWrappers.secretId, rootId),
          eq(secretWrappers.credentialId, "recovery_key")
        )
      )
      .run();
    await expect(inspect()).resolves.toMatchObject({
      vault: { passwordConnected: true, recoveryWrappedDek: null },
    });
    expect(await wrapperIds(rootId)).toContain("recovery_key");
  });

  it("keeps the vault when Better Auth refuses a stale session's deletion", async () => {
    const userId = await createTestUser({
      email: "owner@example.com",
      emailVerified: true,
    });
    const session = await sessionSignedInWith(userId, "opaque", {
      createdAt: new Date(Date.now() - 2 * 24 * 60 * 60 * 1000),
    });
    const rootId = await createVault(userId);

    await expect(
      account(userId, session).deleteAccount({
        confirmEmail: "owner@example.com",
      })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    expect(await userExists(userId)).toBe(true);
    expect(await vaultRootId(userId)).toBe(rootId);
    expect(await wrapperIds(rootId)).toHaveLength(2);
  });

  it("removes vault uploads when an administrator deletes the owner", async () => {
    const userId = await createTestUser();
    const adminId = await createTestUser();
    await db.update(users).set({ role: "admin" }).where(eq(users.id, adminId));
    const admin = await sessionSignedInWith(adminId, "opaque");
    await addAccounts(userId, ["opaque"]);
    const rootId = await createVault(userId);
    await addPasswordWrapper(userId, rootId);
    await sessionSignedInWith(userId, "opaque");
    const pending = await uploadNewRoot(userId);

    const response = await post("/admin/remove-user", { userId }, admin.cookie);

    expect(response.status).toBe(200);
    expect(await userExists(userId)).toBe(false);
    await expect(db.select().from(pendingSecretUploads).all()).resolves.toEqual(
      []
    );
    await expect(secretBlobExists(pending.blobRef)).resolves.toBe(false);
  });

  it("erases magic-link recovery records together with the account", async () => {
    const email = "erased@example.com";
    const userId = await createTestUser({ email, emailVerified: true });
    await db.insert(usedIntentJtis).values({
      jti: "deleted-replay-record",
      userId,
      expiresAt: Date.now() + 60_000,
    });
    const session = await magicLinkSignIn(email);
    expect(await post("/delete-user", {}, session.cookie)).toMatchObject({
      status: 200,
    });
    expect(
      await db
        .select()
        .from(usedIntentJtis)
        .where(eq(usedIntentJtis.userId, userId))
    ).toEqual([]);
    const records = await db.select().from(verifications);
    expect(
      records.some(
        (record) =>
          record.value.includes(userId) || record.value.includes(email)
      )
    ).toBe(false);
  });

  it("keeps passwords set through a mailbox session from becoming independent factors", async () => {
    const email = "mailbox-password@example.com";
    const userId = await createTestUser({ email, emailVerified: true });
    const session = await magicLinkSignIn(email);
    expect((await setPassword(session.cookie)).status).toBe(200);
    expect(await passwordSetMethod(userId)).toBe("email_only_recovery");
    expect((await setPassword(session.cookie)).status).toBe(200);
    expect(await passwordSetMethod(userId)).toBe("email_only_recovery");
  });

  it("rejects first enrollment prepared against a retired password record", async () => {
    const userId = await createTestUser();
    const session = await sessionSignedInWith(userId, "opaque");
    const { opaque } = await addAccounts(userId, ["opaque"]);
    await db
      .update(accounts)
      .set({
        registrationRecord: "new-record",
        registrationVersion: crypto.randomUUID(),
      })
      .where(eq(accounts.id, opaque ?? ""))
      .run();
    const { prfSalt: _prf, ...upload } = await uploadNewRoot(userId);
    const input = {
      ...upload,
      kekSource: "opaque" as const,
      credentialId: "opaque",
    };
    await expect(
      secrets(userId, session).storeSecret({
        ...input,
        vaultSigningPublicKey: await vaultSigningPublicKey(
          await deriveVaultSigningSeed(FIXTURE_DEK, input.secretId)
        ),
        proof: await fixtureProof(
          { ...input, userId },
          0,
          "retired-registration-version"
        ),
      })
    ).rejects.toMatchObject({ code: "CONFLICT" });
    expect(await vaultRootId(userId)).toBeUndefined();
  });

  it("keeps all account rows if a self-deletion cannot erase identity data", async () => {
    const userId = await createTestUser({ emailVerified: true });
    const session = await sessionSignedInWith(userId, "opaque");
    await addAccounts(userId, ["opaque"]);
    const rootId = await createVault(userId);
    const identity = await import("@/lib/db/queries/identity");
    vi.spyOn(identity, "deleteIdentityData").mockRejectedValueOnce(
      new Error("synthetic erase failure")
    );

    const response = await post("/delete-user", {}, session.cookie);
    expect(response.status).toBe(500);
    expect(await userExists(userId)).toBe(true);
    expect(await vaultRootId(userId)).toBe(rootId);
    expect(await providerIds(userId)).toEqual(["opaque"]);
    expect(
      await db.select().from(sessions).where(eq(sessions.userId, userId))
    ).toHaveLength(1);
  });

  it("still sends a verification link to a session-less request", async () => {
    await createTestUser({ email: "plain@example.com", emailVerified: false });

    const response = await post("/send-verification-email", {
      email: "plain@example.com",
    });

    expect(response.status).toBe(200);
    expect(mockSendEmail).toHaveBeenCalledOnce();
  });

  it("lets sign-up set a password on an anonymous passkey account", async () => {
    const userId = await createTestUser();
    await db
      .update(users)
      .set({ isAnonymous: true })
      .where(eq(users.id, userId))
      .run();
    await new TestAuthenticator().register(userId);
    const session = await sessionSignedInWith(userId, "opaque");

    const response = await post(
      "/password/opaque/registration/challenge",
      { registrationRequest: await registrationRequest() },
      session.cookie
    );

    expect(response.status).toBe(200);
  });
});

const PASSWORD = "correct horse battery";

/** Sets the password from a session, or by email reset with `token`. */
async function setPassword(cookie: string | undefined, token?: string) {
  await opaqueReady;
  const { clientRegistrationState, registrationRequest } =
    opaqueClient.startRegistration({ password: PASSWORD });
  const [challengePath, completePath] = token
    ? ["/password-reset/opaque/challenge", "/password-reset/opaque/complete"]
    : [
        "/password/opaque/registration/challenge",
        "/password/opaque/registration/complete",
      ];
  const challenge = (await (
    await post(challengePath, { token, registrationRequest }, cookie)
  ).json()) as { challenge: string };
  const { registrationRecord } = opaqueClient.finishRegistration({
    clientRegistrationState,
    registrationResponse: challenge.challenge,
    password: PASSWORD,
  });
  return post(completePath, { token, registrationRecord }, cookie);
}

/** A password reset link for the user, as `/password-reset/opaque/request` stores it. */
async function passwordResetToken(userId: string): Promise<string> {
  const token = crypto.randomUUID();
  await db
    .insert(verifications)
    .values({
      id: crypto.randomUUID(),
      identifier: `opaque-reset:${token}`,
      value: userId,
      expiresAt: new Date(Date.now() + 300_000),
      createdAt: new Date(),
      updatedAt: new Date(),
    })
    .run();
  return token;
}

it("does not replace a password vault wrapper from email authority alone", async () => {
  await resetDatabase();
  const userId = await createTestUser();
  const { opaque } = await addAccounts(userId, ["opaque"]);
  const registrationVersion = crypto.randomUUID();
  await db
    .update(accounts)
    .set({ registrationRecord: "old-record", registrationVersion })
    .where(eq(accounts.id, opaque ?? ""))
    .run();
  const rootId = await createVault(userId);
  await db
    .delete(secretWrappers)
    .where(eq(secretWrappers.secretId, rootId))
    .run();
  await addPasswordWrapper(userId, rootId);

  const token = await passwordResetToken(userId);
  const anotherToken = await passwordResetToken(userId);
  const { clientRegistrationState, registrationRequest } =
    opaqueClient.startRegistration({ password: PASSWORD });
  const challenge = await post("/password-reset/opaque/challenge", {
    token,
    registrationRequest,
  });
  const { challenge: registrationResponse } = (await challenge.json()) as {
    challenge: string;
  };
  const { registrationRecord } = opaqueClient.finishRegistration({
    password: PASSWORD,
    clientRegistrationState,
    registrationResponse,
  });
  const replacement = JSON.stringify({
    alg: "A256GCM",
    iv: "bad",
    ciphertext: "wrong-key",
  });
  const proof = await fixtureProof(
    {
      secretId: rootId,
      credentialId: "opaque",
      kekSource: "opaque",
      wrappedDek: replacement,
      replacementRegistrationDigest: crypto
        .createHash("sha256")
        .update(registrationRecord)
        .digest("hex"),
    },
    0,
    registrationVersion
  );
  await expect(
    post("/password-reset/opaque/complete", {
      token,
      registrationRecord,
      vaultWrapper: { secretId: rootId, wrappedDek: replacement, proof },
    })
  ).resolves.toMatchObject({ status: 403 });
  const wrapper = await db
    .select()
    .from(secretWrappers)
    .where(eq(secretWrappers.secretId, rootId))
    .get();
  expect(wrapper?.wrappedDek).toBe(WRAPPED_DEK);
  expect(
    (
      await post("/password-reset/opaque/complete", {
        token,
        registrationRecord,
      })
    ).status
  ).toBe(200);
  expect(await passwordSetMethod(userId)).toBe("password_reset");
  expect(
    await db
      .select()
      .from(verifications)
      .where(eq(verifications.identifier, `opaque-reset:${anotherToken}`))
      .get()
  ).toBeUndefined();
  const session = await sessionSignedInWith(userId, "opaque");
  await expect(secrets(userId, session).access()).resolves.toMatchObject({
    password: { connected: false },
    unlockingCount: 0,
  });
});

describe("recovery factor notices", () => {
  const email = "owner@example.com";
  let userId: string;
  let session: TestSession;

  function notices() {
    return mockSendEmail.mock.calls.map(([message]) => ({
      to: (message as { to: string[] }).to,
      text: (message as { text: string }).text.split("\n")[0],
    }));
  }

  beforeEach(async () => {
    await resetDatabase();
    mockSendEmail.mockResolvedValue("sent");
    mockSendWebPush.mockResolvedValue(undefined);
    userId = await createTestUser({ email, emailVerified: true });
    session = await passkeySignIn(
      await new TestAuthenticator().register(userId),
      true
    );
  });

  it("sends one notice for each recovery key and vault change", async () => {
    const rootId = await createVault(userId);
    await connectFixturePasskey(userId, rootId);
    const caller = secrets(userId, session);

    await caller.removeCredential(await fixtureRemoval(rootId, "recovery_key"));
    await caller.addWrapper(await fixtureRecoveryWrapper(rootId, 1));
    const replacement = await fixtureRecoveryWrapper(rootId, 2, "e".repeat(64));
    await caller.addWrapper(replacement);
    await expect(caller.addWrapper(replacement)).rejects.toMatchObject({
      code: "CONFLICT",
    });
    await resetCurrentVault(caller);

    expect(notices()).toEqual([
      {
        to: [email],
        text: "The recovery key was removed from your Zentity account.",
      },
      {
        to: [email],
        text: "A recovery key was added to your Zentity account.",
      },
      {
        to: [email],
        text: "The recovery key of your Zentity account was replaced. The old one no longer works.",
      },
      {
        to: [email],
        text: "The encryption keys of your Zentity account were reset.",
      },
    ]);
    expect(mockSendWebPush).toHaveBeenCalledTimes(4);
    expect(mockSendWebPush.mock.calls[0]?.[1]).toMatchObject({
      data: { kind: "account_notice", url: "/dashboard/settings" },
    });
  });

  it("sends nothing for a refused change", async () => {
    const rootId = await createVault(userId);
    const passwordSession = await sessionSignedInWith(userId, "opaque");

    await expect(
      secrets(userId, passwordSession).addWrapper({
        secretId: rootId,
        ...RECOVERY_KEY_WRAPPER,
      })
    ).rejects.toMatchObject({ code: "FORBIDDEN" });

    expect(mockSendEmail).not.toHaveBeenCalled();
    expect(mockSendWebPush).not.toHaveBeenCalled();
  });

  it("emails an unverified address but never a wallet placeholder", async () => {
    const rootId = await createVault(userId);
    await connectFixturePasskey(userId, rootId);
    await db
      .update(users)
      .set({ emailVerified: false })
      .where(eq(users.id, userId))
      .run();

    await secrets(userId, session).removeCredential(
      await fixtureRemoval(rootId, "recovery_key")
    );
    expect(notices()).toHaveLength(1);

    await db
      .update(users)
      .set({ email: "1234abcd@wallet.zentity.app" })
      .where(eq(users.id, userId))
      .run();
    await secrets(userId, session).addWrapper(
      await fixtureRecoveryWrapper(rootId, 1)
    );

    expect(notices()).toHaveLength(1);
    expect(mockSendWebPush).toHaveBeenCalledTimes(2);
  });

  it("tells the user a passkey, the password, a wallet, and a social sign-in account were removed", async () => {
    const ids = await addAccounts(userId, [
      "eip712",
      "github",
      "google",
      "opaque",
    ]);
    const { passkeyId } = await new TestAuthenticator().register(userId);

    for (const [path, body] of [
      ["/unlink-account", { accountId: ids.google }],
      ["/passkey/delete-passkey", { id: passkeyId }],
      ["/unlink-account", { accountId: ids.opaque }],
      ["/unlink-account", { accountId: ids.eip712 }],
    ] as const) {
      expect((await post(path, body, session.cookie)).status).toBe(200);
    }

    expect(notices()).toEqual([
      {
        to: [email],
        text: "A Google account was unlinked from your Zentity account.",
      },
      { to: [email], text: "A passkey was removed from your Zentity account." },
      {
        to: [email],
        text: "The password was removed from your Zentity account.",
      },
      { to: [email], text: "A wallet was removed from your Zentity account." },
    ]);
    expect(mockSendWebPush).toHaveBeenCalledTimes(4);
  });

  it("tells the user a social sign-in account was linked", async () => {
    // The OAuth callback and `/link-social` link through the adapter.
    const { internalAdapter } = await auth.$context;
    await internalAdapter.linkAccount({
      providerId: "github",
      accountId: "github-user",
      userId,
    });
    await internalAdapter.createAccount({
      providerId: "opaque",
      accountId: userId,
      userId,
    });

    expect(notices()).toEqual([
      {
        to: [email],
        text: "A GitHub account was linked to your Zentity account and can now sign in to it.",
      },
    ]);
    expect(mockSendWebPush).toHaveBeenCalledOnce();
  });

  it("sends nothing when the passkey to remove belongs to someone else", async () => {
    const otherUser = await createTestUser();
    const { passkeyId } = await new TestAuthenticator().register(otherUser);

    const response = await post(
      "/passkey/delete-passkey",
      { id: passkeyId },
      session.cookie
    );

    expect(response.status).toBe(401);
    expect(await passkeyCount(otherUser)).toBe(1);
    expect(mockSendEmail).not.toHaveBeenCalled();
  });

  it("tells the user a password was added, then changed", async () => {
    expect((await setPassword(session.cookie)).status).toBe(200);
    expect((await setPassword(session.cookie)).status).toBe(200);

    expect(notices()).toEqual([
      { to: [email], text: "A password was added to your Zentity account." },
      {
        to: [email],
        text: "The password of your Zentity account was changed.",
      },
    ]);
  });

  it("tells the user their password was reset", async () => {
    await addAccounts(userId, ["opaque"]);
    const token = await passwordResetToken(userId);

    expect((await setPassword(undefined, token)).status).toBe(200);

    expect(notices()).toEqual([
      { to: [email], text: "The password of your Zentity account was reset." },
    ]);
  });

  it("tells the previous address that the email changed", async () => {
    const token = await createEmailVerificationToken(
      env.BETTER_AUTH_SECRET,
      email,
      "new@example.com",
      undefined,
      { requestType: "change-email-verification", userId }
    );

    const response = await auth.handler(
      new Request(`${AUTH}/verify-email?token=${token}`)
    );

    expect(response.status).toBe(200);
    expect(notices()).toEqual([
      {
        to: [email],
        text: "The email of your Zentity account was changed to n•••@example.com.",
      },
    ]);
  });

  it("sends nothing while sign-up sets the first password", async () => {
    await db
      .update(users)
      .set({ isAnonymous: true })
      .where(eq(users.id, userId))
      .run();

    expect((await setPassword(session.cookie)).status).toBe(200);

    expect(mockSendEmail).not.toHaveBeenCalled();
  });
});

const EIGHT_DAYS_MS = 8 * 24 * 60 * 60 * 1000;

/** Registers a new passkey through the plugin's two registration requests. */
async function registerPasskey(
  session: TestSession,
  options: {
    beforeVerify?: () => Promise<void>;
    vaultRootId?: string;
    invalidSignature?: boolean;
  } = {}
): Promise<{ authenticator: TestAuthenticator; response: Response }> {
  const authenticator = new TestAuthenticator({
    prf: Boolean(options.vaultRootId),
  });
  const registerOptions = await auth.handler(
    new Request(`${AUTH}/passkey/generate-register-options`, {
      headers: { cookie: session.cookie },
    })
  );
  if (registerOptions.status !== 200) {
    return { authenticator, response: registerOptions };
  }
  const { challenge } = (await registerOptions.json()) as {
    challenge: string;
  };
  const challengeCookie = (registerOptions.headers.getSetCookie?.() ?? [])
    .map((value) => value.split(";")[0])
    .join("; ");
  await options.beforeVerify?.();
  const prfSalt = Buffer.from(PRF_SALT, "base64");
  const owner = await db
    .select({ id: sessions.userId })
    .from(sessions)
    .where(eq(sessions.id, session.sessionId))
    .get();
  const prepared =
    options.vaultRootId && owner
      ? {
          secretId: options.vaultRootId,
          credentialId: authenticator.credentialId,
          kekSource: "prf",
          wrappedDek: await wrapDek({
            secretId: options.vaultRootId,
            credentialId: authenticator.credentialId,
            userId: owner.id,
            dek: FIXTURE_DEK,
            kek: await deriveKekFromPrf(
              authenticator.evaluatePrf(prfSalt),
              owner.id,
              undefined,
              prfSalt
            ),
          }),
          prfSalt: PRF_SALT,
        }
      : null;
  const proof = prepared ? await fixtureProof(prepared) : undefined;
  const vaultWrapper = proof
    ? {
        ...prepared,
        proof: options.invalidSignature
          ? { ...proof, signature: "0".repeat(128) }
          : proof,
      }
    : undefined;
  const response = await auth.handler(
    new Request(`${AUTH}/passkey/verify-registration`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: `${session.cookie}; ${challengeCookie}`,
        origin: APP,
      },
      body: JSON.stringify({
        response: { ...authenticator.attest({ challenge }), vaultWrapper },
        name: "New passkey",
      }),
    })
  );
  return { authenticator, response };
}

async function passwordSetMethod(userId: string) {
  const row = await db
    .select({ method: accounts.passwordSetMethod })
    .from(accounts)
    .where(and(eq(accounts.userId, userId), eq(accounts.providerId, "opaque")))
    .get();
  return row?.method;
}

async function enrollmentMethods(userId: string) {
  const rows = await db
    .select({ method: passkeys.enrollmentMethod })
    .from(passkeys)
    .where(eq(passkeys.userId, userId))
    .all();
  return rows.map((row) => row.method);
}

/** A password set long enough ago to count toward account recovery. */
async function addSettledPassword(userId: string): Promise<void> {
  const setAt = new Date(Date.now() - EIGHT_DAYS_MS);
  await db
    .insert(accounts)
    .values({
      id: crypto.randomUUID(),
      accountId: userId,
      providerId: "opaque",
      userId,
      createdAt: setAt,
      updatedAt: setAt,
    })
    .run();
}

type Wallet = ReturnType<typeof privateKeyToAccount>;

/** A wallet the user signed up with `linkedAt`, 8 days ago by default. */
async function linkWallet(
  userId: string,
  linkedAt = new Date(Date.now() - EIGHT_DAYS_MS)
): Promise<Wallet> {
  const wallet = privateKeyToAccount(generatePrivateKey());
  await db
    .insert(accounts)
    .values({
      id: crypto.randomUUID(),
      accountId: userId,
      providerId: "eip712",
      userId,
      createdAt: linkedAt,
      updatedAt: linkedAt,
    })
    .run();
  await db
    .insert(walletAddresses)
    .values({
      userId,
      address: wallet.address,
      chainId: 1,
      isPrimary: true,
      createdAt: linkedAt.toISOString(),
    })
    .run();
  return wallet;
}

/** Confirms the wallet inside the session through `/wallet/siwe/verify/*`. */
async function confirmWallet(session: TestSession, wallet: Wallet) {
  const challenge = await post(
    "/wallet/siwe/verify/challenge",
    { address: wallet.address, chainId: 1 },
    session.cookie
  );
  if (challenge.status !== 200) {
    return challenge;
  }
  const { message } = (await challenge.json()) as { message: string };
  return post(
    "/wallet/siwe/verify/complete",
    { message, signature: await wallet.signMessage({ message }) },
    session.cookie
  );
}

/** What `/password/opaque/verify/complete` records for this session. */
function verifyPasswordInSession(userId: string, session: TestSession) {
  return replaceSessionAuthenticationContext({
    userId,
    loginMethod: "opaque",
    sourceKind: "better_auth",
    sessionId: session.sessionId,
  });
}

/** A vault the passkey and a recovery key with a known verifier open. */
async function createVaultWithVerifier(
  userId: string
): Promise<{ rootId: string; verifier: string }> {
  const rootId = await createVault(userId);
  const verifier = crypto.randomBytes(32);
  await db
    .update(secretWrappers)
    .set({
      verifierHash: crypto.createHash("sha256").update(verifier).digest("hex"),
    })
    .where(eq(secretWrappers.credentialId, "recovery_key"))
    .run();
  return { rootId, verifier: verifier.toString("base64url") };
}

function proveRecoveryKey(session: TestSession, verifier: string) {
  return post("/recovery-key/verify", { verifier }, session.cookie);
}

async function recoveryKeyVerifierHash(userId: string) {
  const row = await db
    .select({ verifierHash: secretWrappers.verifierHash })
    .from(secretWrappers)
    .where(
      and(
        eq(secretWrappers.userId, userId),
        eq(secretWrappers.credentialId, "recovery_key")
      )
    )
    .get();
  return row?.verifierHash ?? null;
}

function noticeLines() {
  return mockSendEmail.mock.calls.map(
    ([message]) => (message as { text: string }).text.split("\n")[0]
  );
}

describe("adding a passkey", () => {
  const email = "owner@example.com";
  let userId: string;

  beforeEach(async () => {
    await resetDatabase();
    mockSendEmail.mockResolvedValue("sent");
    mockSendWebPush.mockResolvedValue(undefined);
    userId = await createTestUser({ email, emailVerified: true });
  });

  it("lets a fresh session add the first passkey, and tells the user", async () => {
    const session = await sessionSignedInWith(userId, "opaque");

    const { response } = await registerPasskey(session);

    expect(response.status).toBe(200);
    expect(await enrollmentMethods(userId)).toEqual(["first_passkey"]);
    expect(noticeLines()).toEqual([
      "A passkey was added to your Zentity account.",
    ]);
    expect(mockSendWebPush.mock.calls[0]?.[1]).toMatchObject({
      data: { url: "/recovery/passkey?intent=remove" },
    });
  });

  describe("to an account that holds a passkey", () => {
    let authenticator: TestAuthenticator;

    beforeEach(async () => {
      authenticator = await new TestAuthenticator().register(userId);
    });

    it("refuses a password session before the authenticator prompts", async () => {
      await addSettledPassword(userId);
      const session = await sessionSignedInWith(userId, "opaque");

      const { response } = await registerPasskey(session);

      expect(await refusal(response)).toEqual(REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("adds one after a user-verified passkey sign-in", async () => {
      const session = await passkeySignIn(authenticator, true);

      const { response } = await registerPasskey(session);

      expect(response.status).toBe(200);
      expect(await enrollmentMethods(userId)).toContain("passkey_reverified");
      expect(noticeLines()).toEqual([
        "A passkey was added to your Zentity account, confirmed with one of your passkeys.",
      ]);
    });

    it("refuses at verification once the sign-in is older than 5 minutes", async () => {
      const session = await passkeySignIn(authenticator, true);

      const { response } = await registerPasskey(session, {
        beforeVerify: async () => {
          await db
            .update(authenticationContexts)
            .set({ authenticatedAt: new Date(Date.now() - SIX_MINUTES_MS) })
            .where(
              eq(authenticationContexts.sourceSessionId, session.sessionId)
            )
            .run();
        },
      });

      expect(await refusal(response)).toEqual(REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("recovers with the password and the recovery key, once", async () => {
      await addSettledPassword(userId);
      const { verifier, rootId } = await createVaultWithVerifier(userId);
      const session = await sessionSignedInWith(userId, "opaque");

      const proved = await proveRecoveryKey(session, verifier);
      expect(proved.status).toBe(200);
      expect(await proved.json()).toMatchObject({ proof: "recovery_key" });
      const { authenticator: replacement, response } = await registerPasskey(
        session,
        {
          vaultRootId: rootId,
        }
      );

      expect(response.status).toBe(200);
      const wrapper = await db
        .select()
        .from(secretWrappers)
        .where(
          and(
            eq(secretWrappers.secretId, rootId),
            eq(secretWrappers.credentialId, replacement.credentialId)
          )
        )
        .get();
      expect(wrapper).toBeDefined();
      const salt = Buffer.from(PRF_SALT, "base64");
      await expect(
        unwrapDek({
          secretId: rootId,
          credentialId: replacement.credentialId,
          userId,
          kek: await deriveKekFromPrf(
            replacement.evaluatePrf(salt),
            userId,
            undefined,
            salt
          ),
          wrappedDek: wrapper?.wrappedDek ?? "",
        })
      ).resolves.toEqual(FIXTURE_DEK);
      expect(await enrollmentMethods(userId)).toContain("account_recovery");
      // The key confirmed one recovery, and opens the vault still.
      expect(await recoveryKeyVerifierHash(userId)).toBeNull();
      expect(await refusal((await registerPasskey(session)).response)).toEqual(
        REFUSED
      );
      expect(await refusal(await proveRecoveryKey(session, verifier))).toEqual({
        status: 400,
        code: "RECOVERY_KEY_NOT_SET",
      });
      expect(noticeLines()).toEqual([
        "Your recovery key was used to confirm a recovery of your Zentity account.",
        "A passkey was added to your Zentity account through account recovery.",
      ]);
    });

    it("prevents a credential deletion from crossing a committed wrapper attachment", async () => {
      const session = await passkeySignIn(authenticator, true);
      const rootId = await createVault(userId);
      const credential = await db
        .select()
        .from(passkeys)
        .where(eq(passkeys.id, authenticator.passkeyId))
        .get();
      const credentialId = credential?.credentialID ?? "";
      const input = {
        secretId: rootId,
        credentialId,
        wrappedDek: WRAPPED_DEK,
        prfSalt: PRF_SALT,
        kekSource: "prf" as const,
      };
      const seed = await deriveVaultSigningSeed(FIXTURE_DEK, rootId);
      await db
        .update(encryptedSecrets)
        .set({ vaultSigningPublicKey: await vaultSigningPublicKey(seed) })
        .where(eq(encryptedSecrets.id, rootId))
        .run();
      await secrets(userId, session).addWrapper({
        ...input,
        proof: await signWrapperChange(
          seed,
          { ...input, userId },
          {
            expectedVersion: 0,
            credentialVersion: credentialId,
          }
        ),
      });
      await expect(
        db
          .delete(passkeys)
          .where(eq(passkeys.id, authenticator.passkeyId))
          .run()
      ).rejects.toMatchObject({
        cause: { code: "SQLITE_CONSTRAINT" },
      });
    });

    it("keeps an OPAQUE account until its connected wrapper is removed with it", async () => {
      const session = await passkeySignIn(authenticator, true);
      const { opaque } = await addAccounts(userId, ["opaque"]);
      const registrationRecord = "opaque-wrapper-test-record";
      const version = crypto.randomUUID();
      await db
        .update(accounts)
        .set({ registrationRecord, registrationVersion: version })
        .where(eq(accounts.id, opaque ?? ""))
        .run();
      const rootId = await createVault(userId);
      const wrapper = {
        secretId: rootId,
        credentialId: "opaque",
        wrappedDek: WRAPPED_DEK,
        kekSource: "opaque" as const,
      };
      const caller = secrets(userId, session);
      await caller.addWrapper({
        ...wrapper,
        proof: await fixtureProof(wrapper, 0, version),
      });
      await expect(
        db
          .delete(accounts)
          .where(eq(accounts.id, opaque ?? ""))
          .run()
      ).rejects.toMatchObject({ cause: { code: "SQLITE_CONSTRAINT" } });

      const removal = {
        secretId: rootId,
        credentialId: "opaque",
        deleteCredential: true,
      };
      const prepared = {
        ...removal,
        proof: await fixtureProof(removal, 1, version),
      };
      await expect(caller.removeCredential(prepared)).rejects.toMatchObject({
        code: "BAD_REQUEST",
      });
      expect(await wrapperIds(rootId)).toContain("opaque");
      await addAccounts(userId, ["eip712"]);
      await caller.removeCredential(prepared);
      expect(await providerIds(userId)).not.toContain("opaque");
      expect(await wrapperIds(rootId)).not.toContain("opaque");
      expect(await wrapperIds(rootId)).toContain("recovery_key");
    });

    it("keeps the recovery verifier and old passkey when registration provides no PRF wrapper", async () => {
      await addSettledPassword(userId);
      const { verifier } = await createVaultWithVerifier(userId);
      const session = await sessionSignedInWith(userId, "opaque");
      expect((await proveRecoveryKey(session, verifier)).status).toBe(200);
      const before = await recoveryKeyVerifierHash(userId);

      const { response } = await registerPasskey(session);
      expect(response.status).toBe(400);
      expect(await passkeyCount(userId)).toBe(1);
      expect(await recoveryKeyVerifierHash(userId)).toBe(before);
    });

    it("rolls back replacement when the new PRF wrapper signature is rejected", async () => {
      await addSettledPassword(userId);
      const { verifier, rootId } = await createVaultWithVerifier(userId);
      const session = await sessionSignedInWith(userId, "opaque");
      expect((await proveRecoveryKey(session, verifier)).status).toBe(200);
      const before = await recoveryKeyVerifierHash(userId);
      const { response } = await registerPasskey(session, {
        vaultRootId: rootId,
        invalidSignature: true,
      });
      expect(response.status).toBe(409);
      expect(await passkeyCount(userId)).toBe(1);
      expect(await recoveryKeyVerifierHash(userId)).toBe(before);
    });

    it("does not spend a replacement verifier using an older recovery authorization", async () => {
      await addSettledPassword(userId);
      const { rootId, verifier } = await createVaultWithVerifier(userId);
      const session = await sessionSignedInWith(userId, "opaque");
      expect((await proveRecoveryKey(session, verifier)).status).toBe(200);
      const replacementHash = "ab".repeat(32);

      const { response } = await registerPasskey(session, {
        beforeVerify: async () => {
          await db
            .update(encryptedSecrets)
            .set({ wrapperVersion: 1 })
            .where(eq(encryptedSecrets.id, rootId))
            .run();
          // Rewrapping the same words still invalidates an older authorization.
        },
      });
      expect(response.status).toBe(403);
      await db
        .update(secretWrappers)
        .set({ verifierHash: replacementHash })
        .where(
          and(
            eq(secretWrappers.secretId, rootId),
            eq(secretWrappers.credentialId, "recovery_key")
          )
        )
        .run();
      expect(await passkeyCount(userId)).toBe(1);
      expect(await recoveryKeyVerifierHash(userId)).toBe(replacementHash);
    });

    it("spends the recovery key for every session that proved it", async () => {
      await addSettledPassword(userId);
      const { verifier, rootId } = await createVaultWithVerifier(userId);
      const first = await sessionSignedInWith(userId, "opaque");
      const second = await sessionSignedInWith(userId, "opaque");

      expect((await proveRecoveryKey(first, verifier)).status).toBe(200);
      expect((await proveRecoveryKey(second, verifier)).status).toBe(200);
      expect(
        (await registerPasskey(first, { vaultRootId: rootId })).response.status
      ).toBe(200);

      expect(await refusal((await registerPasskey(second)).response)).toEqual(
        REFUSED
      );
      expect(
        await refusal(
          await post(
            "/passkey/delete-passkey",
            { id: authenticator.passkeyId },
            second.cookie
          )
        )
      ).toEqual(REFUSED);
      expect(await passkeyCount(userId)).toBe(2);

      // The recovery that spent the key still retires the lost passkey.
      const retired = await post(
        "/passkey/delete-passkey",
        { id: authenticator.passkeyId },
        first.cookie
      );
      expect(retired.status).toBe(200);
      expect(await passkeyCount(userId)).toBe(1);
    });

    it("recovers with an email link and the password", async () => {
      await addSettledPassword(userId);
      const session = await magicLinkSignIn(email);

      expect(await refusal((await registerPasskey(session)).response)).toEqual(
        REFUSED
      );
      await verifyPasswordInSession(userId, session);
      const { response } = await registerPasskey(session);

      expect(response.status).toBe(200);
      expect(await enrollmentMethods(userId)).toContain("account_recovery");
    });

    it.each(["account recovery", "six-minute-old passkey confirmation"])(
      "lets the same session undo its connected replacement after %s",
      async (method) => {
        await addSettledPassword(userId);
        const session =
          method === "account recovery"
            ? await magicLinkSignIn(email)
            : await passkeySignIn(authenticator, true);
        if (method === "account recovery") {
          await verifyPasswordInSession(userId, session);
        }
        const { authenticator: replacement, response } =
          await registerPasskey(session);
        expect(response.status).toBe(200);
        const secretId = await createVault(userId);
        const caller = secrets(userId, session);
        const wrapper = {
          secretId,
          credentialId: replacement.credentialId,
          kekSource: "prf" as const,
          wrappedDek: WRAPPED_DEK,
          prfSalt: PRF_SALT,
        };
        await caller.addWrapper({
          ...wrapper,
          proof: await fixtureProof(wrapper),
        });
        if (method === "account recovery") {
          const denied = await registerPasskey(session);
          expect(await refusal(denied.response)).toEqual(REFUSED);
        } else {
          await db
            .update(authenticationContexts)
            .set({
              authenticatedAt: new Date(Date.now() - SIX_MINUTES_MS),
            })
            .where(
              eq(authenticationContexts.sourceSessionId, session.sessionId)
            )
            .run();
        }
        const removal = {
          secretId,
          credentialId: replacement.credentialId,
          deleteCredential: true,
        };
        await expect(
          caller.removeCredential({
            ...removal,
            proof: await fixtureProof(removal, 1),
          })
        ).resolves.toMatchObject({ success: true });
        expect(await passkeyCount(userId)).toBe(1);
        expect(await wrapperIds(secretId)).not.toContain(
          replacement.credentialId
        );
        if (method === "account recovery") {
          expect((await registerPasskey(session)).response.status).toBe(200);
          expect(await passkeyCount(userId)).toBe(2);
        }
      }
    );

    it("keeps one established passkey after two concurrent deletions", async () => {
      const second = await new TestAuthenticator().register(userId);
      const session = await passkeySignIn(authenticator, true);
      const { adapter } = await auth.$context;
      const remove = adapter.delete;
      const ready = Promise.withResolvers<void>();
      let attempts = 0;
      const intercepted = vi
        .spyOn(adapter, "delete")
        .mockImplementation(async (input) => {
          if (input.model === "passkey") {
            attempts += 1;
            if (attempts === 2) {
              ready.resolve();
            }
            await ready.promise;
          }
          await remove(input);
        });
      try {
        const responses = await Promise.all(
          [authenticator, second].map((item) =>
            post(
              "/passkey/delete-passkey",
              { id: item.passkeyId },
              session.cookie
            )
          )
        );
        expect(responses.map((response) => response.status).sort()).toEqual([
          200, 400,
        ]);
        expect(await passkeyCount(userId)).toBe(1);
      } finally {
        intercepted.mockRestore();
      }
    });

    it("commits just one of two concurrent passkey registrations per recovery", async () => {
      await addSettledPassword(userId);
      const session = await magicLinkSignIn(email);
      await verifyPasswordInSession(userId, session);
      const ready = Promise.withResolvers<void>();
      let attempts = 0;
      const beforeVerify = async () => {
        attempts += 1;
        if (attempts === 2) {
          ready.resolve();
        }
        await ready.promise;
      };
      const results = await Promise.all([
        registerPasskey(session, { beforeVerify }),
        registerPasskey(session, { beforeVerify }),
      ]);
      expect(results.map(({ response }) => response.status).sort()).toEqual([
        200, 403,
      ]);
      expect(await passkeyCount(userId)).toBe(2);
    });

    it("does not count a password the same mailbox just reset", async () => {
      await addAccounts(userId, ["opaque"]);
      const session = await magicLinkSignIn(email);
      await verifyPasswordInSession(userId, session);

      const { response } = await registerPasskey(session);

      expect(await refusal(response)).toEqual(REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
    });

    it("recovers with an email link and a wallet confirmed in the session", async () => {
      const wallet = await linkWallet(userId);
      const session = await magicLinkSignIn(email);

      expect(await refusal((await registerPasskey(session)).response)).toEqual(
        REFUSED
      );
      await expect(
        account(userId, session).recoveryOptions()
      ).resolves.toMatchObject({
        available: { wallet: true },
        proofs: ["magic_link"],
      });
      expect((await confirmWallet(session, wallet)).status).toBe(200);
      await expect(
        account(userId, session).recoveryOptions()
      ).resolves.toMatchObject({
        enrollment: "allowed",
        proofs: ["magic_link", "wallet"],
      });
      const { response } = await registerPasskey(session);

      expect(response.status).toBe(200);
      expect(await enrollmentMethods(userId)).toContain("account_recovery");
    });

    it("does not count a wallet linked in the last 7 days", async () => {
      const wallet = await linkWallet(userId, new Date());
      const session = await magicLinkSignIn(email);

      expect((await confirmWallet(session, wallet)).status).toBe(200);
      const { response } = await registerPasskey(session);

      expect(await refusal(response)).toEqual(REFUSED);
    });

    it("never lets an email reset add a password", async () => {
      const response = await setPassword(
        undefined,
        await passwordResetToken(userId)
      );

      expect(await refusal(response)).toEqual({
        status: 400,
        code: "PASSWORD_NOT_SET",
      });
      expect(await providerIds(userId)).toEqual([]);
      expect(mockSendEmail).not.toHaveBeenCalled();
    });

    it("never counts a password an email reset set, however old", async () => {
      await addSettledPassword(userId);
      expect(
        (await setPassword(undefined, await passwordResetToken(userId))).status
      ).toBe(200);
      expect(await passwordSetMethod(userId)).toBe("password_reset");
      await db
        .update(accounts)
        .set({ updatedAt: new Date(Date.now() - EIGHT_DAYS_MS) })
        .where(eq(accounts.providerId, "opaque"))
        .run();
      const session = await magicLinkSignIn(email);
      await verifyPasswordInSession(userId, session);

      await expect(
        account(userId, session).recoveryOptions()
      ).resolves.toMatchObject({
        available: { password: false },
        hasPassword: true,
        proofs: ["magic_link"],
      });
      const { response } = await registerPasskey(session);

      expect(await refusal(response)).toEqual(REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
    });

    it("keeps mailbox provenance after a passkey authorizes an email reset", async () => {
      const session = await passkeySignIn(authenticator, true);
      expect((await setPassword(session.cookie)).status).toBe(200);
      const rootId = await createVault(userId);
      await addPasswordWrapper(userId, rootId);
      const current = await db
        .select({ version: accounts.registrationVersion })
        .from(accounts)
        .where(
          and(eq(accounts.userId, userId), eq(accounts.providerId, "opaque"))
        )
        .get();
      const token = await passwordResetToken(userId);
      const start = opaqueClient.startRegistration({ password: PASSWORD });
      const challenge = await post(
        "/password-reset/opaque/challenge",
        {
          token,
          registrationRequest: start.registrationRequest,
        },
        session.cookie
      );
      expect(challenge.status).toBe(200);
      const { challenge: registrationResponse } = (await challenge.json()) as {
        challenge: string;
      };
      const { registrationRecord } = opaqueClient.finishRegistration({
        clientRegistrationState: start.clientRegistrationState,
        registrationResponse,
        password: PASSWORD,
      });
      const wrapper = {
        secretId: rootId,
        credentialId: "opaque",
        wrappedDek: WRAPPED_DEK,
        kekSource: "opaque",
        replacementRegistrationDigest: crypto
          .createHash("sha256")
          .update(registrationRecord)
          .digest("hex"),
      };
      const response = await post(
        "/password-reset/opaque/complete",
        {
          token,
          registrationRecord,
          vaultWrapper: {
            ...wrapper,
            proof: await fixtureProof(wrapper, 0, current?.version ?? ""),
          },
        },
        session.cookie
      );
      expect(response.status).toBe(200);
      expect(await passwordSetMethod(userId)).toBe("password_reset");
    });

    it("counts a password set with a passkey confirmation at once", async () => {
      const passkeySession = await passkeySignIn(authenticator, true);
      expect((await setPassword(passkeySession.cookie)).status).toBe(200);
      expect(await passwordSetMethod(userId)).toBe("passkey_reverified");
      const session = await magicLinkSignIn(email);
      await verifyPasswordInSession(userId, session);

      const { response } = await registerPasskey(session);

      expect(response.status).toBe(200);
      expect(await enrollmentMethods(userId)).toContain("account_recovery");
    });

    it("recovers an account that has only its email with an email link", async () => {
      const session = await magicLinkSignIn(email);

      const { response } = await registerPasskey(session);

      expect(response.status).toBe(200);
      expect(await enrollmentMethods(userId)).toContain("email_only_recovery");
      expect(await refusal((await registerPasskey(session)).response)).toEqual(
        REFUSED
      );
    });

    it("refuses an address that a password session tried to swap in", async () => {
      await db
        .update(users)
        .set({ emailVerified: false })
        .where(eq(users.id, userId))
        .run();
      const passwordSession = await sessionSignedInWith(userId, "opaque");

      expect(
        await refusal(
          await post(
            "/change-email",
            { newEmail: "attacker@example.com" },
            passwordSession.cookie
          )
        )
      ).toEqual(REFUSED);
      // A link that verifies the address proves nothing for a recovery.
      const session = await magicLinkSignIn(email);
      const { response } = await registerPasskey(session);

      expect(await refusal(response)).toEqual(REFUSED);
      expect(await passkeyCount(userId)).toBe(1);
    });
  });

  it("lets a session take back the passkey it just added, and no other session", async () => {
    const session = await sessionSignedInWith(userId, "opaque");
    const { response } = await registerPasskey(session);
    const { id } = (await response.json()) as { id: string };
    const otherSession = await sessionSignedInWith(userId, "opaque");

    expect(
      await refusal(
        await post("/passkey/delete-passkey", { id }, otherSession.cookie)
      )
    ).toEqual(LAST_PASSKEY_REFUSED);
    const removed = await post(
      "/passkey/delete-passkey",
      { id },
      session.cookie
    );

    expect(removed.status).toBe(200);
    expect(await passkeyCount(userId)).toBe(0);
  });
});

describe("the recovery key", () => {
  const email = "owner@example.com";
  let userId: string;
  let authenticator: TestAuthenticator;

  beforeEach(async () => {
    await resetDatabase();
    mockSendEmail.mockResolvedValue("sent");
    mockSendWebPush.mockResolvedValue(undefined);
    userId = await createTestUser({ email, emailVerified: true });
    authenticator = await new TestAuthenticator().register(userId);
  });

  it("needs a verifier, which the server keeps to itself", async () => {
    const rootId = await createVault(userId);
    const caller = secrets(userId, await passkeySignIn(authenticator, true));
    const { verifierHash, ...withoutVerifier } = RECOVERY_KEY_WRAPPER;

    await expect(
      caller.addWrapper({ secretId: rootId, ...withoutVerifier })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    await expect(
      caller.addWrapper({
        secretId: rootId,
        credentialId: "opaque",
        wrappedDek: WRAPPED_DEK,
        kekSource: "opaque",
        verifierHash,
      })
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    const { wrapper } = await caller.addWrapper(
      await fixtureRecoveryWrapper(rootId)
    );

    expect(wrapper).not.toHaveProperty("verifierHash");
    expect(await recoveryKeyVerifierHash(userId)).toBe(verifierHash);
    const bundle = await caller.getSecretBundle({ secretType: "fhe_keys" });
    for (const stored of bundle.wrappers) {
      expect(stored).not.toHaveProperty("verifierHash");
    }
  });

  it("checks the key without learning it", async () => {
    const session = await sessionSignedInWith(userId, "opaque");

    expect(
      await refusal(
        await proveRecoveryKey(
          session,
          crypto.randomBytes(32).toString("base64url")
        )
      )
    ).toEqual({ status: 400, code: "RECOVERY_KEY_NOT_SET" });
    const { verifier, rootId } = await createVaultWithVerifier(userId);
    for (const wrong of [
      crypto.randomBytes(32).toString("base64url"),
      crypto.randomBytes(16).toString("base64url"),
    ]) {
      expect(await refusal(await proveRecoveryKey(session, wrong))).toEqual({
        status: 401,
        code: "INVALID_RECOVERY_KEY",
      });
    }
    expect(mockSendEmail).not.toHaveBeenCalled();

    expect((await proveRecoveryKey(session, verifier)).status).toBe(200);
    const proof = await db
      .select({ value: verifications.value })
      .from(verifications)
      .where(
        eq(verifications.identifier, `account-recovery:${session.sessionId}`)
      )
      .get();
    expect(JSON.parse(proof?.value ?? "{}")).toEqual({
      proof: "recovery_key",
      userId,
      verifierHash: await recoveryKeyVerifierHash(userId),
      rootId,
      wrapperVersion: 0,
    });
  });

  it("removes the last passkey only from an account recovery", async () => {
    await addSettledPassword(userId);
    const { verifier } = await createVaultWithVerifier(userId);
    const session = await sessionSignedInWith(userId, "opaque");

    expect(
      await refusal(
        await post(
          "/passkey/delete-passkey",
          { id: authenticator.passkeyId },
          session.cookie
        )
      )
    ).toEqual(LAST_PASSKEY_REFUSED);
    await proveRecoveryKey(session, verifier);
    const removed = await post(
      "/passkey/delete-passkey",
      { id: authenticator.passkeyId },
      session.cookie
    );

    expect(removed.status).toBe(200);
    expect(await passkeyCount(userId)).toBe(0);
  });

  it("tells the page what the session can still prove", async () => {
    await addSettledPassword(userId);
    await createVaultWithVerifier(userId);
    const session = await sessionSignedInWith(userId, "opaque");

    await expect(account(userId, session).recoveryOptions()).resolves.toEqual({
      available: {
        email: true,
        password: true,
        recoveryKey: true,
        wallet: false,
      },
      enrollment: "reverification_required",
      hasPasskey: true,
      hasPassword: true,
      passkeyReverified: false,
      proofs: ["password"],
      signedInWithPasskey: false,
    });
  });

  it("tells the page when a passkey, not a recovery, allows a new one", async () => {
    await addSettledPassword(userId);
    await createVaultWithVerifier(userId);

    await expect(
      account(
        userId,
        await passkeySignIn(authenticator, true)
      ).recoveryOptions()
    ).resolves.toMatchObject({
      enrollment: "allowed",
      passkeyReverified: true,
      proofs: [],
      signedInWithPasskey: true,
    });
    await expect(
      account(
        userId,
        await passkeySignIn(authenticator, false)
      ).recoveryOptions()
    ).resolves.toMatchObject({
      enrollment: "reverification_required",
      passkeyReverified: false,
      signedInWithPasskey: true,
    });
  });

  it("tells the page an account recovery allows a new passkey", async () => {
    await addSettledPassword(userId);
    const { verifier } = await createVaultWithVerifier(userId);
    const session = await sessionSignedInWith(userId, "opaque");
    await proveRecoveryKey(session, verifier);

    await expect(
      account(userId, session).recoveryOptions()
    ).resolves.toMatchObject({
      enrollment: "allowed",
      passkeyReverified: false,
      proofs: ["recovery_key", "password"],
      signedInWithPasskey: false,
    });
  });
});

describe("confirming a wallet in the session", () => {
  let userId: string;
  let wallet: Wallet;

  beforeEach(async () => {
    await resetDatabase();
    userId = await createTestUser({ email: "owner@example.com" });
    wallet = await linkWallet(userId);
  });

  async function sessionContext(sessionId: string) {
    const row = await db
      .select({ loginMethod: authenticationContexts.loginMethod })
      .from(sessions)
      .innerJoin(
        authenticationContexts,
        eq(authenticationContexts.id, sessions.authContextId)
      )
      .where(eq(sessions.id, sessionId))
      .get();
    return row?.loginMethod;
  }

  async function sessionCount() {
    const rows = await db
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.userId, userId))
      .all();
    return rows.length;
  }

  it("records a wallet sign-in on this session without starting another", async () => {
    const session = await sessionSignedInWith(userId, "opaque");

    const response = await confirmWallet(session, wallet);

    expect(response.status).toBe(200);
    expect(await sessionContext(session.sessionId)).toBe("eip712");
    expect(await sessionCount()).toBe(1);
  });

  it("refuses a wallet the account does not hold", async () => {
    const session = await sessionSignedInWith(userId, "opaque");
    const stranger = privateKeyToAccount(generatePrivateKey());

    expect(await refusal(await confirmWallet(session, stranger))).toEqual({
      status: 400,
      code: "WALLET_NOT_LINKED",
    });
    expect(await sessionContext(session.sessionId)).toBe("opaque");
  });

  it("refuses a request without a session", async () => {
    const response = await post("/wallet/siwe/verify/challenge", {
      address: wallet.address,
      chainId: 1,
    });

    expect(response.status).toBe(401);
  });

  it("does not take a signature made to sign in", async () => {
    const session = await sessionSignedInWith(userId, "opaque");
    const challenge = await post("/sign-in/siwe/challenge", {
      address: wallet.address,
      chainId: 1,
    });
    const { message } = (await challenge.json()) as { message: string };

    const response = await post(
      "/wallet/siwe/verify/complete",
      { message, signature: await wallet.signMessage({ message }) },
      session.cookie
    );

    expect(response.status).toBe(401);
    expect(await sessionContext(session.sessionId)).toBe("opaque");
  });
});

it.each(["/revoke-sessions", "/revoke-other-sessions"])(
  "denies pending CIBA requests for %s",
  async (path) => {
    await resetDatabase();
    const { cibaRequests } = await import("@/lib/db/schema/ciba");
    const { oauthClients } = await import("@/lib/db/schema/oauth-provider");
    const userId = await createTestUser();
    const current = await sessionSignedInWith(userId, "opaque");
    const other = await sessionSignedInWith(userId, "opaque");
    const clientId = "review-test-client";
    await db
      .insert(oauthClients)
      .values({ clientId, redirectUris: "[]" })
      .run();
    await db
      .insert(cibaRequests)
      .values({
        clientId,
        userId,
        scope: "openid",
        authReqId: "test-only",
        status: "pending",
        expiresAt: new Date(Date.now() + 100_000),
      })
      .run();
    expect((await post(path, {}, current.cookie)).status).toBe(200);
    const remaining = await db
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.userId, userId))
      .all();
    expect(remaining).toEqual(
      path === "/revoke-sessions" ? [] : [{ id: current.sessionId }]
    );
    expect(remaining).not.toContainEqual({ id: other.sessionId });
    const request = await db
      .select({ status: cibaRequests.status })
      .from(cibaRequests)
      .where(eq(cibaRequests.userId, userId))
      .get();
    expect(request?.status).toBe("denied");
  }
);

it("review invariant: a password rotation that ends another session denies pending CIBA requests", async () => {
  await resetDatabase();
  const { cibaRequests } = await import("@/lib/db/schema/ciba");
  const { oauthClients } = await import("@/lib/db/schema/oauth-provider");
  const userId = await createTestUser({ emailVerified: true });
  const retained = await sessionSignedInWith(userId, "opaque");
  const other = await sessionSignedInWith(userId, "opaque");
  await addAccounts(userId, ["opaque"]);
  const clientId = "review-test-client";
  await db
    .insert(oauthClients)
    .values({ clientId, name: "test", redirectUris: "[]" })
    .run();
  await db
    .insert(cibaRequests)
    .values({
      clientId,
      userId,
      scope: "openid",
      authReqId: "test-only",
      status: "pending",
      expiresAt: new Date(Date.now() + 100_000),
    })
    .run();
  expect((await setPassword(retained.cookie)).status).toBe(200);
  expect(
    await db
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.id, other.sessionId))
      .get()
  ).toBeUndefined();
  const request = await db
    .select({ status: cibaRequests.status })
    .from(cibaRequests)
    .where(eq(cibaRequests.userId, userId))
    .get();
  expect(request?.status).toBe("denied");
});

it("review invariant: erasure preserves a published credential revocation without the user identifier", async () => {
  await resetDatabase();
  const { eraseUser } = await import("@/lib/db/queries/auth");
  const { oidc4vciIssuedCredentials: issued } = await import(
    "@/lib/db/schema/oidc-credentials"
  );
  const { decodeJwt } = await import("jose");
  const { inflateSync } = await import("node:zlib");
  const userId = await createTestUser();
  await db
    .insert(issued)
    .values({
      userId,
      id: "review-fixture",
      credentialConfigurationId: "review",
      format: "vc+sd-jwt",
      statusListId: "default",
      statusListIndex: 0,
      status: 1,
    })
    .run();
  await db
    .insert(issued)
    .values({
      userId,
      id: "review-valid-fixture",
      credentialConfigurationId: "review",
      format: "vc+sd-jwt",
      statusListId: "default",
      statusListIndex: 1,
    })
    .run();
  async function publishedStatus() {
    const response = await auth.handler(
      new Request(`${AUTH}/oidc4vci/status-list`)
    );
    expect(response.status).toBe(200);
    const list = decodeJwt(await response.text()).status_list as {
      lst: string;
    };
    return (inflateSync(Buffer.from(list.lst, "base64url"))[0] ?? 0) % 4;
  }
  expect(await publishedStatus()).toBe(1);
  await eraseUser(userId, runAuthWriteTransaction);
  expect(await publishedStatus()).toBe(3);
  const entries = await db
    .select({ userId: issued.userId, status: issued.status })
    .from(issued)
    .orderBy(issued.statusListIndex);
  expect(entries).toEqual([
    { userId: null, status: 1 },
    { userId: null, status: 1 },
  ]);
});

it("review invariant: erasure removes the pending recovery challenge for a linked wallet", async () => {
  await resetDatabase();
  const { eraseUser } = await import("@/lib/db/queries/auth");
  const userId = await createTestUser({ emailVerified: true });
  const wallet = await linkWallet(userId);
  const session = await sessionSignedInWith(userId, "opaque");
  const response = await post(
    "/wallet/siwe/verify/challenge",
    { address: wallet.address, chainId: 1 },
    session.cookie
  );
  expect(response.status).toBe(200);
  expect(
    (
      await post("/sign-in/siwe/challenge", {
        address: wallet.address,
        chainId: 1,
      })
    ).status
  ).toBe(200);
  const retained = async () =>
    (
      await db.select({ value: verifications.value }).from(verifications)
    ).filter((r) =>
      r.value.toLowerCase().includes(wallet.address.toLowerCase())
    );
  expect(await retained()).toHaveLength(2);
  await eraseUser(userId, runAuthWriteTransaction);
  expect(await retained()).toHaveLength(0);
});

it.each(["password rotation", "account deletion"])(
  "sends an RP a back-channel logout token after %s",
  async (action) => {
    await resetDatabase();
    const { oauthClients } = await import("@/lib/db/schema/oauth-provider");
    const { decodeJwt, decodeProtectedHeader } = await import("jose");
    const userId = await createTestUser();
    const current = await sessionSignedInWith(userId, "opaque");
    const ended = await sessionSignedInWith(userId, "opaque");
    const clientId = "logout-test-client";
    const logoutUri = "https://93.184.216.34/logout";
    await db
      .insert(oauthClients)
      .values({ clientId, redirectUris: "[]", backchannelLogoutUri: logoutUri })
      .run();
    await mintOpaqueAccessToken({
      clientId,
      expiresAt: new Date(Date.now() + 60_000),
      referenceId: crypto.randomUUID(),
      scopes: ["openid"],
      sessionId: ended.sessionId,
      userId,
    });
    const logoutTokens: string[] = [];
    const originalFetch = globalThis.fetch;
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation((input, init) => {
        if (input === logoutUri && init?.body instanceof URLSearchParams) {
          const token = init.body.get("logout_token");
          if (token) {
            logoutTokens.push(token);
          }
          return Promise.resolve(new Response(null, { status: 204 }));
        }
        return originalFetch(input, init);
      });
    try {
      const response =
        action === "password rotation"
          ? await setPassword(current.cookie)
          : await post("/delete-user", {}, current.cookie);
      expect(response.status).toBe(200);
      expect(logoutTokens).toHaveLength(1);
      const jwt = logoutTokens[0] ?? "";
      expect(decodeProtectedHeader(jwt).typ).toBe("logout+jwt");
      expect(decodeJwt(jwt)).toMatchObject({
        aud: clientId,
        sid: ended.sessionId,
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
      });
    } finally {
      fetchMock.mockRestore();
    }
  }
);
