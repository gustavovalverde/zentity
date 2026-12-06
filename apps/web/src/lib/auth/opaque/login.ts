import type { Account } from "better-auth";
import type { DbExecutor } from "@/lib/db/connection";

import { createHash } from "node:crypto";

import { defineRequestState, hasRequestState } from "@better-auth/core/context";
import { ready, server } from "@serenity-kit/opaque";
import { APIError } from "better-auth";
import { and, eq } from "drizzle-orm";

import { accounts } from "@/lib/db/schema/auth";
import { runSecretBlobTransaction } from "@/lib/privacy/secrets/uploads.server";

import {
  createDummyRegistrationRecord,
  decryptServerLoginState,
  encryptServerLoginState,
  findOpaqueAccount,
  LOGIN_REQUEST_LENGTH,
  validateBase64Length,
} from "./validation";

export function opaqueCredentialVersion(record: string): string {
  return createHash("sha256").update(record).digest("hex");
}

interface OpaqueLoginIdentity {
  credentialVersion: string;
  userId: string;
}

const verifiedLogin = defineRequestState<OpaqueLoginIdentity | null>(
  () => null
);

export async function requireCurrentOpaqueRegistration(
  tx: DbExecutor,
  expected: OpaqueLoginIdentity
): Promise<void> {
  const account = await tx
    .select({ record: accounts.registrationRecord })
    .from(accounts)
    .where(
      and(
        eq(accounts.userId, expected.userId),
        eq(accounts.providerId, "opaque")
      )
    )
    .get();
  if (
    !account?.record ||
    opaqueCredentialVersion(account.record) !== expected.credentialVersion
  ) {
    throw new APIError("UNAUTHORIZED", { message: "Login failed" });
  }
}

type LoginTransaction = Parameters<
  Parameters<typeof runSecretBlobTransaction>[0]
>[0];

export async function persistOpaqueLoginSession<T>(
  userId: unknown,
  create: (tx?: LoginTransaction) => Promise<T>
): Promise<T> {
  const login = (await hasRequestState()) ? await verifiedLogin.get() : null;
  if (!login || login.userId !== userId) {
    return create();
  }
  return runSecretBlobTransaction(async (tx) => {
    await requireCurrentOpaqueRegistration(tx, login);
    return create(tx);
  });
}

const normalizeIdentifier = (identifier: string) =>
  identifier.trim().toLowerCase();

interface ResolvedUser {
  accounts: Account[];
  user: { id: string };
}

interface StartOpaqueLoginParams {
  identifier: string;
  loginRequest: string;
  resolveUser: (identifier: string) => Promise<ResolvedUser | null>;
  secret: string;
  serverSetup: string;
}

interface StartOpaqueLoginResult {
  challenge: string;
  serverPublicKey: string;
  state: string;
}

/**
 * Executes the first round of the OPAQUE login protocol.
 * Timing-safe: produces identical-looking output for non-existent users.
 */
export async function startOpaqueLogin(
  params: StartOpaqueLoginParams
): Promise<StartOpaqueLoginResult> {
  await ready;

  const identifier = normalizeIdentifier(params.identifier);
  if (identifier.length > 254 || identifier.length < 3) {
    throw new OpaqueLoginError("Invalid identifier format");
  }

  validateBase64Length(
    params.loginRequest,
    LOGIN_REQUEST_LENGTH,
    "login request"
  );

  const [
    { registrationRecord: dummyRecord, userIdentifier: dummyUserIdentifier },
    resolved,
  ] = await Promise.all([
    createDummyRegistrationRecord(),
    params.resolveUser(identifier),
  ]);

  const opaqueAccount = resolved
    ? findOpaqueAccount(resolved.accounts)
    : undefined;
  const registrationRecord = opaqueAccount?.registrationRecord || dummyRecord;
  const loginUserIdentifier =
    opaqueAccount?.registrationRecord && resolved
      ? resolved.user.id
      : dummyUserIdentifier;
  const userId =
    opaqueAccount?.registrationRecord && resolved ? resolved.user.id : null;

  const { serverLoginState, loginResponse } = server.startLogin({
    serverSetup: params.serverSetup,
    userIdentifier: loginUserIdentifier,
    registrationRecord,
    startLoginRequest: params.loginRequest,
  });

  const state = await encryptServerLoginState({
    serverLoginState,
    userId,
    credentialVersion: opaqueAccount?.registrationRecord
      ? opaqueCredentialVersion(opaqueAccount.registrationRecord)
      : null,
    secret: params.secret,
  });

  return {
    challenge: loginResponse,
    state,
    serverPublicKey: server.getPublicKey(params.serverSetup),
  };
}

interface FinishOpaqueLoginParams {
  encryptedServerState: string;
  loginResult: string;
  secret: string;
}

/**
 * Executes the second round of the OPAQUE login protocol.
 * Returns the verified userId on success.
 * Throws OpaqueLoginError on authentication failure.
 */
export async function finishOpaqueLogin(
  params: FinishOpaqueLoginParams
): Promise<{ userId: string }> {
  await ready;

  const { serverLoginState, userId, credentialVersion } =
    await decryptServerLoginState({
      encryptedState: params.encryptedServerState,
      secret: params.secret,
    });

  const { sessionKey } = server.finishLogin({
    finishLoginRequest: params.loginResult,
    serverLoginState,
  });

  if (!(sessionKey && userId && credentialVersion)) {
    throw new OpaqueLoginError("Login failed");
  }

  await verifiedLogin.set({ userId, credentialVersion });
  return { userId };
}

export class OpaqueLoginError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OpaqueLoginError";
  }
}
