import type { AuthContext } from "@better-auth/core";
import type { Verification } from "better-auth";
import type { OpaquePluginOptions, PasswordChangeVia } from "./types";

import { createHash, randomBytes } from "node:crypto";

import {
  getCurrentAdapter,
  queueAfterTransactionHook,
} from "@better-auth/core/context";
import { ready, server } from "@serenity-kit/opaque";
import { TRPCError } from "@trpc/server";
import { APIError, type BetterAuthPlugin } from "better-auth";
import {
  createAuthEndpoint,
  getSessionFromCtx,
  sensitiveSessionMiddleware,
} from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { and, desc, eq, gt, like } from "drizzle-orm";
import { z } from "zod";

import { replaceSessionAuthenticationContext } from "@/lib/auth/auth-context";
import {
  checkRecoveryFactorChange,
  REVERIFICATION_REQUIRED,
} from "@/lib/auth/recovery-factors";
import { isServiceAccountEmail } from "@/lib/auth/service-account";
import { db } from "@/lib/db/connection";
import { revokeUserSessions } from "@/lib/db/queries/auth";
import {
  getEncryptedSecretByUserAndType,
  getSecretWrappersBySecretId,
} from "@/lib/db/queries/privacy";
import { accounts, sessions, verifications } from "@/lib/db/schema/auth";
import {
  OPAQUE_CREDENTIAL_ID,
  RECOVERY_KEY_CREDENTIAL_ID,
  VAULT_ROOT_SECRET_TYPE,
  wrappedDekSchema,
} from "@/lib/privacy/secrets/catalog";
import { runSecretBlobTransaction } from "@/lib/privacy/secrets/uploads.server";
import { wrapperProofSchema } from "@/lib/privacy/secrets/wrapper-proof";
import { changeVaultWrapper } from "@/lib/privacy/secrets/wrappers.server";

import {
  finishOpaqueLogin,
  OpaqueLoginError,
  requireCurrentOpaqueRegistration,
  startOpaqueLogin,
} from "./login";
import {
  decryptServerLoginState,
  encryptServerLoginState,
  findOpaqueAccount,
  LOGIN_REQUEST_LENGTH,
  REGISTRATION_RECORD_MAX_LENGTH,
  REGISTRATION_RECORD_MIN_LENGTH,
  REGISTRATION_REQUEST_LENGTH,
  validateBase64Length,
  validateBase64LengthRange,
} from "./validation";

const passwordWrapperSchema = z.object({
  recoveryKeyVerifier: z.base64url().optional(),
  secretId: z.string().min(1),
  wrappedDek: wrappedDekSchema,
  proof: wrapperProofSchema,
});

const RESET_TOKEN_PREFIX = "opaque-reset";
const SIGNUP_TOKEN_PREFIX = "opaque-signup";
const DEFAULT_RESET_TOKEN_EXPIRY = 60 * 60;
const DEFAULT_SIGNUP_TOKEN_EXPIRY = 15 * 60; // 15 minutes for sign-up

const normalizeIdentifier = (identifier: string) =>
  identifier.trim().toLowerCase();

function findResetVerification(token: string) {
  return db
    .select()
    .from(verifications)
    .where(
      and(
        eq(verifications.identifier, `${RESET_TOKEN_PREFIX}:${token}`),
        gt(verifications.expiresAt, new Date())
      )
    )
    .orderBy(desc(verifications.createdAt))
    .get();
}

function buildResetUrl(params: {
  baseURL: string;
  token: string;
  redirectTo?: string | undefined;
}) {
  const url = new URL(
    params.redirectTo || "/recovery/password/reset",
    params.baseURL
  );
  url.searchParams.set("token", params.token);
  return url.toString();
}

// Claim each private, random token before writing the account or session.
async function consumeOpaqueToken(
  ctx: { context: AuthContext },
  identifier: string
) {
  const adapter = await getCurrentAdapter(ctx.context.adapter);
  return adapter.consumeOne<Verification>({
    model: "verification",
    where: [
      { field: "identifier", value: identifier },
      { field: "expiresAt", operator: "gt", value: new Date() },
    ],
  });
}

export const opaque = (options: OpaquePluginOptions) => {
  // Allow lazy evaluation of serverSetup to support Next.js builds
  // where env vars may not be available at module load time
  const getServerSetup = (): string => {
    const setup =
      typeof options.serverSetup === "function"
        ? options.serverSetup()
        : options.serverSetup;
    if (!setup) {
      throw new Error("OPAQUE server setup is required");
    }
    return setup;
  };

  /**
   * Stores the password's registration record, asking
   * `authorizePasswordChange` first; what it returns is stored as
   * `passwordSetMethod`.
   */
  const storePassword = async (
    ctx: { context: AuthContext },
    params: {
      registrationRecord: string;
      sessionId: string | null;
      userId: string;
      via: PasswordChangeVia;
      vaultWrapper?: z.infer<typeof passwordWrapperSchema> | undefined;
      resetVerification?: { id: string; identifier: string } | undefined;
    },
    afterCommit?: () => Promise<void>
  ) => {
    try {
      const version = await options.write(async (tx, adapter) => {
        if (params.via === "registration") {
          const session = await tx
            .select({ id: sessions.id })
            .from(sessions)
            .where(
              and(
                eq(sessions.id, params.sessionId ?? ""),
                eq(sessions.userId, params.userId),
                gt(sessions.expiresAt, new Date())
              )
            )
            .get();
          if (!session) {
            throw new APIError("UNAUTHORIZED", {
              message: "Sign in again before changing your password.",
            });
          }
        }
        const existing = await tx
          .select()
          .from(accounts)
          .where(
            and(
              eq(accounts.userId, params.userId),
              eq(accounts.providerId, "opaque")
            )
          )
          .get();
        const passwordSetMethod =
          (await options.authorizePasswordChange?.(
            {
              hasPassword: Boolean(existing),
              previousMethod: existing?.passwordSetMethod,
              sessionId: params.sessionId,
              userId: params.userId,
              via: params.via,
            },
            tx
          )) ?? null;
        const root = await getEncryptedSecretByUserAndType(
          params.userId,
          VAULT_ROOT_SECRET_TYPE,
          tx
        );
        const wrappers = root
          ? await getSecretWrappersBySecretId(root.id, tx)
          : [];
        const passwordWrapper = wrappers.find(
          (wrapper) => wrapper.credentialId === OPAQUE_CREDENTIAL_ID
        );
        const replacement = params.vaultWrapper;
        const credentialVersion = existing?.registrationVersion;
        const registrationVersion = crypto.randomUUID();
        if (
          params.via === "registration" &&
          passwordWrapper &&
          passwordWrapper.credentialVersion === credentialVersion &&
          !replacement
        ) {
          throw new APIError("CONFLICT", {
            message:
              "Open your encrypted data before changing the password that protects it.",
          });
        }
        let resetUserId: string | undefined;
        if (params.resetVerification) {
          const consumed = await tx
            .delete(verifications)
            .where(
              and(
                eq(verifications.id, params.resetVerification.id),
                eq(
                  verifications.identifier,
                  params.resetVerification.identifier
                ),
                eq(verifications.value, params.userId),
                gt(verifications.expiresAt, new Date())
              )
            )
            .returning({ userId: verifications.value })
            .get();
          if (!consumed) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid reset token",
            });
          }
          resetUserId = consumed.userId;
        }
        if (params.via !== "sign_up") {
          await tx
            .delete(verifications)
            .where(
              and(
                eq(verifications.value, params.userId),
                like(verifications.identifier, `${RESET_TOKEN_PREFIX}:%`)
              )
            )
            .run();
          await revokeUserSessions(
            params.userId,
            tx,
            adapter,
            params.sessionId
          );
        }
        const credentialWrite = async () => {
          const now = new Date();
          const record = {
            registrationRecord: params.registrationRecord,
            registrationVersion,
            passwordSetMethod,
            updatedAt: now,
          };
          if (existing) {
            await tx
              .update(accounts)
              .set(record)
              .where(eq(accounts.id, existing.id))
              .run();
          } else {
            const accountId = ctx.context.generateId({ model: "account" });
            if (!accountId) {
              throw new Error("Failed to generate account ID");
            }
            await tx
              .insert(accounts)
              .values({
                ...record,
                id: accountId,
                accountId,
                providerId: "opaque",
                userId: params.userId,
                createdAt: now,
              })
              .run();
          }
        };
        if (replacement) {
          const recoveryKeyVerifier = replacement.recoveryKeyVerifier;
          const sessionId = params.sessionId;
          if (!((resetUserId && recoveryKeyVerifier) || sessionId)) {
            throw new APIError("FORBIDDEN", {
              message: "Enter the recovery key that protects this vault.",
            });
          }
          await changeVaultWrapper(
            tx,
            params.userId,
            {
              add: {
                secretId: replacement.secretId,
                userId: params.userId,
                credentialId: OPAQUE_CREDENTIAL_ID,
                kekSource: "opaque",
                wrappedDek: replacement.wrappedDek,
              },
            },
            resetUserId && recoveryKeyVerifier
              ? {
                  kind: "reset_link_recovery",
                  resetUserId,
                  recoveryKeyVerifier,
                }
              : {
                  kind: "browser_session",
                  sessionId: sessionId ?? "",
                  authorize: async () => {
                    const decision = await checkRecoveryFactorChange(
                      {
                        change: "password",
                        userId: params.userId,
                        sessionId,
                      },
                      tx
                    );
                    if (
                      !decision.allowed ||
                      params.via === "sign_up" ||
                      !passwordSetMethod
                    ) {
                      throw new APIError("FORBIDDEN", {
                        code: REVERIFICATION_REQUIRED,
                        message:
                          "Confirm your sign-in before replacing this wrapper.",
                      });
                    }
                  },
                },
            {
              proof: replacement.proof,
              credentialWrite,
              replacementCredentialVersion: registrationVersion,
              replacementRegistrationDigest: createHash("sha256")
                .update(params.registrationRecord)
                .digest("hex"),
            }
          );
        } else {
          await credentialWrite();
        }
        return registrationVersion;
      });
      if (afterCommit) {
        await queueAfterTransactionHook(afterCommit);
      }
      return version;
    } catch (error) {
      if (error instanceof TRPCError) {
        throw new APIError(
          error.code === "CONFLICT" || error.code === "FORBIDDEN"
            ? error.code
            : "BAD_REQUEST",
          {
            message: error.message,
          }
        );
      }
      throw error;
    }
  };

  return {
    id: "opaque",
    init: async () => {
      await ready;
    },
    schema: {
      account: {
        fields: {
          registrationRecord: {
            type: "string",
            required: false,
            unique: true,
          },
          registrationVersion: {
            type: "string",
            required: false,
            input: false,
          },
          passwordSetMethod: {
            type: "string",
            required: false,
          },
        },
      },
    },
    endpoints: {
      getLoginChallenge: createAuthEndpoint(
        "/sign-in/opaque/challenge",
        {
          method: "POST",
          body: z.object({
            identifier: z.string().min(1),
            loginRequest: z.base64url(),
          }),
        },
        async (ctx) => {
          try {
            const result = await startOpaqueLogin({
              identifier: ctx.body.identifier,
              loginRequest: ctx.body.loginRequest,
              serverSetup: getServerSetup(),
              secret: ctx.context.secret,
              resolveUser: (email) =>
                ctx.context.internalAdapter.findUserByEmail(email, {
                  includeAccounts: true,
                }),
            });
            return { challenge: result.challenge, state: result.state };
          } catch (err) {
            if (err instanceof OpaqueLoginError) {
              throw new APIError("BAD_REQUEST", { message: err.message });
            }
            throw err;
          }
        }
      ),
      completeLogin: createAuthEndpoint(
        "/sign-in/opaque/complete",
        {
          method: "POST",
          body: z.object({
            loginResult: z.base64url(),
            encryptedServerState: z.string(),
            rememberMe: z.boolean().optional(),
          }),
        },
        async (ctx) => {
          let userId: string;
          try {
            ({ userId } = await finishOpaqueLogin({
              loginResult: ctx.body.loginResult,
              encryptedServerState: ctx.body.encryptedServerState,
              secret: ctx.context.secret,
            }));
          } catch (err) {
            if (err instanceof OpaqueLoginError) {
              throw new APIError("UNAUTHORIZED", { message: err.message });
            }
            throw err;
          }

          const user = await ctx.context.internalAdapter.findUserById(userId);
          if (!user) {
            throw new APIError("UNAUTHORIZED", {
              message: "Login failed",
            });
          }

          const session = await ctx.context.internalAdapter.createSession(
            user.id,
            ctx.body.rememberMe === false
          );

          if (!session) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Failed to create session",
            });
          }

          await setSessionCookie(
            ctx,
            { session, user },
            ctx.body.rememberMe === false
          );

          return ctx.json({
            success: true,
            token: session.token,
            user: {
              id: user.id,
            },
          });
        }
      ),
      getRegistrationChallenge: createAuthEndpoint(
        "/password/opaque/registration/challenge",
        {
          method: "POST",
          body: z.object({
            registrationRequest: z.base64url(),
          }),
          use: [sensitiveSessionMiddleware],
        },
        (ctx) => {
          validateBase64Length(
            ctx.body.registrationRequest,
            REGISTRATION_REQUEST_LENGTH,
            "registration request"
          );
          const userId = ctx.context.session?.user?.id;
          if (!userId) {
            throw new APIError("UNAUTHORIZED", {
              message: "Unauthorized",
            });
          }

          const { registrationResponse } = server.createRegistrationResponse({
            serverSetup: getServerSetup(),
            userIdentifier: userId,
            registrationRequest: ctx.body.registrationRequest,
          });

          return Promise.resolve({ challenge: registrationResponse });
        }
      ),
      completeRegistration: createAuthEndpoint(
        "/password/opaque/registration/complete",
        {
          method: "POST",
          body: z.object({
            registrationRecord: z.base64url(),
            vaultWrapper: passwordWrapperSchema.optional(),
          }),
          use: [sensitiveSessionMiddleware],
        },
        async (ctx) => {
          validateBase64LengthRange(
            ctx.body.registrationRecord,
            REGISTRATION_RECORD_MIN_LENGTH,
            REGISTRATION_RECORD_MAX_LENGTH,
            "registration record"
          );

          const userId = ctx.context.session?.user?.id;
          if (!userId) {
            throw new APIError("UNAUTHORIZED", {
              message: "Unauthorized",
            });
          }

          const sessionId = ctx.context.session?.session?.id;
          const credentialVersion = await storePassword(
            ctx,
            {
              registrationRecord: ctx.body.registrationRecord,
              sessionId: sessionId ?? null,
              userId,
              via: "registration",
              vaultWrapper: ctx.body.vaultWrapper,
            },
            async () => {
              if (sessionId) {
                await replaceSessionAuthenticationContext({
                  userId,
                  loginMethod: "opaque",
                  sourceKind: "better_auth",
                  sessionId,
                });
              }
            }
          );

          return ctx.json({ success: true, credentialVersion });
        }
      ),
      getPasswordVerifyChallenge: createAuthEndpoint(
        "/password/opaque/verify/challenge",
        {
          method: "POST",
          body: z.object({
            loginRequest: z.base64url(),
          }),
          use: [sensitiveSessionMiddleware],
        },
        async (ctx) => {
          validateBase64Length(
            ctx.body.loginRequest,
            LOGIN_REQUEST_LENGTH,
            "login request"
          );
          const userId = ctx.context.session?.user?.id;
          if (!userId) {
            throw new APIError("UNAUTHORIZED", {
              message: "Unauthorized",
            });
          }

          const accounts =
            await ctx.context.internalAdapter.findAccounts(userId);
          const opaqueAccount = findOpaqueAccount(accounts);
          if (
            !(
              opaqueAccount?.registrationRecord &&
              opaqueAccount.registrationVersion
            )
          ) {
            throw new APIError("BAD_REQUEST", {
              message: "Password not set",
            });
          }

          const { serverLoginState, loginResponse } = server.startLogin({
            serverSetup: getServerSetup(),
            userIdentifier: userId,
            registrationRecord: opaqueAccount.registrationRecord,
            startLoginRequest: ctx.body.loginRequest,
          });

          const credentialVersion = opaqueAccount.registrationVersion;
          const encryptedServerState = await encryptServerLoginState({
            serverLoginState,
            userId,
            credentialVersion,
            secret: ctx.context.secret,
          });

          return {
            challenge: loginResponse,
            credentialVersion,
            state: encryptedServerState,
          };
        }
      ),
      completePasswordVerify: createAuthEndpoint(
        "/password/opaque/verify/complete",
        {
          method: "POST",
          body: z.object({
            loginResult: z.base64url(),
            encryptedServerState: z.string(),
          }),
          use: [sensitiveSessionMiddleware],
        },
        async (ctx) => {
          const { serverLoginState, userId, credentialVersion } =
            await decryptServerLoginState({
              encryptedState: ctx.body.encryptedServerState,
              secret: ctx.context.secret,
            });

          if (
            !(credentialVersion && userId) ||
            userId !== ctx.context.session?.user?.id
          ) {
            throw new APIError("UNAUTHORIZED", {
              message: "Unauthorized",
            });
          }

          const { sessionKey } = server.finishLogin({
            finishLoginRequest: ctx.body.loginResult,
            serverLoginState,
          });

          if (!sessionKey) {
            throw new APIError("UNAUTHORIZED", {
              message: "Invalid password",
            });
          }

          const sessionId = ctx.context.session?.session?.id;
          if (sessionId) {
            await runSecretBlobTransaction(async (tx) => {
              await requireCurrentOpaqueRegistration(tx, {
                userId,
                credentialVersion,
              });
              await replaceSessionAuthenticationContext(
                {
                  userId,
                  loginMethod: "opaque",
                  sourceKind: "better_auth",
                  sessionId,
                },
                tx
              );
            });
          }

          return ctx.json({ success: true });
        }
      ),
      requestPasswordReset: createAuthEndpoint(
        "/password-reset/opaque/request",
        {
          method: "POST",
          body: z.object({
            identifier: z.string().min(1),
            redirectTo: z.string().optional(),
          }),
        },
        async (ctx) => {
          if (!options.sendResetPassword) {
            throw new APIError("BAD_REQUEST", {
              message: "Reset password is not enabled",
            });
          }

          const identifier = normalizeIdentifier(ctx.body.identifier);

          // Validate identifier length to prevent DoS attacks
          if (identifier.length > 254 || identifier.length < 3) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid identifier format",
            });
          }

          const resolved = await ctx.context.internalAdapter.findUserByEmail(
            identifier,
            { includeAccounts: true }
          );
          const expiresIn =
            options.resetPasswordTokenExpiresIn ?? DEFAULT_RESET_TOKEN_EXPIRY;
          const token = randomBytes(24).toString("base64url");
          const expiresAt = new Date(Date.now() + expiresIn * 1000);

          if (!resolved) {
            // Generate dummy verification to match timing of real path.
            // The dummy entry expires naturally via expiresAt — no immediate
            // delete, so both paths perform identical operations (create + send).
            const dummyToken = randomBytes(24).toString("base64url");
            const dummyExpiresAt = new Date(Date.now() + expiresIn * 1000);

            await ctx.context.internalAdapter.createVerificationValue({
              value: "dummy",
              identifier: `${RESET_TOKEN_PREFIX}:${dummyToken}`,
              expiresAt: dummyExpiresAt,
            });

            // Always perform the same operations regardless of account existence
            const dummyUrl = buildResetUrl({
              baseURL: ctx.context.baseURL,
              token: dummyToken,
              redirectTo: ctx.body.redirectTo,
            });

            // Create a dummy user object for timing consistency
            const now = new Date();
            const dummyUser = {
              id: "dummy",
              email: identifier,
              emailVerified: false,
              name: "",
              createdAt: now,
              updatedAt: now,
            };

            await ctx.context.runInBackgroundOrAwait(
              options.sendResetPassword(
                { user: dummyUser, url: dummyUrl, token: dummyToken },
                ctx.request
              )
            );

            return ctx.json({
              status: true,
              message:
                "If this account exists, check your inbox for a reset link",
            });
          }

          await ctx.context.internalAdapter.createVerificationValue({
            value: resolved.user.id,
            identifier: `${RESET_TOKEN_PREFIX}:${token}`,
            expiresAt,
          });

          const url = buildResetUrl({
            baseURL: ctx.context.baseURL,
            token,
            redirectTo: ctx.body.redirectTo,
          });

          await ctx.context.runInBackgroundOrAwait(
            options.sendResetPassword(
              { user: resolved.user, url, token },
              ctx.request
            )
          );

          return ctx.json({
            status: true,
            message:
              "If this account exists, check your inbox for a reset link",
          });
        }
      ),
      inspectResetVault: createAuthEndpoint(
        "/password-reset/opaque/vault",
        { method: "POST", body: z.object({ token: z.string().min(1) }) },
        async (ctx) => {
          const verification = await findResetVerification(ctx.body.token);
          if (!verification) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid reset token",
            });
          }
          const root = await getEncryptedSecretByUserAndType(
            verification.value,
            VAULT_ROOT_SECRET_TYPE
          );
          const wrappers = root
            ? await getSecretWrappersBySecretId(root.id)
            : [];
          const passwordWrapper = wrappers.find(
            ({ credentialId }) => credentialId === OPAQUE_CREDENTIAL_ID
          );
          const currentPassword = await db
            .select({ version: accounts.registrationVersion })
            .from(accounts)
            .where(
              and(
                eq(accounts.userId, verification.value),
                eq(accounts.providerId, "opaque")
              )
            )
            .get();
          const recovery = wrappers.find(
            ({ credentialId }) => credentialId === RECOVERY_KEY_CREDENTIAL_ID
          );
          return {
            vault:
              root && currentPassword?.version
                ? {
                    secretId: root.id,
                    userId: verification.value,
                    wrapperVersion: root.wrapperVersion,
                    recoveryWrappedDek: recovery?.verifierHash
                      ? recovery.wrappedDek
                      : null,
                    passwordConnected: Boolean(
                      passwordWrapper &&
                        passwordWrapper.credentialVersion ===
                          currentPassword.version
                    ),
                    credentialVersion: currentPassword.version,
                    passkeys: wrappers.flatMap((wrapper) =>
                      wrapper.kekSource === "prf" && wrapper.prfSalt
                        ? [
                            {
                              credentialId: wrapper.credentialId,
                              prfSalt: wrapper.prfSalt,
                            },
                          ]
                        : []
                    ),
                  }
                : null,
          };
        }
      ),
      getResetChallenge: createAuthEndpoint(
        "/password-reset/opaque/challenge",
        {
          method: "POST",
          body: z.object({
            token: z.string().min(1),
            registrationRequest: z.base64url(),
          }),
        },
        async (ctx) => {
          validateBase64Length(
            ctx.body.registrationRequest,
            REGISTRATION_REQUEST_LENGTH,
            "registration request"
          );

          const verification = await findResetVerification(ctx.body.token);
          if (!verification) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid reset token",
            });
          }

          const { registrationResponse } = server.createRegistrationResponse({
            serverSetup: getServerSetup(),
            userIdentifier: verification.value,
            registrationRequest: ctx.body.registrationRequest,
          });

          return { challenge: registrationResponse };
        }
      ),
      completeReset: createAuthEndpoint(
        "/password-reset/opaque/complete",
        {
          method: "POST",
          body: z.object({
            token: z.string().min(1),
            registrationRecord: z.base64url(),
            vaultWrapper: passwordWrapperSchema.optional(),
          }),
        },
        async (ctx) => {
          validateBase64LengthRange(
            ctx.body.registrationRecord,
            REGISTRATION_RECORD_MIN_LENGTH,
            REGISTRATION_RECORD_MAX_LENGTH,
            "registration record"
          );

          const verification = await findResetVerification(ctx.body.token);
          if (!verification) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid reset token",
            });
          }

          const session = await getSessionFromCtx(ctx);
          await storePassword(
            ctx,
            {
              registrationRecord: ctx.body.registrationRecord,
              sessionId:
                session?.user.id === verification.value
                  ? session.session.id
                  : null,
              userId: verification.value,
              via: "reset",
              vaultWrapper: ctx.body.vaultWrapper,
              resetVerification: {
                id: verification.id,
                identifier: verification.identifier,
              },
            },
            async () => {
              if (options.onPasswordReset) {
                const user = await ctx.context.internalAdapter.findUserById(
                  verification.value
                );
                if (user) {
                  await options.onPasswordReset({ user }, ctx.request);
                }
              }
            }
          );

          return ctx.json({ success: true });
        }
      ),
      getSignUpChallenge: createAuthEndpoint(
        "/sign-up/opaque/challenge",
        {
          method: "POST",
          body: z.object({
            email: z.email(),
            registrationRequest: z.base64url(),
          }),
        },
        async (ctx) => {
          const email = normalizeIdentifier(ctx.body.email);

          // Validate email length
          if (email.length > 254 || email.length < 3) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid email format",
            });
          }
          if (isServiceAccountEmail(email)) {
            throw new APIError("BAD_REQUEST", {
              message: "This email address can't be used",
            });
          }

          validateBase64Length(
            ctx.body.registrationRequest,
            REGISTRATION_REQUEST_LENGTH,
            "registration request"
          );

          // Check if email already exists
          const existingRecord =
            await ctx.context.internalAdapter.findUserByEmail(email);
          if (existingRecord) {
            const existingUser = existingRecord.user;
            // Allow retry if previous signup was incomplete (anonymous + unverified)
            // Check isAnonymous on the extended user fields from our schema
            const userWithExtras = existingUser as typeof existingUser & {
              isAnonymous?: boolean;
            };
            if (userWithExtras.isAnonymous && !existingUser.emailVerified) {
              // Delete incomplete signup to allow fresh start
              const { deleteIncompleteSignup } = await import(
                "@/lib/db/queries/auth"
              );
              if (
                !(await deleteIncompleteSignup(existingUser.id, options.write))
              ) {
                throw new APIError("BAD_REQUEST", {
                  message: "Email already registered",
                });
              }
            } else {
              // Real user exists - reject
              throw new APIError("BAD_REQUEST", {
                message: "Email already registered",
              });
            }
          }

          // Create user (anonymous until sign-up completes)
          const userId = ctx.context.generateId({ model: "user" });
          if (!userId) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Failed to generate user ID",
            });
          }
          const now = new Date();
          await ctx.context.internalAdapter.createUser(
            {
              id: userId,
              email,
              emailVerified: false,
              isAnonymous: true,
              name: "",
              createdAt: now,
              updatedAt: now,
            },
            { method: "email-password" }
          );

          // Generate OPAQUE registration response
          const { registrationResponse } = server.createRegistrationResponse({
            serverSetup: getServerSetup(),
            userIdentifier: userId,
            registrationRequest: ctx.body.registrationRequest,
          });

          // Store pending sign-up token
          const token = randomBytes(24).toString("base64url");
          const expiresAt = new Date(
            Date.now() + DEFAULT_SIGNUP_TOKEN_EXPIRY * 1000
          );

          await ctx.context.internalAdapter.createVerificationValue({
            value: JSON.stringify({ userId, email }),
            identifier: `${SIGNUP_TOKEN_PREFIX}:${token}`,
            expiresAt,
          });

          return { challenge: registrationResponse, signupToken: token };
        }
      ),
      completeSignUp: createAuthEndpoint(
        "/sign-up/opaque/complete",
        {
          method: "POST",
          body: z.object({
            signupToken: z.string().min(1),
            registrationRecord: z.base64url(),
          }),
        },
        async (ctx) => {
          validateBase64LengthRange(
            ctx.body.registrationRecord,
            REGISTRATION_RECORD_MIN_LENGTH,
            REGISTRATION_RECORD_MAX_LENGTH,
            "registration record"
          );

          const { session, user, email } = await options.write(async () => {
            const verification = await consumeOpaqueToken(
              ctx,
              `${SIGNUP_TOKEN_PREFIX}:${ctx.body.signupToken}`
            );
            if (!verification) {
              throw new APIError("BAD_REQUEST", {
                message: "Invalid or expired sign-up token",
              });
            }

            const { userId, email } = JSON.parse(verification.value) as {
              userId: string;
              email: string;
            };

            await storePassword(ctx, {
              registrationRecord: ctx.body.registrationRecord,
              sessionId: null,
              userId,
              via: "sign_up",
            });

            await ctx.context.internalAdapter.updateUser(userId, {
              isAnonymous: false,
              updatedAt: new Date(),
            });

            const session =
              await ctx.context.internalAdapter.createSession(userId);
            if (!session) {
              throw new APIError("INTERNAL_SERVER_ERROR", {
                message: "Failed to create session",
              });
            }

            const user = await ctx.context.internalAdapter.findUserById(userId);
            if (!user) {
              throw new APIError("INTERNAL_SERVER_ERROR", {
                message: "Failed to find user",
              });
            }

            return { session, user, email };
          });

          await setSessionCookie(ctx, { session, user });

          return ctx.json({
            success: true,
            token: session.token,
            user: { id: user.id, email },
          });
        }
      ),
    },
  } satisfies BetterAuthPlugin;
};
