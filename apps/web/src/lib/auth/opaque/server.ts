import type { AuthContext } from "@better-auth/core";
import type { Verification } from "better-auth";
import type { OpaquePluginOptions, PasswordChangeVia } from "./types";

import { randomBytes } from "node:crypto";

import { getCurrentAdapter } from "@better-auth/core/context";
import { ready, server } from "@serenity-kit/opaque";
import { APIError, type BetterAuthPlugin } from "better-auth";
import {
  createAuthEndpoint,
  sensitiveSessionMiddleware,
} from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { z } from "zod";

import { replaceSessionAuthenticationContext } from "@/lib/auth/auth-context";
import { isServiceAccountEmail } from "@/lib/auth/service-account";

import { finishOpaqueLogin, OpaqueLoginError, startOpaqueLogin } from "./login";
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

const RESET_TOKEN_PREFIX = "opaque-reset";
const SIGNUP_TOKEN_PREFIX = "opaque-signup";
const DEFAULT_RESET_TOKEN_EXPIRY = 60 * 60;
const DEFAULT_SIGNUP_TOKEN_EXPIRY = 15 * 60; // 15 minutes for sign-up

const normalizeIdentifier = (identifier: string) =>
  identifier.trim().toLowerCase();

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
    }
  ) => {
    // biome-ignore lint/suspicious/noExplicitAny: better-auth internal types omit plugin account fields
    const internalAdapter: any = ctx.context.internalAdapter;
    const accounts = (await internalAdapter.findAccounts(
      params.userId
    )) as Array<{ id: string; providerId: string }>;
    const existing = accounts.find((a) => a.providerId === "opaque");
    const passwordSetMethod =
      (await options.authorizePasswordChange?.({
        hasPassword: Boolean(existing),
        sessionId: params.sessionId,
        userId: params.userId,
        via: params.via,
      })) ?? null;
    const now = new Date();

    if (!existing) {
      const accountId = ctx.context.generateId({ model: "account" });
      if (!accountId) {
        throw new Error("Failed to generate account ID");
      }
      await internalAdapter.createAccount({
        accountId,
        providerId: "opaque",
        userId: params.userId,
        registrationRecord: params.registrationRecord,
        passwordSetMethod,
        createdAt: now,
        updatedAt: now,
      });
      return;
    }

    await internalAdapter.updateAccount(existing.id, {
      registrationRecord: params.registrationRecord,
      passwordSetMethod,
      updatedAt: now,
    });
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
          await storePassword(ctx, {
            registrationRecord: ctx.body.registrationRecord,
            sessionId: sessionId ?? null,
            userId,
            via: "registration",
          });

          if (sessionId) {
            await replaceSessionAuthenticationContext({
              userId,
              loginMethod: "opaque",
              sourceKind: "better_auth",
              sessionId,
            });
          }

          return ctx.json({ success: true });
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
          if (!opaqueAccount?.registrationRecord) {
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

          const encryptedServerState = await encryptServerLoginState({
            serverLoginState,
            userId,
            secret: ctx.context.secret,
          });

          return {
            challenge: loginResponse,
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
          const { serverLoginState, userId } = await decryptServerLoginState({
            encryptedState: ctx.body.encryptedServerState,
            secret: ctx.context.secret,
          });

          if (!userId || userId !== ctx.context.session?.user?.id) {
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
            await replaceSessionAuthenticationContext({
              userId,
              loginMethod: "opaque",
              sourceKind: "better_auth",
              sessionId,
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

          const verification =
            await ctx.context.internalAdapter.findVerificationValue(
              `${RESET_TOKEN_PREFIX}:${ctx.body.token}`
            );
          if (!verification || verification.expiresAt < new Date()) {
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
          }),
        },
        async (ctx) => {
          validateBase64LengthRange(
            ctx.body.registrationRecord,
            REGISTRATION_RECORD_MIN_LENGTH,
            REGISTRATION_RECORD_MAX_LENGTH,
            "registration record"
          );

          // Reset tokens have private, random identifiers. Claim one with a
          // single delete-and-return before writing the new account record.
          const adapter = await getCurrentAdapter(ctx.context.adapter);
          const verification = await adapter.consumeOne<Verification>({
            model: "verification",
            where: [
              {
                field: "identifier",
                value: `${RESET_TOKEN_PREFIX}:${ctx.body.token}`,
              },
              { field: "expiresAt", operator: "gt", value: new Date() },
            ],
          });
          if (!verification) {
            throw new APIError("BAD_REQUEST", {
              message: "Invalid reset token",
            });
          }
          const userId = verification.value;
          await storePassword(ctx, {
            registrationRecord: ctx.body.registrationRecord,
            sessionId: null,
            userId,
            via: "reset",
          });

          if (options.onPasswordReset) {
            const user = await ctx.context.internalAdapter.findUserById(userId);
            if (user) {
              await options.onPasswordReset({ user }, ctx.request);
            }
          }

          if (options.revokeSessionsOnPasswordReset) {
            await ctx.context.internalAdapter.deleteUserSessions(userId);
          }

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
              await deleteIncompleteSignup(existingUser.id);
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

          // Consumed before any write so concurrent redemptions of one token
          // cannot each create a session. A failure after this point burns
          // the token.
          const verification =
            await ctx.context.internalAdapter.consumeVerificationValue(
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

          // Store OPAQUE registration record
          await storePassword(ctx, {
            registrationRecord: ctx.body.registrationRecord,
            sessionId: null,
            userId,
            via: "sign_up",
          });

          // Mark user as non-anonymous
          await ctx.context.internalAdapter.updateUser(userId, {
            isAnonymous: false,
            updatedAt: new Date(),
          });

          // Create session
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

          await setSessionCookie(ctx, { session, user });

          return ctx.json({
            success: true,
            token: session.token,
            user: { id: userId, email },
          });
        }
      ),
    },
  } satisfies BetterAuthPlugin;
};
