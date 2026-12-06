import { createHash } from "node:crypto";
import { createAuthClient } from "better-auth/client";
import { generateRandomString } from "better-auth/crypto";
import {
	authorizationCodeRequest,
	createAuthorizationURL,
} from "better-auth/oauth2";
import { jwt } from "better-auth/plugins/jwt";
import { getTestInstance } from "better-auth/test";
import {
	base64url,
	createLocalJWKSet,
	decodeJwt,
	decodeProtectedHeader,
	jwtVerify,
} from "jose";
import { describe, expect, it } from "vitest";
import { oauthProviderClient } from "./client";
import { oauthProvider } from "./oauth";

describe("review repro: ML-DSA primary key and at_hash", async () => {
	const authServerBaseUrl = "http://localhost:3000";
	const redirectUri = "http://localhost:5000/api/auth/oauth2/callback/test";
	const { auth, signInWithTestUser, customFetchImpl } = await getTestInstance({
		baseURL: authServerBaseUrl,
		plugins: [
			jwt({
				jwt: { issuer: authServerBaseUrl },
				jwks: { keyPairConfig: { alg: "ML-DSA-65" } },
			}),
			oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
		],
	});
	const { headers } = await signInWithTestUser();
	const client = createAuthClient({
		plugins: [oauthProviderClient()],
		baseURL: authServerBaseUrl,
		fetchOptions: { customFetchImpl, headers },
	});

	it("signs the ID token with ML-DSA-65 and hashes at_hash with SHA-256", async () => {
		const oauthClient = await auth.api.adminCreateOAuthClient({
			headers,
			body: {
				redirect_uris: [redirectUri],
				application_type: "native",
				skip_consent: true,
			},
		});
		const codeVerifier = generateRandomString(32);
		const url = await createAuthorizationURL({
			id: "test",
			options: {
				clientId: oauthClient.client_id,
				clientSecret: oauthClient.client_secret,
				redirectURI: redirectUri,
			},
			redirectURI: "",
			authorizationEndpoint: `${authServerBaseUrl}/api/auth/oauth2/authorize`,
			state: "s",
			scopes: ["openid"],
			codeVerifier,
		});
		let location = "";
		await client.$fetch(url.toString(), {
			onError(ctx) {
				location = ctx.response.headers.get("Location") || "";
			},
		});
		const code = new URL(location).searchParams.get("code")!;
		const { body, headers: reqHeaders } = await authorizationCodeRequest({
			authentication: "basic",
			code,
			codeVerifier,
			redirectURI: redirectUri,
			options: {
				clientId: oauthClient.client_id,
				clientSecret: oauthClient.client_secret,
				redirectURI: redirectUri,
			},
		});
		const tokens = (
			await client.$fetch<{ access_token: string; id_token: string }>(
				"/oauth2/token",
				{ method: "POST", body: body.toString(), headers: reqHeaders },
			)
		).data!;

		const header = decodeProtectedHeader(tokens.id_token);
		const jwks = await auth.api.getJwks();
		await jwtVerify(tokens.id_token, createLocalJWKSet(jwks as any));
		const atHash = decodeJwt(tokens.id_token).at_hash;

		const sha256 = createHash("sha256").update(tokens.access_token).digest();
		const shake = createHash("shake256", { outputLength: 64 })
			.update(tokens.access_token)
			.digest();
		const sha256Half = base64url.encode(sha256.subarray(0, 16));
		const shakeHalf = base64url.encode(shake.subarray(0, 32));
		console.log(
			JSON.stringify({ alg: header.alg, atHash, sha256Half, shakeHalf }),
		);
		const metadata = await auth.api.getOpenIdConfig();
		console.log(
			"id_token_signing_alg_values_supported",
			JSON.stringify(metadata.id_token_signing_alg_values_supported),
		);
		expect(header.alg).toBe("ML-DSA-65");
		expect(atHash).toBe(sha256Half);
		expect(atHash).not.toBe(shakeHalf);
	});
});
