import type { GenericEndpointContext } from "@better-auth/core";
import { importJWK, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { getTestInstance } from "../../test-utils/test-instance";
import { jwt } from ".";
import { signJWT } from "./sign";
import type { Jwk, JwtOptions } from "./types";
import { generateExportedKeyPair } from "./utils";

async function row(id: string, alg: "ML-DSA-65" | "ES384" | "EdDSA", withAlg: boolean): Promise<Jwk> {
	const { publicWebKey, privateWebKey } = await generateExportedKeyPair({
		jwks: { keyPairConfig: { alg } as never },
	});
	return {
		id,
		publicKey: JSON.stringify(publicWebKey),
		privateKey: JSON.stringify(privateWebKey),
		createdAt: new Date(),
		...(withAlg ? { alg } : {}),
	};
}

describe("review repro: alg-less AKP and P-384 rows in a custom keyring", async () => {
	const keyring = [
		await row("eddsa", "EdDSA", true),
		await row("mldsa", "ML-DSA-65", false),
		await row("p384", "ES384", false),
	];
	const options: JwtOptions = {
		jwks: { disablePrivateKeyEncryption: true },
		adapter: { getJwks: async () => keyring },
	};
	const { auth } = await getTestInstance({ plugins: [jwt(options)], logger: { level: "error" } });
	const ctx = { context: await auth.$context } as unknown as GenericEndpointContext;
	const payload = { sub: "u1", iat: Math.floor(Date.now() / 1000) };

	it("JWKS", async () => {
		const { keys } = await auth.api.getJwks();
		console.log(JSON.stringify(keys.map((k) => ({ kid: k.kid, kty: k.kty, crv: k.crv, alg: k.alg }))));
	});
	for (const id of ["mldsa", "p384"]) {
		it(`sign with kid ${id}`, async () => {
			const r = await signJWT(ctx, { options, payload, signingKeyId: id }).then(
				() => "ok",
				(e) => `${e.name}: ${e.message}`,
			);
			console.log(id, "sign by kid ->", r);
		});
	}
	it("sign pinned ML-DSA-65 / ES384", async () => {
		for (const alg of ["ML-DSA-65", "ES384"] as const) {
			const r = await signJWT(ctx, { options, payload, signingAlgorithm: alg }).then(
				() => "ok",
				(e) => `${e.name}: ${e.message.slice(0, 80)}`,
			);
			console.log(alg, "pinned ->", r);
		}
	});
	it("verify tokens signed by the alg-less keys", async () => {
		for (const [id, alg] of [["mldsa", "ML-DSA-65"], ["p384", "ES384"]] as const) {
			const k = keyring.find((x) => x.id === id)!;
			const priv = await importJWK(JSON.parse(k.privateKey), alg);
			const token = await new SignJWT({ sub: "u1" })
				.setProtectedHeader({ alg, kid: id })
				.setIssuedAt()
				.setIssuer("http://localhost:3000")
				.setAudience("http://localhost:3000")
				.setExpirationTime("5m")
				.sign(priv);
			const out = await auth.api.verifyJWT({ body: { token } }).then((r) => JSON.stringify(r), (e) => `${e.name}: ${e.message}`);
			console.log(id, "verify ->", out);
		}
		expect(true).toBe(true);
	});
});
