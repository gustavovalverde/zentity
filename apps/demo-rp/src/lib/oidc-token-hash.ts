import { shake256 } from "@noble/hashes/sha3.js";
import { base64url, type CryptoKey } from "jose";

const SHA2_PARAMETERS = [
  { bits: 256, curve: "P-256", hash: "SHA-256" },
  { bits: 384, curve: "P-384", hash: "SHA-384" },
  { bits: 512, curve: "P-521", hash: "SHA-512" },
] as const;

function tokenDigest(alg: string, key: CryptoKey) {
  const {
    name,
    hash,
    namedCurve,
  }: KeyAlgorithm & {
    hash?: KeyAlgorithm;
    namedCurve?: string;
  } = key.algorithm;

  for (const match of SHA2_PARAMETERS) {
    if (
      (name === "ECDSA" &&
        alg === `ES${match.bits}` &&
        namedCurve === match.curve) ||
      (name === "RSASSA-PKCS1-v1_5" &&
        alg === `RS${match.bits}` &&
        hash?.name === match.hash) ||
      (name === "RSA-PSS" &&
        alg === `PS${match.bits}` &&
        hash?.name === match.hash)
    ) {
      return match.hash;
    }
  }

  if (alg === name || alg === "EdDSA") {
    if (name === "Ed25519") {
      return "SHA-512";
    }
    if (name === "Ed448") {
      return 114;
    }
  }
  if (alg === name && ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].includes(name)) {
    return 64;
  }
  throw new Error(
    `Unsupported ID token at_hash signing algorithm or key: ${alg}`
  );
}

async function shakeDigest(input: Uint8Array<ArrayBuffer>, bytes: number) {
  const algorithm = { name: "cSHAKE256", outputLength: bytes * 8 };
  try {
    return new Uint8Array(await crypto.subtle.digest(algorithm, input));
  } catch (error) {
    if (error instanceof Error && error.name === "NotSupportedError") {
      return shake256(input, { dkLen: bytes });
    }
    throw error;
  }
}

export async function validateAtHash(
  accessToken: string,
  atHash: unknown,
  alg: string,
  key: CryptoKey
) {
  const digest = tokenDigest(alg, key);
  const input = new TextEncoder().encode(accessToken);
  if (input.length !== accessToken.length || typeof atHash !== "string") {
    throw new Error("Invalid ID token at_hash input");
  }
  const hash =
    typeof digest === "number"
      ? await shakeDigest(input, digest)
      : new Uint8Array(await crypto.subtle.digest(digest, input));
  if (atHash !== base64url.encode(hash.subarray(0, hash.length / 2))) {
    throw new Error("ID token at_hash mismatch");
  }
}
