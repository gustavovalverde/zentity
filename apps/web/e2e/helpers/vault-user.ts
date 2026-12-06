import { createHash, randomUUID } from "node:crypto";

import { BackendType, Barretenberg } from "@aztec-foundation/bb.js";
import { createClient } from "@libsql/client";
import { encode } from "@msgpack/msgpack";
import { type APIRequestContext, type Page, request } from "@playwright/test";
import { bytesToHex, numberToBytes } from "viem";

import { computeFheBundleFingerprint } from "../../src/lib/privacy/fhe/bundle-fingerprint";
import {
  deriveVaultSigningSeed,
  signWrapperChange,
  vaultSigningPublicKey,
} from "../../src/lib/privacy/secrets/wrapper-proof";
import {
  deriveBindingSecret,
  prepareBindingProofInputs,
} from "../../src/lib/privacy/zk/binding-secret";
import {
  HASH_TO_FIELD_INFO,
  hashToFieldHexFromHex,
} from "../../src/lib/privacy/zk/hash-to-field";
import { AuthMode } from "../../src/lib/privacy/zk/proof-types";
import { createE2EVaultSecret } from "../vault-secret-seed";
import {
  deriveOpaqueExportKey,
  ensureOpaquePasswordRegistration,
} from "./opaque-account";

async function expectOk(
  response: Awaited<ReturnType<APIRequestContext["post"]>>,
  label: string
) {
  if (!response.ok()) {
    throw new Error(`${label} failed: ${await response.text()}`);
  }
}

async function markEmailVerified(email: string) {
  const url =
    process.env.E2E_TURSO_DATABASE_URL ?? process.env.TURSO_DATABASE_URL;
  if (!url) {
    throw new Error("E2E database URL is not configured.");
  }
  const client = createClient({ url, timeout: 5000 });
  try {
    await client.execute({
      sql: 'UPDATE "user" SET emailVerified = 1 WHERE email = ?',
      args: [email],
    });
  } finally {
    client.close();
  }
}

async function vaultBindingCommitment(vaultKey: Uint8Array, userId: string) {
  const inputs = prepareBindingProofInputs(
    await deriveBindingSecret({
      authMode: AuthMode.VAULT,
      vaultKey,
      userId,
      documentHash: "0x00",
    })
  );
  const [secret, subject] = await Promise.all([
    hashToFieldHexFromHex(
      inputs.bindingSecretField,
      HASH_TO_FIELD_INFO.IDENTITY_BINDING_SECRET
    ),
    hashToFieldHexFromHex(
      inputs.userIdHashField,
      HASH_TO_FIELD_INFO.IDENTITY_USER_ID_HASH
    ),
  ]);
  const bb = await Barretenberg.new({
    backend: BackendType.Wasm,
    crsPath: process.env.BB_CRS_PATH ?? "/tmp/.bb-crs",
  });
  try {
    const { hash } = await bb.poseidon2Hash({
      inputs: [secret, subject].map((value) =>
        numberToBytes(BigInt(value), { size: 32 })
      ),
    });
    return bytesToHex(hash);
  } finally {
    await bb.destroy();
  }
}

export async function storeVaultSecret(
  api: APIRequestContext,
  params: Parameters<typeof createE2EVaultSecret>[0] & {
    bundleFingerprint?: string;
    credentialVersion?: string;
    vaultRootId?: string;
  }
): Promise<Uint8Array> {
  const { dek, envelope, wrapper } = await createE2EVaultSecret(params);

  const rootId = params.vaultRootId ?? params.secretId;
  const seed = await deriveVaultSigningSeed(
    params.wrapWith.type === "vault" ? params.wrapWith.vaultKey : dek,
    rootId
  );
  const blobHash = createHash("sha256")
    .update(envelope.encryptedBlob)
    .digest("hex");
  const proof = await signWrapperChange(
    seed,
    {
      secretId: params.secretId,
      rootId,
      secretType: params.secretType,
      blobHash,
      ...wrapper,
    },
    {
      expectedVersion: 0,
      credentialVersion: params.credentialVersion ?? rootId,
    }
  );

  await expectOk(
    await api.post("/api/secrets/blob", {
      data: Buffer.from(envelope.encryptedBlob),
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Secret-Id": params.secretId,
        "X-Secret-Type": String(params.secretType),
      },
    }),
    `${params.secretType} blob upload`
  );

  await expectOk(
    await api.post("/api/trpc/secrets.storeSecret", {
      data: {
        secretId: params.secretId,
        secretType: params.secretType,
        bundleFingerprint: params.bundleFingerprint,
        vaultSigningPublicKey:
          params.secretType === "fhe_keys"
            ? await vaultSigningPublicKey(seed)
            : undefined,
        proof,
        credentialBindingCommitment:
          params.secretType === "fhe_keys"
            ? await vaultBindingCommitment(dek, params.userId)
            : undefined,
        vaultRootId: params.vaultRootId,
        blobRef: createHash("sha256").update(params.secretId).digest("hex"),
        blobHash,
        blobSize: envelope.encryptedBlob.byteLength,
        wrappedDek: wrapper.wrappedDek,
        credentialId: wrapper.credentialId,
        kekSource: wrapper.kekSource,
        metadata: {
          envelopeFormat: envelope.envelopeFormat,
        },
      },
    }),
    `${params.secretType} store`
  );

  return dek;
}

/**
 * Create a verified-email user who signs in with an OPAQUE password and whose
 * vault (FHE key root plus a profile naming `firstName`) is wrapped for that
 * password. Leaves the page's browser context signed in.
 */
export async function createPasswordVaultUser(
  page: Page,
  params: { firstName: string }
): Promise<{ email: string; password: string }> {
  const baseURL = new URL(
    process.env.PLAYWRIGHT_TEST_BASE_URL ?? "http://localhost:3100"
  ).origin;
  const api = await request.newContext({
    baseURL,
    extraHTTPHeaders: { Origin: baseURL, "Content-Type": "application/json" },
  });
  const email = `vault-${randomUUID()}@example.com`;
  const password = `Vault-${randomUUID()}`;

  await expectOk(
    await api.post("/api/auth/sign-up/email", {
      data: { email, password, name: params.firstName },
    }),
    "Sign-up"
  );
  await markEmailVerified(email);
  await expectOk(
    await api.post("/api/auth/sign-in/email", {
      data: { email, password },
    }),
    "Sign-in"
  );
  await ensureOpaquePasswordRegistration(api, password);
  const { exportKey, credentialVersion } = await deriveOpaqueExportKey(
    api,
    password
  );

  const session = (await (await api.get("/api/auth/get-session")).json()) as {
    user?: { id?: string };
  };
  const userId = session.user?.id;
  if (!userId) {
    throw new Error("Seeded user has no session.");
  }

  const vaultRootId = randomUUID();
  const publicKey = new Uint8Array(32);
  const serverKey = new Uint8Array(32);
  const vaultKey = await storeVaultSecret(api, {
    secretId: vaultRootId,
    bundleFingerprint: await computeFheBundleFingerprint({
      publicKey,
      serverKey,
    }),
    secretType: "fhe_keys",
    userId,
    envelopeFormat: "msgpack",
    plaintext: encode({
      clientKey: new Uint8Array(32),
      publicKey,
      serverKey,
      createdAt: new Date().toISOString(),
    }),
    wrapWith: { type: "opaque", exportKey },
    credentialVersion,
  });

  await storeVaultSecret(api, {
    secretId: randomUUID(),
    secretType: "profile",
    vaultRootId,
    userId,
    envelopeFormat: "json",
    plaintext: new TextEncoder().encode(
      JSON.stringify({
        firstName: params.firstName,
        updatedAt: new Date().toISOString(),
      })
    ),
    wrapWith: { type: "vault", vaultKey },
  });

  await page.context().addCookies((await api.storageState()).cookies);
  await api.dispose();
  return { email, password };
}
