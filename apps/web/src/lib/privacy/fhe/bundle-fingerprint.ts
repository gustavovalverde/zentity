import { bytesToHex } from "@/lib/privacy/primitives/symmetric";

/** Hash the two ordered SHA-256 digests to bind both parts of the public bundle. */
export async function computeFheBundleFingerprint(keys: {
  publicKey: Uint8Array;
  serverKey: Uint8Array;
}): Promise<string> {
  const [publicDigest, serverDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", keys.publicKey as Uint8Array<ArrayBuffer>),
    crypto.subtle.digest("SHA-256", keys.serverKey as Uint8Array<ArrayBuffer>),
  ]);
  const bundle = new Uint8Array(64);
  bundle.set(new Uint8Array(publicDigest));
  bundle.set(new Uint8Array(serverDigest), 32);
  return bytesToHex(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bundle))
  );
}
