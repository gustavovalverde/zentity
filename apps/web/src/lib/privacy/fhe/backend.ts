import "server-only";

import { createHmac } from "node:crypto";
import { gzipSync } from "node:zlib";

import { decode, encode } from "@msgpack/msgpack";

import { env } from "@/env";
import {
  fetchWithTimeout,
  HttpError,
  isTimeoutError,
  safeReadBodyText,
} from "@/lib/http/fetch";
import {
  recordFheDuration,
  recordFhePayloadBytes,
} from "@/lib/observability/metrics";
import { hashIdentifier, withSpan } from "@/lib/observability/telemetry";

function getInternalServiceAuthHeaders(
  requestId?: string,
  flowId?: string
): Record<string, string> {
  const token = env.INTERNAL_SERVICE_TOKEN;
  const headers: Record<string, string> = {};
  if (token) {
    headers["X-Zentity-Internal-Token"] = token;
  }
  if (requestId) {
    headers["X-Request-Id"] = requestId;
  }
  if (flowId) {
    headers["X-Zentity-Flow-Id"] = flowId;
  }
  return headers;
}

type FheOperation =
  | "register_key"
  | "encrypt_batch"
  | "encrypt_dob_days"
  | "encrypt_compliance_level"
  | "verify_age_from_dob";

export class FheServiceError extends Error {
  readonly operation: FheOperation;
  readonly kind: "http" | "timeout" | "network" | "unknown";
  readonly status?: number | undefined;
  readonly bodyText?: string | undefined;

  constructor(args: {
    operation: FheOperation;
    message: string;
    kind: "http" | "timeout" | "network" | "unknown";
    status?: number;
    bodyText?: string;
  }) {
    super(args.message);
    this.name = "FheServiceError";
    this.operation = args.operation;
    this.kind = args.kind;
    this.status = args.status;
    this.bodyText = args.bodyText;
  }
}

interface FetchMsgpackOptions extends RequestInit {
  timeoutMs?: number;
}

async function fetchMsgpack<T>(
  url: string,
  payload: unknown,
  init?: FetchMsgpackOptions
): Promise<T> {
  const { timeoutMs = 60_000, ...fetchInit } = init ?? {};

  const encoded = payload instanceof Uint8Array ? payload : encode(payload);
  const compressed = gzipSync(encoded);

  const response = await fetchWithTimeout(
    url,
    { ...fetchInit, body: compressed },
    timeoutMs
  );

  if (!response.ok) {
    const bodyText = await safeReadBodyText(response);
    throw new HttpError({
      message: `Request failed: ${response.status} ${response.statusText}`,
      status: response.status,
      statusText: response.statusText,
      url,
      bodyText,
    });
  }

  // fetch already undoes the response's Content-Encoding.
  const bytes = new Uint8Array(await response.arrayBuffer());

  try {
    return decode(bytes) as T;
  } catch {
    const bodyText = new TextDecoder().decode(bytes);
    throw new HttpError({
      message: "Invalid msgpack response",
      status: response.status,
      statusText: response.statusText,
      url,
      bodyText,
    });
  }
}

async function withFheError<T>(
  operation: FheOperation,
  run: () => Promise<T>
): Promise<T> {
  const start = performance.now();
  try {
    const result = await run();
    recordFheDuration(performance.now() - start, {
      operation,
      result: "ok",
    });
    return result;
  } catch (error) {
    const durationMs = performance.now() - start;
    if (error instanceof FheServiceError) {
      recordFheDuration(durationMs, {
        operation,
        result: "error",
        error_kind: error.kind,
      });
      throw error;
    }
    if (error instanceof HttpError) {
      recordFheDuration(durationMs, {
        operation,
        result: "error",
        error_kind: "http",
      });
      throw new FheServiceError({
        operation,
        message: error.message,
        kind: "http",
        status: error.status,
        bodyText: error.bodyText,
      });
    }
    if (isTimeoutError(error)) {
      recordFheDuration(durationMs, {
        operation,
        result: "error",
        error_kind: "timeout",
      });
      throw new FheServiceError({
        operation,
        message: error.message,
        kind: "timeout",
      });
    }
    if (error instanceof Error) {
      recordFheDuration(durationMs, {
        operation,
        result: "error",
        error_kind: "network",
      });
      throw new FheServiceError({
        operation,
        message: error.message,
        kind: "network",
      });
    }
    recordFheDuration(durationMs, {
      operation,
      result: "error",
      error_kind: "unknown",
    });
    throw new FheServiceError({
      operation,
      message: "Unknown FHE service error",
      kind: "unknown",
    });
  }
}

interface FheBatchEncryptResponse {
  complianceLevelCiphertext?: Uint8Array | null;
  /** Encrypted DOB days (days since 1900-01-01, UTC) */
  dobDaysCiphertext?: Uint8Array | null;
  livenessScoreCiphertext?: Uint8Array | null;
}

interface FheRegisterKeyResult {
  keyId: string;
}

function buildMsgpackHeaders(
  extra: Record<string, string> = {}
): Record<string, string> {
  return {
    "Content-Type": "application/msgpack",
    "Content-Encoding": "gzip",
    Accept: "application/msgpack",
    "Accept-Encoding": "gzip",
    ...extra,
  };
}

export function encryptBatchFhe(args: {
  keyId: string;
  /** Full DOB as days since 1900-01-01 (UTC) */
  dobDays?: number | undefined;
  complianceLevel?: number | undefined;
  livenessScore?: number | undefined;
  requestId?: string | undefined;
  flowId?: string | undefined;
}): Promise<FheBatchEncryptResponse> {
  const url = `${env.FHE_SERVICE_URL}/encrypt-batch`;
  const payload = {
    keyId: args.keyId,
    dobDays: args.dobDays,
    complianceLevel: args.complianceLevel,
    livenessScore: args.livenessScore,
  };
  const encoded = encode(payload);
  const payloadBytes = encoded.byteLength;
  recordFhePayloadBytes(payloadBytes, { operation: "encrypt_batch" });
  return withFheError("encrypt_batch", () =>
    withSpan(
      "fhe.encrypt_batch",
      {
        "fhe.operation": "encrypt_batch",
        "fhe.request_bytes": payloadBytes,
        "fhe.key_id_hash": hashIdentifier(args.keyId),
      },
      () =>
        fetchMsgpack<FheBatchEncryptResponse>(url, encoded, {
          method: "POST",
          headers: buildMsgpackHeaders(
            getInternalServiceAuthHeaders(args.requestId, args.flowId)
          ),
        })
    )
  );
}

export function registerFheKey(args: {
  keyId: string;
  bundleFingerprint: string;
  reservationExpiresAt: number;
  serverKey: Uint8Array;
  publicKey: Uint8Array;
  requestId?: string | undefined;
  flowId?: string | undefined;
}): Promise<FheRegisterKeyResult> {
  const url = `${env.FHE_SERVICE_URL}/keys/register`;
  const { reservationExpiresAt } = args;
  const token = env.INTERNAL_SERVICE_TOKEN;
  if (!token) {
    throw new Error("INTERNAL_SERVICE_TOKEN is required to register FHE keys.");
  }
  const reservation = createHmac("sha256", token)
    .update(`zentity-fhe-registration-v1
${args.keyId}
${reservationExpiresAt}
${args.bundleFingerprint}`)
    .digest("hex");
  const payload = {
    keyId: args.keyId,
    bundleFingerprint: args.bundleFingerprint,
    reservationExpiresAt,
    reservation,
    serverKey: args.serverKey,
    publicKey: args.publicKey,
  };
  const encoded = encode(payload);
  const payloadBytes = encoded.byteLength;
  const serverKeyBytes = args.serverKey.byteLength;
  const publicKeyBytes = args.publicKey.byteLength;
  recordFhePayloadBytes(payloadBytes, { operation: "register_key" });
  return withFheError("register_key", () =>
    withSpan(
      "fhe.register_key",
      {
        "fhe.operation": "register_key",
        "fhe.request_bytes": payloadBytes,
        "fhe.server_key_bytes": serverKeyBytes,
        "fhe.public_key_bytes": publicKeyBytes,
      },
      () =>
        fetchMsgpack<FheRegisterKeyResult>(url, encoded, {
          method: "POST",
          headers: buildMsgpackHeaders(
            getInternalServiceAuthHeaders(args.requestId, args.flowId)
          ),
        })
    )
  );
}

export async function retireFheKey(keyId: string): Promise<void> {
  await fetchMsgpack(
    `${env.FHE_SERVICE_URL}/keys/retire`,
    { keyId },
    {
      method: "POST",
      timeoutMs: 5000,
      headers: buildMsgpackHeaders(getInternalServiceAuthHeaders()),
    }
  );
}
