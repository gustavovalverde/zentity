import type { DBAdapter } from "@better-auth/core/db/adapter";

import {
  getRequestStateAsyncLocalStorage,
  type RequestStateWeakMap,
} from "@better-auth/core/context";
import { APIError } from "better-auth";
import { isAPIError } from "better-auth/api";
import { sql } from "drizzle-orm";
import { decodeJwt } from "jose";
import { z } from "zod";

import { db } from "@/lib/db/connection";
import { isoTimestampNow } from "@/lib/db/schema/auth";

const secondsPerDay = 24 * 60 * 60;
const defaultLifetimeSeconds = 365 * secondsPerDay;
const credentialResponse = z.object({
  credentials: z.tuple([z.object({ credential: z.string() })]),
});

interface StatusEntry {
  statusListId: string;
  statusListIndex: number;
  userId: string;
}

const boundEvidence = new WeakMap<
  RequestStateWeakMap,
  { expiryCap: number; statusEntry: StatusEntry }
>();
let requestStateStorage:
  | Awaited<ReturnType<typeof getRequestStateAsyncLocalStorage>>
  | undefined;

function getBoundEvidence() {
  const request = requestStateStorage?.getStore();
  return request && boundEvidence.get(request);
}

export function credentialEvidenceChanged() {
  return new APIError(
    "BAD_REQUEST",
    {
      error: "credential_request_denied",
      error_description:
        "Credential evidence changed. Request a new credential.",
    },
    { "Cache-Control": "no-store", Pragma: "no-cache" }
  );
}

export function floorCredentialExpiry(
  documentDeadline: string | null | undefined,
  humanityDeadline: string | null | undefined
): number {
  return (
    Math.floor(
      Math.min(
        documentDeadline
          ? Date.parse(documentDeadline)
          : Number.POSITIVE_INFINITY,
        humanityDeadline
          ? Date.parse(humanityDeadline)
          : Number.POSITIVE_INFINITY
      ) /
        (secondsPerDay * 1000)
    ) * secondsPerDay
  );
}

export async function recordCredentialExpiryCap(
  expiryCap: number,
  statusEntry: StatusEntry
): Promise<void> {
  requestStateStorage ??= await getRequestStateAsyncLocalStorage();
  const request = requestStateStorage.getStore();
  if (!(request && Number.isFinite(expiryCap))) {
    throw credentialEvidenceChanged();
  }
  boundEvidence.set(request, { expiryCap, statusEntry });
}

export function getCredentialExpiryCap(): number | undefined {
  return getBoundEvidence()?.expiryCap;
}

export async function readCredentialDatabaseClock(): Promise<number> {
  const { now } = await db.get<{ now: string }>(
    sql`select ${isoTimestampNow} as now`
  );
  const time = Date.parse(now);
  if (!Number.isFinite(time)) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Invalid database time for credential issuance",
    });
  }
  return time;
}

export async function checkCredentialResponse(
  returned: unknown,
  adapter: DBAdapter
): Promise<void> {
  const evidence = getBoundEvidence();
  if (!evidence || isAPIError(returned)) {
    return;
  }
  try {
    const response = credentialResponse.safeParse(returned);
    if (response.success) {
      const [jwt] = response.data.credentials[0].credential.split("~", 1);
      const { iat, exp } = decodeJwt(jwt ?? "");
      if (
        iat !== undefined &&
        exp === Math.min(iat + defaultLifetimeSeconds, evidence.expiryCap) &&
        exp * 1000 > (await readCredentialDatabaseClock())
      ) {
        return;
      }
    }
    throw credentialEvidenceChanged();
  } catch (error) {
    const { userId, statusListId, statusListIndex } = evidence.statusEntry;
    await adapter.delete({
      model: "oidc4vciIssuedCredential",
      where: [
        { field: "userId", value: userId },
        { field: "statusListId", value: statusListId },
        { field: "statusListIndex", value: statusListIndex },
      ],
    });
    throw error;
  }
}
