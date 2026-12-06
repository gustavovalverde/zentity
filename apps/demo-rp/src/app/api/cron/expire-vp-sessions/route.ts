import { constantTimeEqual } from "better-auth/crypto";
import { env } from "@/lib/env";
import { eraseExpiredVpKeys } from "@/lib/oid4vp";

export async function GET(request: Request) {
  if (
    !(
      env.CRON_SECRET &&
      constantTimeEqual(
        request.headers.get("authorization") ?? "",
        `Bearer ${env.CRON_SECRET}`
      )
    )
  ) {
    return new Response(null, { status: 401 });
  }
  await eraseExpiredVpKeys();
  return new Response(null, { status: 204 });
}
