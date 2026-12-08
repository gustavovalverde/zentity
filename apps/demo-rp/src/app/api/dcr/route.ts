import { createHash } from "node:crypto";
import { authenticateClientRequest } from "@zentity/sdk/rp";
import { NextResponse } from "next/server";
import { z } from "zod";
import { readDcrRegistration, saveDcrClientId } from "@/lib/dcr";
import { env } from "@/lib/env";
import {
  getRouteScenario,
  isRouteScenarioId,
  ROUTE_SCENARIO_IDS,
  type RouteScenarioId,
} from "@/scenarios/route-scenario-registry";

// Fixed PKCE challenge for the liveness probe. The probe never completes a flow;
// it only needs Zentity to reach the client_id check, which happens before any
// authorization code is issued, so a constant value is fine.
const PROBE_CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

function scenarioRedirectUri(scenarioId: RouteScenarioId): string {
  const scenario = getRouteScenario(scenarioId);
  return `${env.NEXT_PUBLIC_APP_URL}/api/auth/callback/${scenario.oauthProviderId}`;
}

/**
 * Zentity registers web clients only with HTTPS, non-loopback redirects and
 * refuses back-channel logout targets that are not publicly routable HTTPS.
 */
function isPublicHttpsOrigin(): boolean {
  const { hostname, protocol } = new URL(env.NEXT_PUBLIC_APP_URL);
  return (
    protocol === "https:" &&
    hostname !== "localhost" &&
    hostname !== "127.0.0.1" &&
    hostname !== "[::1]"
  );
}

/**
 * Confirm a cached client_id is still registered at Zentity.
 *
 * The pushed-authorization-request endpoint validates the client before issuing
 * a request_uri: an unknown client returns 400 `invalid_client`, a live client
 * returns 200 with a (short-lived, unused) request_uri. Unlike the authorize
 * endpoint, PAR answers in JSON, so it works reliably from a server-side fetch.
 * Any non-`invalid_client` outcome is treated as live, and a network failure is
 * treated as live too, so a transient Zentity hiccup never churns registrations.
 */
async function isClientLiveAtZentity(
  scenarioId: RouteScenarioId,
  clientId: string,
  clientSecret: string | null
): Promise<boolean> {
  try {
    const body = new URLSearchParams({
      response_type: "code",
      redirect_uri: scenarioRedirectUri(scenarioId),
      scope: "openid",
      code_challenge: PROBE_CODE_CHALLENGE,
      code_challenge_method: "S256",
      resource: env.ZENTITY_URL,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };
    await authenticateClientRequest(
      { clientId, ...(clientSecret ? { clientSecret } : {}) },
      body,
      headers,
      `${env.ZENTITY_URL}/api/auth/oauth2/par`
    );
    const response = await fetch(`${env.ZENTITY_URL}/api/auth/oauth2/par`, {
      method: "POST",
      headers,
      body,
    });
    if (response.ok) {
      return true;
    }
    const errorBody = (await response.json().catch(() => null)) as {
      error?: string;
    } | null;
    return errorBody?.error !== "invalid_client";
  } catch {
    return true;
  }
}

const CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";

function registrationBody(
  scenarioId: RouteScenarioId
): Record<string, unknown> {
  const scenario = getRouteScenario(scenarioId);
  const grantTypes = scenario.dcr.grantTypes ?? ["authorization_code"];
  const publicHttpsOrigin = isPublicHttpsOrigin();
  return {
    client_name: scenario.dcr.clientName,
    application_type: publicHttpsOrigin ? "web" : "native",
    redirect_uris: [scenarioRedirectUri(scenarioId)],
    post_logout_redirect_uris: [`${env.NEXT_PUBLIC_APP_URL}/${scenarioId}`],
    scope: scenario.dcr.requestedScopes,
    token_endpoint_auth_method: "client_secret_basic",
    grant_types: grantTypes,
    response_types: ["code"],
    ...(env.PQ_SIGNING_ENABLED && scenario.dcr.idTokenSigningAlgorithm
      ? { id_token_signed_response_alg: scenario.dcr.idTokenSigningAlgorithm }
      : {}),
    ...(publicHttpsOrigin
      ? {
          backchannel_logout_uri: `${env.NEXT_PUBLIC_APP_URL}/api/auth/backchannel-logout`,
        }
      : {}),
    rp_validity_notice_uri: `${env.NEXT_PUBLIC_APP_URL}/api/auth/validity`,
    // CIBA clients must advertise a token delivery mode; the provider rejects
    // bc-authorize otherwise. The demo agent polls the token endpoint.
    ...(grantTypes.includes(CIBA_GRANT_TYPE)
      ? { backchannel_token_delivery_mode: "poll" }
      : {}),
    ...(scenario.dcr.authorizationDetailsTypes
      ? { authorization_details_types: scenario.dcr.authorizationDetailsTypes }
      : {}),
  };
}

/** Hex SHA-256 of the body with sorted keys; its values hold no objects. */
function registrationFingerprint(body: Record<string, unknown>): string {
  const sorted = Object.fromEntries(
    Object.entries(body).sort(([a], [b]) => (a < b ? -1 : 1))
  );
  return createHash("sha256").update(JSON.stringify(sorted)).digest("hex");
}

async function registerScenarioClient(
  scenarioId: RouteScenarioId
): Promise<{ clientId: string; clientSecret: string }> {
  const body = registrationBody(scenarioId);
  const response = await fetch(`${env.ZENTITY_URL}/api/auth/oauth2/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    throw new Error(`DCR failed: ${await response.text()}`);
  }

  const result = (await response.json()) as {
    client_id?: string;
    client_secret?: string;
  };
  if (!result.client_id) {
    throw new Error("DCR failed: missing client_id in registration response");
  }
  if (!result.client_secret) {
    throw new Error(
      "DCR failed: missing client_secret in registration response"
    );
  }

  try {
    await saveDcrClientId(
      scenarioId,
      result.client_id,
      registrationFingerprint(body),
      result.client_secret
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to persist DCR client: ${message}`);
  }

  return { clientId: result.client_id, clientSecret: result.client_secret };
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const scenarioId = searchParams.get("scenarioId");

  if (!(scenarioId && isRouteScenarioId(scenarioId))) {
    return NextResponse.json(
      { error: "Invalid or missing scenarioId" },
      { status: 400 }
    );
  }

  const cached = await readDcrRegistration(scenarioId);
  if (!cached) {
    // Never registered: keep first-time registration an explicit user action.
    return NextResponse.json({ registered: false });
  }

  try {
    // Self-heal: re-register transparently when the cached client was
    // registered from an older body, or Zentity has forgotten it (e.g. its
    // database was reset), so the demo keeps working.
    const current =
      cached.registrationFingerprint ===
        registrationFingerprint(registrationBody(scenarioId)) &&
      (await isClientLiveAtZentity(
        scenarioId,
        cached.clientId,
        cached.clientSecret
      ));
    const clientId = current
      ? cached.clientId
      : await registerScenarioClient(scenarioId);
    return NextResponse.json({
      registered: true,
      client_id: typeof clientId === "string" ? clientId : clientId.clientId,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "DCR check failed";
    return NextResponse.json({ registered: false, error: message });
  }
}

const postSchema = z.object({
  scenarioId: z.enum(ROUTE_SCENARIO_IDS),
});

export async function POST(request: Request) {
  const parsed = postSchema.safeParse(await request.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid or missing scenarioId" },
      { status: 400 }
    );
  }

  try {
    const client = await registerScenarioClient(parsed.data.scenarioId);
    return NextResponse.json({
      client_id: client.clientId,
      redirect_uri: scenarioRedirectUri(parsed.data.scenarioId),
    });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown DCR registration error";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
