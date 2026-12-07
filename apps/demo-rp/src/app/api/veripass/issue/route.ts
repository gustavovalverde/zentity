import { createDpopClient, requestTokenEndpoint } from "@zentity/sdk/rp";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { headers } from "next/headers";
import { NextResponse } from "next/server";

import { getAuth } from "@/lib/auth";
import { env } from "@/lib/env";

interface CredentialOffer {
  credential_configuration_ids: string[];
  credential_issuer: string;
  grants: {
    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
      "pre-authorized_code": string;
    };
  };
}

async function parseOfferUri(
  raw: string,
  issuer: string
): Promise<CredentialOffer> {
  const trimmed = raw.trim();

  if (trimmed.startsWith("{")) {
    return JSON.parse(trimmed);
  }

  const url = new URL(
    trimmed.replace("openid-credential-offer://", "https://dummy/")
  );
  const params = url.searchParams;

  const inlineOffer = params.get("credential_offer");
  if (inlineOffer) {
    return JSON.parse(inlineOffer);
  }

  const offerUri = params.get("credential_offer_uri");
  if (offerUri) {
    const offerUrl = new URL(offerUri);
    const offerEndpoint = new URL(`${issuer}/oidc4vci/credential-offer`);
    if (
      offerUrl.origin !== offerEndpoint.origin ||
      offerUrl.pathname !== offerEndpoint.pathname
    ) {
      throw new Error("Offer URL does not belong to the configured issuer");
    }
    const res = await fetch(offerUrl, { redirect: "error" });
    if (!res.ok) {
      throw new Error(`Failed to fetch offer: ${res.status}`);
    }
    return (await res.json()) as CredentialOffer;
  }

  throw new Error("Invalid credential offer URI");
}

export async function POST(request: Request) {
  const auth = await getAuth();
  const session = await auth.api.getSession({
    headers: await headers(),
  });
  if (!session) {
    return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  }

  const body = (await request.json()) as { offerUri?: string };
  if (!body.offerUri) {
    return NextResponse.json({ error: "Missing offerUri" }, { status: 400 });
  }

  const clientId = env.OIDC4VCI_WALLET_CLIENT_ID;
  const clientSecret = env.OIDC4VCI_WALLET_CLIENT_SECRET;
  if (!(clientId && clientSecret)) {
    return NextResponse.json(
      { error: "VeriPass wallet registration is not configured" },
      { status: 503 }
    );
  }

  const issuer = `${env.ZENTITY_URL}/api/auth`;
  try {
    const offer = await parseOfferUri(body.offerUri, issuer);

    if (offer.credential_issuer !== issuer || !offer.grants) {
      return NextResponse.json(
        { error: "Invalid credential offer" },
        { status: 400 }
      );
    }

    const grant =
      offer.grants["urn:ietf:params:oauth:grant-type:pre-authorized_code"];
    if (!grant?.["pre-authorized_code"]) {
      return NextResponse.json(
        { error: "Offer missing pre-authorized code grant" },
        { status: 400 }
      );
    }

    // Create ephemeral DPoP client for this issuance session
    const dpop = await createDpopClient();

    const tokenUrl = `${issuer}/oauth2/token`;
    const credentialUrl = `${issuer}/oidc4vci/credential`;

    // 1. Exchange pre-authorized code for token (with DPoP)
    const { response: tokenRes, body: tokenBody } = await requestTokenEndpoint(
      { fetch: (url, init) => dpop.fetch(url, { ...init, redirect: "error" }) },
      tokenUrl,
      new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        "pre-authorized_code": grant["pre-authorized_code"],
      }),
      { clientId, clientSecret }
    );

    if (!tokenRes.ok) {
      return NextResponse.json(
        {
          error: `Token exchange failed: ${tokenRes.status} ${JSON.stringify(tokenBody ?? {})}`,
        },
        { status: 502 }
      );
    }

    const tokenData = (tokenBody ?? {}) as { access_token: string };

    // The proof must carry a fresh c_nonce from the Nonce Endpoint
    // (OID4VCI 1.0 §7).
    const nonceRes = await fetch(`${offer.credential_issuer}/oidc4vci/nonce`, {
      method: "POST",
    });
    const { c_nonce: cNonce } = (await nonceRes.json().catch(() => ({}))) as {
      c_nonce?: string;
    };
    if (!(nonceRes.ok && cNonce)) {
      return NextResponse.json(
        { error: `Nonce request failed: ${nonceRes.status}` },
        { status: 502 }
      );
    }

    // 2. Generate holder key pair (EdDSA / Ed25519)
    const { privateKey, publicKey } = await generateKeyPair("EdDSA", {
      extractable: true,
    });
    const holderPublicJwk = await exportJWK(publicKey);
    const holderPrivateJwk = await exportJWK(privateKey);

    // 3. Create proof JWT (OID4VCI 1.0 Appendix F.1)
    const proofJwt = await new SignJWT({ nonce: cNonce })
      .setProtectedHeader({
        alg: "EdDSA",
        typ: "openid4vci-proof+jwt",
        jwk: holderPublicJwk,
      })
      .setAudience(offer.credential_issuer)
      .setIssuedAt()
      .sign(privateKey);

    // 4. Request credential (with DPoP — credential endpoint requires it)
    const configId =
      offer.credential_configuration_ids[0] || "identity_verification";

    const credRes = await dpop.fetch(credentialUrl, {
      method: "POST",
      accessToken: tokenData.access_token,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        credential_configuration_id: configId,
        proofs: { jwt: [proofJwt] },
      }),
    });

    if (!credRes.ok) {
      const text = await credRes.text().catch(() => "");
      return NextResponse.json(
        { error: `Credential request failed: ${credRes.status} ${text}` },
        { status: 502 }
      );
    }

    const credRaw = (await credRes.json()) as Record<string, unknown>;
    const credential = (
      credRaw.credentials as Array<{ credential?: string }> | undefined
    )?.[0]?.credential;
    if (!credential) {
      return NextResponse.json(
        { error: "No credential in issuer response" },
        { status: 502 }
      );
    }

    return NextResponse.json({
      credential,
      issuer: offer.credential_issuer,
      holderPublicJwk,
      holderPrivateJwk,
    });
  } catch (e) {
    return NextResponse.json(
      { error: e instanceof Error ? e.message : "Issuance failed" },
      { status: 500 }
    );
  }
}
