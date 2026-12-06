// @vitest-environment jsdom

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const authClientMocks = vi.hoisted(() => ({
  getSession: vi.fn(),
  oauth2: {
    consent: vi.fn(),
  },
  opaque: {
    verifyPassword: vi.fn(),
  },
}));

vi.mock("@/lib/auth/auth-client", () => ({
  authClient: authClientMocks,
}));

const oauthPostLoginMocks = vi.hoisted(() => ({
  getSignedOAuthQuery: vi.fn(),
}));

vi.mock("@/lib/auth/oidc/oauth-post-login", () => ({
  getSignedOAuthQuery: oauthPostLoginMocks.getSignedOAuthQuery,
}));

const profileMocks = vi.hoisted(() => ({
  getStoredProfile: vi.fn(),
  getStoredProfileWithCredential: vi.fn(),
  resetProfileSecretCache: vi.fn(),
}));

vi.mock("@/lib/privacy/secrets/profile", () => ({
  getStoredProfile: profileMocks.getStoredProfile,
  getStoredProfileWithCredential: profileMocks.getStoredProfileWithCredential,
  resetProfileSecretCache: profileMocks.resetProfileSecretCache,
}));

vi.mock("sonner", () => ({
  toast: {
    error: vi.fn(),
    success: vi.fn(),
  },
}));

import { generateRecoveryKey } from "@/lib/privacy/credentials/recovery-key";

import { OAuthConsentClient } from "../consent-client";

const WALLET_BUTTON = /wallet/i;

describe("OAuthConsentClient identity hardening", () => {
  beforeEach(() => {
    vi.clearAllMocks();

    authClientMocks.getSession.mockResolvedValue({
      data: { user: { id: "u1" } },
    });
    oauthPostLoginMocks.getSignedOAuthQuery.mockReturnValue(
      "client_id=client-1&scope=openid%20identity.name&exp=9999999999&sig=test"
    );

    profileMocks.getStoredProfile.mockResolvedValue({
      firstName: "Ada",
      lastName: "Lovelace",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    profileMocks.getStoredProfileWithCredential.mockResolvedValue({
      firstName: "Ada",
      lastName: "Lovelace",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });
    globalThis.window.location.hash = "";

    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            intent_token: "intent-token",
            expires_at: Math.floor(Date.now() / 1000) + 120,
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          }
        )
      )
    );
  });

  it("keeps Allow disabled until fresh unlock and intent token are ready", async () => {
    render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "RP",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={[]}
        scopeParam="openid identity.name"
        securityBadgeInput={null}
      />
    );

    const allowButton = screen.getByRole("button", { name: "Allow" });
    expect(allowButton.hasAttribute("disabled")).toBe(true);
    expect(profileMocks.resetProfileSecretCache).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Unlock vault" }));

    await waitFor(() => {
      expect(profileMocks.getStoredProfile).toHaveBeenCalledTimes(1);
    });

    await waitFor(() => {
      expect(fetch).toHaveBeenCalledWith(
        "/api/oauth2/identity/intent",
        expect.objectContaining({
          method: "POST",
        })
      );
    });

    await waitFor(() => {
      expect(allowButton.hasAttribute("disabled")).toBe(false);
    });
  });

  it("waits for an explicit retry after identity intent preparation fails", async () => {
    vi.mocked(fetch).mockResolvedValue(
      new Response(JSON.stringify({ error: "Invalid OAuth query" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      })
    );

    render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "RP",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={[]}
        scopeParam="openid identity.name"
        securityBadgeInput={null}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: "Unlock vault" }));

    const retryButton = await screen.findByRole("button", {
      name: "Retry secure consent",
    });
    expect(fetch).toHaveBeenCalledTimes(1);

    fireEvent.click(retryButton);
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  });

  it("opens a recovery-key vault with the entered words", async () => {
    const recoveryKey = generateRecoveryKey();
    let entered: Uint8Array | null = null;
    profileMocks.getStoredProfileWithCredential.mockImplementationOnce(
      (credential: { type: string; recoveryKey: Uint8Array }) => {
        entered = credential.recoveryKey.slice();
        return Promise.resolve({ firstName: "Ada", lastName: "Lovelace" });
      }
    );

    render(
      <OAuthConsentClient
        authMode="recovery_key"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "RP",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={[]}
        scopeParam="openid identity.name"
        securityBadgeInput={null}
      />
    );

    expect(
      screen.getByText("Enter your recovery key to share your information.")
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: WALLET_BUTTON })).toBeNull();

    fireEvent.change(screen.getByLabelText("Recovery key"), {
      target: { value: recoveryKey.words.join(" ") },
    });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));

    await waitFor(() => {
      expect(profileMocks.getStoredProfileWithCredential).toHaveBeenCalledTimes(
        1
      );
    });
    expect(profileMocks.getStoredProfileWithCredential).toHaveBeenCalledWith(
      expect.objectContaining({ type: "recovery_key" })
    );
    expect(entered).toEqual(recoveryKey.key);
  });

  it("renders server-derived consent display metadata without recomputing it", () => {
    render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname="localhost"
        clientId="client-1"
        clientMeta={{
          name: "RP",
          icon: null,
          uri: null,
          metadataUrl: "http://localhost/metadata",
          redirectUris: ["http://127.0.0.1:54324/callback"],
        }}
        isLocalApp={true}
        optionalScopes={[]}
        scopeParam="openid"
        securityBadgeInput={{
          isPairwise: true,
          requiresDpop: true,
        }}
      />
    );

    expect(screen.getByText("localhost")).toBeTruthy();
    expect(
      screen.getByText(
        "Local app — authorization code delivered to a local application"
      )
    ).toBeTruthy();
    expect(screen.getByText("Unlinkable ID")).toBeTruthy();
  });

  it("uses a progressive form submit for non-identity consent", () => {
    render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "RP",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={[]}
        scopeParam="openid email"
        securityBadgeInput={null}
      />
    );

    const allowButton = screen.getByRole("button", { name: "Allow" });
    expect(allowButton.getAttribute("type")).toBe("submit");
    expect(allowButton.closest("form")?.getAttribute("action")).toBe(
      "/oauth/consent/submit"
    );
  });

  it("shows the agent bootstrap scopes as one line and grants them on Allow", () => {
    const { container } = render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "Local agent",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: ["http://127.0.0.1/callback"],
        }}
        isLocalApp
        optionalScopes={[]}
        scopeParam="openid email agent:host.register agent:session.register agent:session.revoke"
        securityBadgeInput={null}
      />
    );

    expect(
      screen.getAllByText("Register and manage this agent on your behalf")
    ).toHaveLength(1);
    expect(screen.queryByText("Register an agent host")).toBeNull();
    expect(screen.getAllByRole("listitem")).toHaveLength(2);

    const scopeInput = container.querySelector<HTMLInputElement>(
      'input[name="scope"]'
    );
    expect(scopeInput?.value.split(" ")).toEqual(
      expect.arrayContaining([
        "openid",
        "email",
        "agent:host.register",
        "agent:session.register",
        "agent:session.revoke",
      ])
    );
  });

  it("lets the user leave out optional agent bootstrap scopes with one checkbox", () => {
    const { container } = render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "Local agent",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={["agent:host.register", "agent:session.register"]}
        scopeParam="openid email agent:host.register agent:session.register"
        securityBadgeInput={null}
      />
    );

    const scopeValue = () =>
      container
        .querySelector<HTMLInputElement>('input[name="scope"]')
        ?.value.split(" ");
    const checkbox = screen.getByRole("checkbox", {
      name: "Register and manage this agent on your behalf",
    });
    expect(screen.getAllByRole("checkbox")).toHaveLength(1);
    expect(scopeValue()).not.toContain("agent:host.register");

    fireEvent.click(checkbox);
    expect(scopeValue()).toEqual(
      expect.arrayContaining(["agent:host.register", "agent:session.register"])
    );

    fireEvent.click(checkbox);
    expect(scopeValue()).not.toContain("agent:host.register");
    expect(scopeValue()).not.toContain("agent:session.register");
  });

  it("requires every agent bootstrap scope when the client marks only some optional", () => {
    const { container } = render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "Local agent",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={["agent:session.register"]}
        scopeParam="openid email agent:host.register agent:session.register"
        securityBadgeInput={null}
      />
    );

    expect(
      screen.getAllByText("Register and manage this agent on your behalf")
    ).toHaveLength(1);
    expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
    expect(
      container
        .querySelector<HTMLInputElement>('input[name="scope"]')
        ?.value.split(" ")
    ).toEqual(
      expect.arrayContaining(["agent:host.register", "agent:session.register"])
    );
  });

  it("warns about missing profile fields but stages the available subset", async () => {
    authClientMocks.oauth2.consent.mockResolvedValue({
      data: { redirect: true, url: "#oauth-return" },
    });
    oauthPostLoginMocks.getSignedOAuthQuery.mockReturnValue(
      "client_id=client-1&scope=openid%20identity.name%20identity.address%20identity.dob&exp=9999999999&sig=test"
    );
    profileMocks.getStoredProfile.mockResolvedValue({
      firstName: "Ada",
      lastName: "Lovelace",
      dateOfBirth: "1815-12-10",
      updatedAt: "2026-01-01T00:00:00.000Z",
    });

    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);

        if (url === "/api/oauth2/identity/intent") {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                intent_token: "intent-token",
                expires_at: Math.floor(Date.now() / 1000) + 120,
              }),
              {
                status: 200,
                headers: { "content-type": "application/json" },
              }
            )
          );
        }

        if (url === "/api/oauth2/identity/stage") {
          return Promise.resolve(
            new Response(JSON.stringify({ staged: true }), {
              status: 200,
              headers: { "content-type": "application/json" },
            })
          );
        }

        if (url === "/api/oauth2/identity/unstage") {
          return Promise.resolve(
            new Response(JSON.stringify({ cleared: true }), {
              status: 200,
              headers: { "content-type": "application/json" },
            })
          );
        }

        throw new Error(`Unexpected fetch: ${url}`);
      })
    );

    render(
      <OAuthConsentClient
        authMode="passkey"
        clientHostname={null}
        clientId="client-1"
        clientMeta={{
          name: "RP",
          icon: null,
          uri: null,
          metadataUrl: null,
          redirectUris: null,
        }}
        isLocalApp={false}
        optionalScopes={[]}
        scopeParam="openid identity.name identity.address identity.dob"
        securityBadgeInput={null}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: "Unlock vault" }));

    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain(
        "Residential address"
      );
    });

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Allow" }).hasAttribute("disabled")
      ).toBe(false);
    });

    fireEvent.click(screen.getByRole("button", { name: "Allow" }));

    await waitFor(() => {
      expect(fetch).toHaveBeenCalledWith(
        "/api/oauth2/identity/stage",
        expect.objectContaining({
          method: "POST",
        })
      );
    });

    await waitFor(() => {
      expect(authClientMocks.oauth2.consent).toHaveBeenCalled();
    });
  });
});
