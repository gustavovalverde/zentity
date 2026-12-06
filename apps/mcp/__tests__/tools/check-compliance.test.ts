import { afterEach, describe, expect, it, vi } from "vitest";

const mockOAuthContext = {
  accessToken: "test-token",
  clientId: "test-client",
  dpopClient: {
    proofFor: vi.fn().mockResolvedValue("mock-proof"),
    fetch: (url: string | URL, init?: RequestInit) =>
      globalThis.fetch(url, init),
  },
  dpopKey: {
    privateJwk: { kty: "EC", crv: "P-256" },
    publicJwk: { kty: "EC", crv: "P-256" },
  },
};

const mockAuthContext = {
  oauth: mockOAuthContext,
};

vi.mock("../../src/config.js", () => ({
  config: {
    zentityUrl: "http://localhost:3000",
    mcpPublicUrl: "http://localhost:3200",
    port: 3200,
    transport: "stdio",
  },
}));

import { connectClient } from "../helpers/mcp-client.js";

describe("check_compliance", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const NETWORKS_PAYLOAD = {
    validityStatus: "verified",
    complianceTier: 3,
    networks: [
      {
        id: "sepolia",
        name: "Sepolia",
        chainId: 11_155_111,
        type: "fhevm",
        features: ["encrypted"],
        explorer: "https://sepolia.etherscan.io",
        identityRegistry: "0xregistry",
        complianceRules: null,
        attestation: {
          id: "att-1",
          status: "confirmed",
          txHash: "0xabc",
          blockNumber: 42,
          confirmedAt: "2026-03-10T12:00:00.000Z",
          errorMessage: null,
          explorerUrl: "https://sepolia.etherscan.io/tx/0xabc",
          walletAddress: "0xwallet",
        },
      },
      {
        id: "hardhat",
        name: "Hardhat",
        chainId: 31_337,
        type: "fhevm",
        features: [],
        explorer: null,
        identityRegistry: null,
        complianceRules: null,
        attestation: null,
      },
    ],
  };

  function mockNetworksResponse(data = NETWORKS_PAYLOAD) {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ result: { data } }), {
        status: 200,
      })
    );
  }

  it("maps the attestation networks payload to the tool output", async () => {
    mockNetworksResponse();

    const client = await connectClient({ auth: mockAuthContext });
    const result = await client.callTool({
      name: "check_compliance",
      arguments: {},
    });

    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toEqual({
      attested: true,
      transactionConfirmed: true,
      validityStatus: "verified",
      complianceTier: 3,
      lastAttestation: "2026-03-10T12:00:00.000Z",
      networks: [
        {
          id: "sepolia",
          name: "Sepolia",
          attested: true,
          transactionConfirmed: true,
          status: "confirmed",
          explorerUrl: "https://sepolia.etherscan.io/tx/0xabc",
        },
        {
          id: "hardhat",
          name: "Hardhat",
          attested: false,
          transactionConfirmed: false,
          status: null,
          explorerUrl: null,
        },
      ],
    });
  });

  it("filters to the requested network", async () => {
    mockNetworksResponse();

    const client = await connectClient({ auth: mockAuthContext });
    const result = await client.callTool({
      name: "check_compliance",
      arguments: { network: "hardhat" },
    });

    expect(result.structuredContent).toEqual({
      attested: false,
      transactionConfirmed: false,
      validityStatus: "verified",
      complianceTier: 3,
      lastAttestation: null,
      networks: [
        {
          id: "hardhat",
          name: "Hardhat",
          attested: false,
          transactionConfirmed: false,
          status: null,
          explorerUrl: null,
        },
      ],
    });
  });

  it("reports expired compliance separately from the confirmed transaction", async () => {
    mockNetworksResponse({
      ...NETWORKS_PAYLOAD,
      validityStatus: "stale",
      complianceTier: 0,
    });
    const client = await connectClient({ auth: mockAuthContext });
    const result = await client.callTool({
      name: "check_compliance",
      arguments: { network: "sepolia" },
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({
      attested: false,
      transactionConfirmed: true,
      validityStatus: "stale",
      complianceTier: 0,
      networks: [
        {
          id: "sepolia",
          attested: false,
          transactionConfirmed: true,
          status: "confirmed",
        },
      ],
    });
  });

  it("rejects an unknown network", async () => {
    mockNetworksResponse();

    const client = await connectClient({ auth: mockAuthContext });
    const result = await client.callTool({
      name: "check_compliance",
      arguments: { network: "mainnet" },
    });

    expect(result.isError).toBe(true);
    expect((result.content as Array<{ text: string }>)[0].text).toContain(
      "sepolia, hardhat"
    );
  });

  it("returns error on API failure", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("Server error", { status: 500 })
    );

    const client = await connectClient({ auth: mockAuthContext });
    const result = await client.callTool({
      name: "check_compliance",
      arguments: {},
    });

    expect(result.isError).toBe(true);
    expect((result.content as Array<{ text: string }>)[0].text).toContain(
      "500"
    );
  });
});
