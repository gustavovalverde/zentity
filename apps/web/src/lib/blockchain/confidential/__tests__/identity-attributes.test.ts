import type { EncryptResult } from "@zama-fhe/sdk";

import { describe, expect, it } from "vitest";

import {
  buildEncryptedIdentityAttributes,
  buildIdentityAttributeDecryptHandles,
  deriveDecryptedIdentityAttributes,
  resolveIdentityAttributeHandles,
} from "../identity-attributes";

const HANDLES = {
  complianceLevel: "0x03",
  isBlacklisted: "0x04",
} as const;

describe("buildEncryptedIdentityAttributes", () => {
  it("maps encrypt handles to attributes in registry order", () => {
    const encryptResult: EncryptResult = {
      encryptedValues: ["0x03", "0x04"],
      inputProof: "0xabcd",
    };

    expect(buildEncryptedIdentityAttributes(encryptResult)).toEqual({
      complianceLevel: "0x03",
      isBlacklisted: "0x04",
      inputProof: "0xabcd",
    });
  });

  it("throws naming the attribute whose handle is absent", () => {
    const encryptResult: EncryptResult = {
      encryptedValues: ["0x03"],
      inputProof: "0x01",
    };

    expect(() => buildEncryptedIdentityAttributes(encryptResult)).toThrow(
      "blacklist status"
    );
  });

  it("rejects an empty input proof even with both encrypted handles", () => {
    expect(() =>
      buildEncryptedIdentityAttributes({
        encryptedValues: [HANDLES.complianceLevel, HANDLES.isBlacklisted],
        inputProof: "0x",
      })
    ).toThrow("missing input proof");
  });
});

describe("resolveIdentityAttributeHandles", () => {
  it("returns every handle when all are present", () => {
    expect(resolveIdentityAttributeHandles(HANDLES)).toEqual(HANDLES);
  });

  it("returns null when any handle is missing", () => {
    expect(
      resolveIdentityAttributeHandles({
        complianceLevel: undefined,
        isBlacklisted: "0x04",
      })
    ).toBeNull();
  });
});

describe("buildIdentityAttributeDecryptHandles", () => {
  it("pairs each handle with the registry address in order", () => {
    const registryAddress = "0x000000000000000000000000000000000000dEaD";

    expect(
      buildIdentityAttributeDecryptHandles({
        attributeHandles: HANDLES,
        registryAddress,
      })
    ).toEqual([
      { encryptedValue: "0x03", contractAddress: registryAddress },
      { encryptedValue: "0x04", contractAddress: registryAddress },
    ]);
  });
});

describe("deriveDecryptedIdentityAttributes", () => {
  it("reads each clear value by its handle and coerces types", () => {
    expect(
      deriveDecryptedIdentityAttributes({
        attributeHandles: HANDLES,
        clearValues: { "0x03": 3n, "0x04": true },
      })
    ).toEqual({
      complianceLevel: 3,
      isBlacklisted: true,
    });
  });

  it("defaults absent clear values to zero and false", () => {
    expect(
      deriveDecryptedIdentityAttributes({
        attributeHandles: HANDLES,
        clearValues: {},
      })
    ).toEqual({
      complianceLevel: 0,
      isBlacklisted: false,
    });
  });
});
