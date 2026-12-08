import { expect, test } from "@playwright/test";

import {
  readDemoSession,
  registerScenario,
  signInToScenario,
} from "./scenario-flow.mts";

const HEADER_BUDGET = 8192;

test("Bank and Wine complete their OIDC sign-in callbacks", async ({
  page,
  request,
}) => {
  await registerScenario(request, "bank");
  await registerScenario(request, "wine");
  const pqEnabled = ["true", "1"].includes(
    process.env.PQ_SIGNING_ENABLED ?? ""
  );
  async function signIn(id: string, button: string, hashBytes: number) {
    const provider = `zentity-${id}`;
    const callback = page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === `/api/auth/callback/${provider}`
    );
    await signInToScenario(page, { path: `/${id}`, signInButtonName: button });
    const response = await callback;
    const cookieBytes = (await response.headerValues("set-cookie")).reduce(
      (total, value) => total + Buffer.byteLength(value),
      0
    );
    expect(cookieBytes).toBeGreaterThan(0);
    expect(cookieBytes).toBeLessThan(HEADER_BUDGET);
    console.log(`${id} callback set_cookie_value_bytes=${cookieBytes}`);
    const profile = (await readDemoSession(page))?.user?.claims?.[provider];
    if (
      typeof profile?.sub !== "string" ||
      typeof profile.at_hash !== "string"
    ) {
      throw new Error(
        `The ${id} callback did not save the verified ID token claims`
      );
    }
    expect(Buffer.from(profile.at_hash, "base64url")).toHaveLength(hashBytes);
    return profile.sub;
  }
  const bankSubject = await signIn("bank", "Member Access", 16);
  const wineSubject = await signIn(
    "wine",
    "Verify Age Anonymously",
    pqEnabled ? 32 : 16
  );
  expect(wineSubject).not.toBe(bankSubject);
});
