import { LibsqlError } from "@libsql/client";
import { DrizzleQueryError } from "drizzle-orm";
import { expect, it } from "vitest";

import { isSqliteWriteContention } from "@/lib/db/errors";

it("classifies a remote Hrana transaction-busy response as write contention", () => {
  const response = Object.assign(new Error("transaction is busy"), {
    code: "TRANSACTION_BUSY",
  });
  const remote = new LibsqlError(
    response.message,
    response.code,
    undefined,
    undefined,
    response
  );
  expect(isSqliteWriteContention(remote)).toBe(true);
  expect(
    isSqliteWriteContention(
      new DrizzleQueryError("BEGIN IMMEDIATE", [], remote)
    )
  ).toBe(true);
});
