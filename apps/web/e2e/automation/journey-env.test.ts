import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { createClient } from "@libsql/client";
import { afterEach, describe, expect, it } from "vitest";

import { resolveJourneyEnvironment } from "./journey-env";

const WEB_ROOT = resolve(import.meta.dirname, "..", "..");

const OIDC_ONLY_PATTERN = /E2E_OIDC_ONLY=true/;
const EXTERNAL_SERVER_PATTERN = /E2E_EXTERNAL_WEB_SERVER=true/;
const SEPOLIA_PATTERN = /E2E_SEPOLIA=true/;
const LOCAL_FILE_URL_PATTERN = /must be a local file: SQLite URL/;
const IN_MEMORY_PATTERN = /in-memory database/;
const ON_DISK_PATTERN = /on-disk local SQLite file/;
const DIRECTORY_PATTERN = /not a directory/;
const DEV_DB_PATTERN = /development database/;
const DIFFERENT_E2E_DB_PATTERN = /point to different databases/;
const FOREIGN_TURSO_PATTERN = /TURSO_DATABASE_URL.*differs from the isolated/;
const LOCAL_PATH_PATTERN = /local SQLite file path or file: URL/;

const STRIPPED_ENV_KEYS = new Set([
  "TURSO_DATABASE_URL",
  "E2E_TURSO_DATABASE_URL",
  "E2E_DATABASE_PATH",
  "E2E_EXTERNAL_WEB_SERVER",
  "E2E_SEPOLIA",
  "E2E_OIDC_ONLY",
  "E2E_OIDC_JOURNEY",
]);

function cleanJourneyBaseEnv(): NodeJS.ProcessEnv {
  return {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !STRIPPED_ENV_KEYS.has(key))
    ),
    NODE_ENV: process.env.NODE_ENV,
  };
}

function sha256File(filePath: string): string {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

describe("resolveJourneyEnvironment", () => {
  it("selects an isolated local journey.db distinct from e2e.db and dev.db", () => {
    const resolved = resolveJourneyEnvironment(
      { E2E_OIDC_ONLY: "true" },
      WEB_ROOT
    );
    const expectedPath = resolve(WEB_ROOT, "e2e", ".data", "journey.db");

    expect(resolved).toEqual({
      dbPath: expectedPath,
      dbUrl: `file:${expectedPath}`,
    });
    expect(resolved.dbPath).not.toBe(
      resolve(WEB_ROOT, "e2e", ".data", "e2e.db")
    );
    expect(resolved.dbPath).not.toBe(resolve(WEB_ROOT, ".data", "dev.db"));
  });

  it("treats an empty TURSO_DATABASE_URL as unset and resolves the isolated journey DB", () => {
    const resolved = resolveJourneyEnvironment(
      { E2E_OIDC_ONLY: "true", TURSO_DATABASE_URL: "" },
      WEB_ROOT
    );
    const expectedPath = resolve(WEB_ROOT, "e2e", ".data", "journey.db");

    expect(resolved.dbPath).toBe(expectedPath);
    expect(resolved.dbUrl).toBe(`file:${expectedPath}`);
  });

  it("accepts matching local file: URLs across relative and file:/// forms", () => {
    const customPath = resolve(WEB_ROOT, "e2e", ".data", "custom-journey.db");
    const resolved = resolveJourneyEnvironment(
      {
        E2E_OIDC_ONLY: "true",
        E2E_DATABASE_PATH: "./e2e/.data/custom-journey.db",
        E2E_TURSO_DATABASE_URL: `file://${customPath}`,
        TURSO_DATABASE_URL: "file:./e2e/.data/custom-journey.db",
      },
      WEB_ROOT
    );

    expect(resolved).toEqual({
      dbPath: customPath,
      dbUrl: `file:${customPath}`,
    });
  });

  it("rejects missing E2E_OIDC_ONLY or non-managed server modes", () => {
    expect(() => resolveJourneyEnvironment({}, WEB_ROOT)).toThrow(
      OIDC_ONLY_PATTERN
    );
    expect(() =>
      resolveJourneyEnvironment(
        { E2E_OIDC_ONLY: "true", E2E_EXTERNAL_WEB_SERVER: "true" },
        WEB_ROOT
      )
    ).toThrow(EXTERNAL_SERVER_PATTERN);
    expect(() =>
      resolveJourneyEnvironment(
        { E2E_OIDC_ONLY: "true", E2E_SEPOLIA: "true" },
        WEB_ROOT
      )
    ).toThrow(SEPOLIA_PATTERN);
  });

  it("rejects remote, non-file:, in-memory, and directory database settings", () => {
    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "libsql://prod.turso.io",
        },
        WEB_ROOT
      )
    ).toThrow(LOCAL_FILE_URL_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "https://prod.example.com/db",
        },
        WEB_ROOT
      )
    ).toThrow(LOCAL_FILE_URL_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "/tmp/bare-path.db",
        },
        WEB_ROOT
      )
    ).toThrow(LOCAL_FILE_URL_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "file::memory:",
        },
        WEB_ROOT
      )
    ).toThrow(ON_DISK_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "file:/tmp/journey.db?mode=memory",
        },
        WEB_ROOT
      )
    ).toThrow(IN_MEMORY_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "file://remote-host/tmp/journey.db",
        },
        WEB_ROOT
      )
    ).toThrow(LOCAL_FILE_URL_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "file:/tmp/some-dir/",
        },
        WEB_ROOT
      )
    ).toThrow(DIRECTORY_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_DATABASE_PATH: "libsql://prod.turso.io",
        },
        WEB_ROOT
      )
    ).toThrow(LOCAL_PATH_PATTERN);
  });

  it("rejects targeting .data/dev.db or mismatched E2E/TURSO database settings", () => {
    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "file:./.data/dev.db",
        },
        WEB_ROOT
      )
    ).toThrow(DEV_DB_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          E2E_TURSO_DATABASE_URL: "file:/tmp/a.db",
          E2E_DATABASE_PATH: "/tmp/b.db",
        },
        WEB_ROOT
      )
    ).toThrow(DIFFERENT_E2E_DB_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          TURSO_DATABASE_URL: "file:/tmp/sentinel.db",
        },
        WEB_ROOT
      )
    ).toThrow(FOREIGN_TURSO_PATTERN);

    expect(() =>
      resolveJourneyEnvironment(
        {
          E2E_OIDC_ONLY: "true",
          TURSO_DATABASE_URL: "libsql://prod.turso.io",
        },
        WEB_ROOT
      )
    ).toThrow(LOCAL_FILE_URL_PATTERN);
  });
});

describe("pnpm test:e2e:journey pre-bootstrap refusal", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a foreign TURSO_DATABASE_URL before bootstrap without touching the sentinel SQLite file", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "zentity-journey-sentinel-"));
    tempDirs.push(tempDir);
    const sentinelPath = join(tempDir, "sentinel.db");
    const sentinelUrl = `file:${sentinelPath}`;

    const setupClient = createClient({ url: sentinelUrl });
    try {
      await setupClient.execute(
        "CREATE TABLE sentinel_guard (id INTEGER PRIMARY KEY, marker TEXT NOT NULL);"
      );
      await setupClient.execute(
        "CREATE TABLE blockchain_attestations (id TEXT PRIMARY KEY, marker TEXT NOT NULL);"
      );
      await setupClient.execute(
        "INSERT INTO sentinel_guard (id, marker) VALUES (1, 'untouched');"
      );
      await setupClient.execute(
        "INSERT INTO blockchain_attestations (id, marker) VALUES ('sentinel-1', 'must-survive');"
      );
    } finally {
      setupClient.close();
    }

    const hashBefore = sha256File(sentinelPath);
    const bytesBefore = readFileSync(sentinelPath);

    const result = spawnSync("pnpm", ["run", "test:e2e:journey"], {
      cwd: WEB_ROOT,
      env: {
        ...cleanJourneyBaseEnv(),
        TURSO_DATABASE_URL: sentinelUrl,
      },
      encoding: "utf8",
      timeout: 30_000,
    });

    const output = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
    expect(result.status).not.toBe(0);
    expect(output).toMatch(FOREIGN_TURSO_PATTERN);
    expect(sha256File(sentinelPath)).toBe(hashBefore);
    expect(readFileSync(sentinelPath).equals(bytesBefore)).toBe(true);
    expect(existsSync(`${sentinelPath}-wal`)).toBe(false);
    expect(existsSync(`${sentinelPath}-shm`)).toBe(false);

    const verifyClient = createClient({ url: sentinelUrl });
    try {
      const guardRows = await verifyClient.execute(
        "SELECT marker FROM sentinel_guard WHERE id = 1;"
      );
      const attestationRows = await verifyClient.execute(
        "SELECT marker FROM blockchain_attestations WHERE id = 'sentinel-1';"
      );
      expect(guardRows.rows[0]?.marker).toBe("untouched");
      expect(attestationRows.rows[0]?.marker).toBe("must-survive");
    } finally {
      verifyClient.close();
    }
  });

  it("refuses a remote E2E_TURSO_DATABASE_URL and E2E_EXTERNAL_WEB_SERVER=true before bootstrap", () => {
    const remoteResult = spawnSync("pnpm", ["run", "test:e2e:journey"], {
      cwd: WEB_ROOT,
      env: {
        ...cleanJourneyBaseEnv(),
        E2E_TURSO_DATABASE_URL: "libsql://example.turso.io",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(remoteResult.status).not.toBe(0);
    expect(
      `${remoteResult.stdout ?? ""}\n${remoteResult.stderr ?? ""}`
    ).toMatch(LOCAL_FILE_URL_PATTERN);

    const externalResult = spawnSync("pnpm", ["run", "test:e2e:journey"], {
      cwd: WEB_ROOT,
      env: {
        ...cleanJourneyBaseEnv(),
        E2E_EXTERNAL_WEB_SERVER: "true",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(externalResult.status).not.toBe(0);
    expect(
      `${externalResult.stdout ?? ""}\n${externalResult.stderr ?? ""}`
    ).toMatch(EXTERNAL_SERVER_PATTERN);
  });
});
