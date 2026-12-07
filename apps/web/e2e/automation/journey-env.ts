import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const URI_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:/i;
const TRAILING_SEPARATOR_PATTERN = /[/\\]$/;

export interface JourneyEnvironment {
  dbPath: string;
  dbUrl: string;
}

function assertOnDiskPath(
  filePath: string,
  rawValue: string,
  envName: string
): void {
  const trimmed = filePath.trim();
  if (!trimmed || trimmed.startsWith(":")) {
    throw new Error(
      `${envName} must point to an on-disk local SQLite file (received "${rawValue}").`
    );
  }
  if (trimmed.includes("://")) {
    throw new Error(
      `${envName} must point to an on-disk local SQLite file (received "${rawValue}").`
    );
  }
  if (TRAILING_SEPARATOR_PATTERN.test(trimmed)) {
    throw new Error(
      `${envName} must point to a SQLite file, not a directory (received "${rawValue}").`
    );
  }
}

function parseLocalFileDatabaseUrl(
  rawValue: string,
  webRoot: string,
  envName: string
): string {
  if (!rawValue.startsWith("file:")) {
    throw new Error(
      `${envName} must be a local file: SQLite URL (received "${rawValue}").`
    );
  }

  if (rawValue.startsWith("file://")) {
    let parsed: URL;
    try {
      parsed = new URL(rawValue);
    } catch {
      throw new Error(
        `${envName} is not a valid local file: URL (received "${rawValue}").`
      );
    }
    if (parsed.searchParams.get("mode")?.toLowerCase() === "memory") {
      throw new Error(
        `${envName} must point to an on-disk SQLite file, not an in-memory database (received "${rawValue}").`
      );
    }
    let filePath: string;
    try {
      filePath = fileURLToPath(parsed);
    } catch {
      throw new Error(
        `${envName} must be a local file: SQLite URL without a remote host (received "${rawValue}").`
      );
    }
    assertOnDiskPath(filePath, rawValue, envName);
    return resolve(webRoot, filePath);
  }

  const withoutScheme = rawValue.slice("file:".length);
  const hashIndex = withoutScheme.indexOf("#");
  const withoutHash =
    hashIndex === -1 ? withoutScheme : withoutScheme.slice(0, hashIndex);
  const queryIndex = withoutHash.indexOf("?");
  const rawPath =
    queryIndex === -1 ? withoutHash : withoutHash.slice(0, queryIndex);
  const rawQuery = queryIndex === -1 ? "" : withoutHash.slice(queryIndex + 1);

  if (
    rawQuery &&
    new URLSearchParams(rawQuery).get("mode")?.toLowerCase() === "memory"
  ) {
    throw new Error(
      `${envName} must point to an on-disk SQLite file, not an in-memory database (received "${rawValue}").`
    );
  }

  assertOnDiskPath(rawPath, rawValue, envName);
  return resolve(webRoot, rawPath);
}

function parseLocalFileDatabasePath(
  rawValue: string,
  webRoot: string,
  envName: string
): string {
  if (rawValue.startsWith("file:")) {
    return parseLocalFileDatabaseUrl(rawValue, webRoot, envName);
  }
  if (URI_SCHEME_PATTERN.test(rawValue)) {
    throw new Error(
      `${envName} must be a local SQLite file path or file: URL (received "${rawValue}").`
    );
  }
  assertOnDiskPath(rawValue, rawValue, envName);
  return resolve(webRoot, rawValue);
}

/**
 * Resolve and validate the isolated local SQLite database for the headless
 * technical journey before server bootstrap or global setup runs.
 */
export function resolveJourneyEnvironment(
  env: Record<string, string | undefined>,
  webRoot: string
): JourneyEnvironment {
  if (env.E2E_OIDC_ONLY !== "true") {
    throw new Error(
      "E2E_OIDC_JOURNEY requires E2E_OIDC_ONLY=true so Playwright runs the managed OIDC dev server."
    );
  }
  if (env.E2E_EXTERNAL_WEB_SERVER === "true") {
    throw new Error(
      "E2E_OIDC_JOURNEY cannot run with E2E_EXTERNAL_WEB_SERVER=true; it requires a managed local server."
    );
  }
  if (env.E2E_SEPOLIA === "true") {
    throw new Error(
      "E2E_OIDC_JOURNEY cannot run with E2E_SEPOLIA=true; it requires a managed local server."
    );
  }

  const defaultDbPath = resolve(webRoot, "e2e", ".data", "journey.db");
  const devDbPath = resolve(webRoot, ".data", "dev.db");

  const rawE2eUrl = env.E2E_TURSO_DATABASE_URL;
  const rawE2ePath = env.E2E_DATABASE_PATH;
  const e2eUrlPath =
    rawE2eUrl !== undefined && rawE2eUrl !== ""
      ? parseLocalFileDatabaseUrl(rawE2eUrl, webRoot, "E2E_TURSO_DATABASE_URL")
      : undefined;
  const e2eFilePath =
    rawE2ePath !== undefined && rawE2ePath !== ""
      ? parseLocalFileDatabasePath(rawE2ePath, webRoot, "E2E_DATABASE_PATH")
      : undefined;

  if (e2eUrlPath && e2eFilePath && e2eUrlPath !== e2eFilePath) {
    throw new Error(
      `E2E_TURSO_DATABASE_URL (${rawE2eUrl}) and E2E_DATABASE_PATH (${rawE2ePath}) point to different databases.`
    );
  }

  const dbPath = e2eUrlPath ?? e2eFilePath ?? defaultDbPath;
  if (dbPath === devDbPath) {
    throw new Error(
      `E2E_OIDC_JOURNEY cannot target the development database (${devDbPath}); use an isolated local file: SQLite database.`
    );
  }

  const rawTursoUrl = env.TURSO_DATABASE_URL;
  if (rawTursoUrl !== undefined && rawTursoUrl !== "") {
    const tursoPath = parseLocalFileDatabaseUrl(
      rawTursoUrl,
      webRoot,
      "TURSO_DATABASE_URL"
    );
    if (tursoPath !== dbPath) {
      throw new Error(
        `Refusing to run E2E_OIDC_JOURNEY because TURSO_DATABASE_URL (${rawTursoUrl}) differs from the isolated E2E database (file:${dbPath}). Unset TURSO_DATABASE_URL or point it to the same local file: database.`
      );
    }
  }

  return {
    dbPath,
    dbUrl: `file:${dbPath}`,
  };
}
