"use client";

import type { FheKeygenResult } from "./keygen-client";

import { recordClientMetric } from "@/lib/observability/client-metrics";

type BackgroundState = "idle" | "running" | "done" | "error";

let bgPromise: Promise<FheKeygenResult | null> | null = null;
let bgResult: FheKeygenResult | null = null;
let bgState: BackgroundState = "idle";

async function runBackgroundKeygen(): Promise<FheKeygenResult | null> {
  const start = performance.now();
  try {
    const { prewarmTfheWorker, generateFheKeyMaterialInWorker } = await import(
      "./keygen-client"
    );
    prewarmTfheWorker();

    const result = await generateFheKeyMaterialInWorker();
    bgResult = result;
    bgState = "done";

    recordClientMetric({
      name: "client.tfhe.bg_keygen.duration",
      value: performance.now() - start,
      attributes: { result: "ok", source: "background" },
    });

    return result;
  } catch {
    bgState = "error";
    recordClientMetric({
      name: "client.tfhe.bg_keygen.duration",
      value: performance.now() - start,
      attributes: { result: "error", source: "background" },
    });
    return null;
  }
}

/**
 * Generate FHE keys locally. Enrollment registers them after securing the vault.
 * Idempotent — calling multiple times has no effect.
 */
export function startBackgroundKeygen(): void {
  if (bgState !== "idle") {
    return;
  }
  bgState = "running";
  bgPromise = runBackgroundKeygen();
}

/**
 * Get pre-generated keys if available. Consume-once semantics:
 * the cached result is cleared after the first successful return.
 *
 * If background keygen is in-flight, briefly awaits (5s timeout)
 * before returning null to avoid duplicate keygen.
 */
export async function getPreGeneratedKeys(): Promise<FheKeygenResult | null> {
  if (bgResult) {
    const result = bgResult;
    bgResult = null;
    return result;
  }

  if (bgPromise && bgState === "running") {
    const result = await Promise.race([
      bgPromise,
      new Promise<null>((resolve) => {
        setTimeout(() => resolve(null), 5000);
      }),
    ]);
    if (result) {
      bgResult = null;
      return result;
    }
  }

  return null;
}

/**
 * Reset all background keygen state.
 * Called on sign-out to clear key material from memory.
 */
export function resetBackgroundKeygen(): void {
  bgPromise = null;
  bgResult = null;
  bgState = "idle";
}
