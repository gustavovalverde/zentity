"use client";

/**
 * Profile Secret Module
 *
 * Handles profile-specific secret loading with caching.
 * Profile data is PII that requires credential unlock.
 */

import type { ApprovalAssertion } from "@/lib/auth/passkey/prf";
import type { EnrollmentCredential, EnvelopeFormat } from "./catalog";

import { TRPCClientError } from "@trpc/client";

import { parseBirthYearFromDob } from "@/lib/identity/verification/birth-year";

import { SECRET_TYPES } from "./catalog";
import { downloadSecretBlob } from "./storage";

const PROFILE_ENVELOPE_FORMAT: EnvelopeFormat = "json";
const CACHE_TTL_MS = 15 * 60 * 1000;
const GREETING_NAME_KEY = "zentity:greeting";
const WHITESPACE_RE = /\s+/;

export interface ProfileSecretPayload {
  addressCountryCode?: string | null;
  birthYear?: number | null;
  dateOfBirth?: string | null;
  documentHash?: string | null;
  documentNumber?: string | null;
  documentOrigin?: string | null;
  documentType?: string | null;
  expiryDateInt?: number | null;
  firstName?: string | null;
  fullName?: string | null;
  lastName?: string | null;
  nationality?: string | null;
  nationalityCode?: string | null;
  residentialAddress?: string | null;
  updatedAt: string;
  userSalt?: string | null;
}

let cached:
  | {
      profile: ProfileSecretPayload;
      secretId: string;
      cachedAt: number;
    }
  | undefined;

let pendingGetStoredProfile: Promise<ProfileSecretPayload | null> | null = null;

type ProfileListener = () => void;
const listeners = new Set<ProfileListener>();

function notifyListeners() {
  for (const listener of listeners) {
    listener();
  }
}

/**
 * Subscribe to profile cache changes for useSyncExternalStore.
 */
export function subscribeToProfileCache(listener: ProfileListener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/**
 * Get the current cached profile snapshot for useSyncExternalStore.
 */
export function getProfileSnapshot(): ProfileSecretPayload | null {
  return getCachedProfile();
}

/**
 * Server-side snapshot for useSyncExternalStore.
 */
export function getServerProfileSnapshot(): ProfileSecretPayload | null {
  return null;
}

const textDecoder = new TextDecoder();

const PROFILE_SECRET_MISSING_ERROR =
  "Identity data could not be saved to your vault. Please retry verification.";

function deserializeProfile(payload: Uint8Array): ProfileSecretPayload {
  const parsed = JSON.parse(
    textDecoder.decode(payload)
  ) as ProfileSecretPayload;
  return {
    ...parsed,
    updatedAt: parsed.updatedAt || new Date().toISOString(),
  };
}

function getCachedProfile(): ProfileSecretPayload | null {
  if (!cached) {
    return null;
  }
  if (Date.now() - cached.cachedAt > CACHE_TTL_MS) {
    cached = undefined;
    return null;
  }
  return cached.profile;
}

function cacheProfile(profile: ProfileSecretPayload) {
  cached = { profile, secretId: "cached", cachedAt: Date.now() };
  persistGreetingName(profile.firstName);
  notifyListeners();
}

function persistGreetingName(firstName: string | null | undefined) {
  try {
    // Store only the first word — minimize PII in unencrypted storage
    const short = firstName?.split(WHITESPACE_RE)[0];
    if (short) {
      sessionStorage.setItem(GREETING_NAME_KEY, short);
    }
  } catch {
    // sessionStorage unavailable (SSR, private browsing quota)
  }
}

/**
 * Read the cached greeting name from sessionStorage.
 * Survives page refreshes without requiring credential unlock.
 */
export function getCachedGreetingName(): string | null {
  try {
    return sessionStorage.getItem(GREETING_NAME_KEY);
  } catch {
    return null;
  }
}

/**
 * Get the stored profile, loading from secrets if not cached.
 * Uses promise deduplication to prevent concurrent passkey prompts.
 */
export function getStoredProfile(): Promise<ProfileSecretPayload | null> {
  const cachedProfile = getCachedProfile();
  if (cachedProfile) {
    return Promise.resolve(cachedProfile);
  }

  if (pendingGetStoredProfile) {
    return pendingGetStoredProfile;
  }

  const doGetStoredProfile = async (): Promise<ProfileSecretPayload | null> => {
    // Re-check cache in case it was populated while waiting
    const recheck = getCachedProfile();
    if (recheck) {
      return recheck;
    }

    // Dynamic import to avoid circular dependency
    const { loadSecret } = await import("./vault");
    const result = await loadSecret({
      secretType: SECRET_TYPES.PROFILE,
      expectedEnvelopeFormat: PROFILE_ENVELOPE_FORMAT,
      secretLabel: "profile data",
    });

    if (!result) {
      return null;
    }

    const profile = deserializeProfile(result.plaintext);
    cacheProfile(profile);
    return profile;
  };

  pendingGetStoredProfile = doGetStoredProfile().finally(() => {
    pendingGetStoredProfile = null;
  });

  return pendingGetStoredProfile;
}

/**
 * Opens the profile with a passkey prompt that also signs a CIBA decision's
 * challenge, so the user confirms once. Returns no assertion when the profile
 * was already cached and no prompt ran.
 */
export async function getStoredProfileWithPasskeyStepUp(
  challenge: Uint8Array
): Promise<{
  assertion: ApprovalAssertion | null;
  profile: ProfileSecretPayload | null;
}> {
  const cachedProfile = getCachedProfile();
  if (cachedProfile) {
    return { assertion: null, profile: cachedProfile };
  }

  let assertion: ApprovalAssertion | null = null;
  const { loadSecret } = await import("./vault");
  const result = await loadSecret({
    secretType: SECRET_TYPES.PROFILE,
    expectedEnvelopeFormat: PROFILE_ENVELOPE_FORMAT,
    secretLabel: "profile data",
    passkeyStepUp: {
      challenge,
      onAssertion: (signed) => {
        assertion = signed;
      },
    },
  });
  if (!result) {
    return { assertion, profile: null };
  }

  const profile = deserializeProfile(result.plaintext);
  cacheProfile(profile);
  return { assertion, profile };
}

async function getProfileSecretBundle() {
  const { trpc } = await import("@/lib/trpc/client");
  return trpc.secrets.getSecretBundle.query({
    secretType: SECRET_TYPES.PROFILE,
  });
}

async function hasUsableProfileSecret(): Promise<boolean> {
  const bundle = await getProfileSecretBundle();
  if (
    !(bundle?.secret?.id && bundle.secret.blobRef && bundle.wrappers?.length)
  ) {
    return false;
  }

  try {
    await downloadSecretBlob(bundle.secret.id, {
      expectedHash: bundle.secret.blobHash,
    });
    return true;
  } catch {
    return false;
  }
}

export async function assertProfileSecretStored(): Promise<void> {
  if (!(await hasUsableProfileSecret())) {
    throw new Error(PROFILE_SECRET_MISSING_ERROR);
  }
}

/**
 * Store profile secret encrypted with the user's credential.
 * Skips if a profile secret already exists (idempotent).
 */
export async function storeProfileSecret(params: {
  extractedData: {
    extractedFullName?: string | null;
    extractedFirstName?: string | null;
    extractedLastName?: string | null;
    extractedDOB?: string | null;
    extractedAddress?: string | null;
    extractedAddressCountryCode?: string | null;
    extractedExpirationDate?: number | null;
    extractedDocumentNumber?: string | null;
    extractedDocumentType?: string | null;
    extractedDocumentOrigin?: string | null;
    extractedNationality?: string | null;
    extractedNationalityCode?: string | null;
    documentHash?: string | null;
    userSalt?: string | null;
  };
  credential: EnrollmentCredential;
}): Promise<void> {
  const { storeSecretWithCredential } = await import("./vault");

  // Check if profile secret already exists
  if (await hasUsableProfileSecret()) {
    return;
  }

  const profile: ProfileSecretPayload = {
    fullName: params.extractedData.extractedFullName ?? null,
    firstName: params.extractedData.extractedFirstName ?? null,
    lastName: params.extractedData.extractedLastName ?? null,
    dateOfBirth: params.extractedData.extractedDOB ?? null,
    birthYear:
      parseBirthYearFromDob(params.extractedData.extractedDOB ?? undefined) ??
      null,
    residentialAddress: params.extractedData.extractedAddress ?? null,
    addressCountryCode:
      params.extractedData.extractedAddressCountryCode ?? null,
    expiryDateInt: params.extractedData.extractedExpirationDate ?? null,
    documentNumber: params.extractedData.extractedDocumentNumber ?? null,
    documentType: params.extractedData.extractedDocumentType ?? null,
    documentOrigin: params.extractedData.extractedDocumentOrigin ?? null,
    nationality: params.extractedData.extractedNationality ?? null,
    nationalityCode: params.extractedData.extractedNationalityCode ?? null,
    documentHash: params.extractedData.documentHash ?? null,
    userSalt: params.extractedData.userSalt ?? null,
    updatedAt: new Date().toISOString(),
  };

  const plaintext = new TextEncoder().encode(JSON.stringify(profile));

  const save = () =>
    storeSecretWithCredential({
      secretType: SECRET_TYPES.PROFILE,
      plaintext,
      credential: params.credential,
      envelopeFormat: PROFILE_ENVELOPE_FORMAT,
    });
  try {
    await save();
  } catch (error) {
    if (
      !(error instanceof TRPCClientError && error.data?.code === "CONFLICT")
    ) {
      throw error;
    }
    if (await hasUsableProfileSecret()) {
      return;
    }
    await save();
  }

  await assertProfileSecretStored();
  cacheProfile(profile);
}

/**
 * Get stored profile using explicit credential material (password or
 * recovery key). Unlike `getStoredProfile` which auto-prompts passkey or
 * throws, this accepts credential material directly.
 */
export async function getStoredProfileWithCredential(
  credential:
    | { type: "opaque"; exportKey: Uint8Array }
    | { type: "recovery_key"; recoveryKey: Uint8Array }
): Promise<ProfileSecretPayload | null> {
  const cachedProfile = getCachedProfile();
  if (cachedProfile) {
    return cachedProfile;
  }

  const { loadSecretWithCredential } = await import("./vault");
  const result = await loadSecretWithCredential({
    secretType: SECRET_TYPES.PROFILE,
    expectedEnvelopeFormat: PROFILE_ENVELOPE_FORMAT,
    secretLabel: "profile data",
    credential,
  });

  if (!result) {
    return null;
  }

  const profile = deserializeProfile(result.plaintext);
  cacheProfile(profile);
  return profile;
}

/**
 * Clear the profile secret cache.
 */
export function resetProfileSecretCache(): void {
  cached = undefined;
  pendingGetStoredProfile = null;
  try {
    sessionStorage.removeItem(GREETING_NAME_KEY);
  } catch {
    // sessionStorage unavailable
  }
  notifyListeners();
}
