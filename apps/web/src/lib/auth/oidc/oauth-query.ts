/** Extracts the provider-signed query through its signature parameter. */
export function extractSignedOAuthQuery(
  params: URLSearchParams
): string | null {
  const signedParams = new URLSearchParams();
  for (const [key, value] of params) {
    signedParams.append(key, value);
    if (key === "sig") {
      return signedParams.toString();
    }
  }
  return null;
}
