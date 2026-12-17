export interface AuthResult {
  token: string;
  expiresAt: number;
}

export function randomState(bytes = 32): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function buildLoginUrl(apiBase: string, redirectUri: string, state: string): string {
  const url = new URL("/auth/login", apiBase);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("state", state);
  return url.toString();
}

/**
 * Parse the relay's redirect `https://<id>.chromiumapp.org/cb#session_token=..&state=..`.
 * Throws unless the state matches exactly and the redirect targets our own redirect URI.
 */
export function parseAuthRedirect(responseUrl: string, expectedRedirect: string, expectedState: string, now = Date.now()): AuthResult {
  const url = new URL(responseUrl);
  const expected = new URL(expectedRedirect);
  if (url.origin !== expected.origin || url.pathname !== expected.pathname) throw new Error("unexpected_redirect");
  const params = new URLSearchParams(url.hash.slice(1));
  if (params.get("state") !== expectedState) throw new Error("state_mismatch");
  const error = params.get("error");
  if (error) throw new Error(/^[a-z_]{1,64}$/.test(error) ? error : "auth_error");
  const token = params.get("session_token");
  const expiresIn = Number(params.get("expires_in"));
  if (!token || !/^[A-Za-z0-9._-]+$/.test(token) || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new Error("invalid_auth_response");
  }
  return { token, expiresAt: now + expiresIn * 1000 };
}
