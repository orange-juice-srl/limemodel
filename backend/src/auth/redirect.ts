/**
 * Extension redirect URIs come from chrome.identity.getRedirectURL():
 *   https://<32-char extension id>.chromiumapp.org/<path>
 * Localhost http(s) URLs are accepted only when dev redirects are enabled.
 */
const EXTENSION_ID = /^[a-p]{32}$/;

export interface RedirectPolicy {
  allowedExtensionIds: string[];
  allowDevRedirects: boolean;
}

export function validateRedirectUri(raw: unknown, policy: RedirectPolicy): URL | null {
  if (typeof raw !== "string" || raw.length > 2048) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username || url.password || url.hash) return null;

  if (url.protocol === "https:" && url.hostname.endsWith(".chromiumapp.org")) {
    const id = url.hostname.slice(0, -".chromiumapp.org".length);
    if (!EXTENSION_ID.test(id) || url.port !== "") return null;
    if (policy.allowedExtensionIds.length > 0 && !policy.allowedExtensionIds.includes(id)) return null;
    return url;
  }

  if (policy.allowDevRedirects && (url.protocol === "http:" || url.protocol === "https:")) {
    if (url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]") return url;
  }
  return null;
}

/** Client `state`: opaque, URL-safe, bounded. */
export function validateClientState(raw: unknown): string | null {
  return typeof raw === "string" && /^[A-Za-z0-9._~-]{16,512}$/.test(raw) ? raw : null;
}
