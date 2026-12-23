/** Builds manifest.json from build-time env. No remote code, minimal permissions. */
export function buildManifest(env: Record<string, string | undefined>, version: string) {
  const apiBase = new URL(env.VITE_LIME_API_BASE || "http://localhost:8787");
  const matches = (env.VITE_LIME_CONTENT_MATCHES || "https://chatgpt.com/*,https://claude.ai/*,https://gemini.google.com/*")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    manifest_version: 3,
    name: "lime",
    description: "Masks secrets and personal data before they reach AI tools.",
    version,
    minimum_chrome_version: "116",
    // identity: launchWebAuthFlow for the OAuth relay. storage: session token (in-memory) + settings.
    permissions: ["identity", "storage"],
    host_permissions: [`${apiBase.origin}/*`],
    background: { service_worker: "background.js", type: "module" },
    action: { default_popup: "popup.html", default_title: "lime" },
    content_scripts: [{ matches, js: ["content.js"], run_at: "document_idle", all_frames: false }],
    content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'; base-uri 'none'" },
    ...(env.VITE_EXTENSION_KEY ? { key: env.VITE_EXTENSION_KEY } : {}),
  };
}
