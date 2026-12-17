import type { PolicyVerdict, RehydrateResponse } from "@lime/shared";
import { buildLoginUrl, parseAuthRedirect, randomState, type AuthResult } from "./lib/auth";
import { CONTENT_SCRIPT_ALLOWED, parseRequest, type Request, type Response, type Status } from "./lib/messages";

const API_BASE = new URL(import.meta.env.VITE_LIME_API_BASE || "http://localhost:8787").origin;
const SESSION_KEY = "lime_session"; // chrome.storage.session: in memory only, never written to disk
const STATUS_KEY = "lime_status"; // chrome.storage.local: non-sensitive flags readable by the content script
const REFRESH_MARGIN_MS = 60_000;

// Keep the session token away from content scripts.
void chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

/* ------------------------------- session ------------------------------- */

async function readSession(): Promise<AuthResult | null> {
  const got = await chrome.storage.session.get(SESSION_KEY);
  const s = got[SESSION_KEY] as AuthResult | undefined;
  return s && typeof s.token === "string" && typeof s.expiresAt === "number" ? s : null;
}

async function protectionEnabled(): Promise<boolean> {
  const got = await chrome.storage.local.get(STATUS_KEY);
  return (got[STATUS_KEY] as Partial<Status> | undefined)?.protectionEnabled ?? true;
}

async function publishStatus(session: AuthResult | null): Promise<Status> {
  const status: Status = { signedIn: !!session, protectionEnabled: await protectionEnabled(), expiresAt: session?.expiresAt ?? null };
  await chrome.storage.local.set({ [STATUS_KEY]: status });
  return status;
}

async function saveSession(session: AuthResult | null): Promise<void> {
  if (session) await chrome.storage.session.set({ [SESSION_KEY]: session });
  else await chrome.storage.session.remove(SESSION_KEY);
  await publishStatus(session);
}

let refreshing: Promise<AuthResult | null> | null = null;

/** Current token, refreshed shortly before expiry. */
async function getToken(): Promise<string | null> {
  const session = await readSession();
  if (!session) return null;
  if (session.expiresAt - Date.now() > REFRESH_MARGIN_MS) return session.token;
  if (session.expiresAt <= Date.now()) {
    await saveSession(null);
    return null;
  }
  refreshing ??= refresh(session).finally(() => (refreshing = null));
  return (await refreshing)?.token ?? null;
}

async function refresh(session: AuthResult): Promise<AuthResult | null> {
  try {
    const res = await fetch(`${API_BASE}/auth/refresh`, { method: "POST", headers: { Authorization: `Bearer ${session.token}` } });
    if (!res.ok) throw new Error(String(res.status));
    const body = (await res.json()) as { session_token?: string; expires_in?: number };
    if (!body.session_token || !body.expires_in) throw new Error("bad_refresh");
    const next = { token: body.session_token, expiresAt: Date.now() + body.expires_in * 1000 };
    await saveSession(next);
    return next;
  } catch {
    await saveSession(null);
    return null;
  }
}

async function login(): Promise<Status> {
  const state = randomState();
  const redirectUri = chrome.identity.getRedirectURL("cb");
  const responseUrl = await chrome.identity.launchWebAuthFlow({ url: buildLoginUrl(API_BASE, redirectUri, state), interactive: true });
  if (!responseUrl) throw new Error("auth_cancelled");
  const session = parseAuthRedirect(responseUrl, redirectUri, state);
  await saveSession(session);
  return publishStatus(session);
}

async function logout(): Promise<Status> {
  const session = await readSession();
  if (session) {
    await fetch(`${API_BASE}/auth/logout`, { method: "POST", headers: { Authorization: `Bearer ${session.token}` } }).catch(() => undefined);
  }
  await saveSession(null);
  return publishStatus(null);
}

async function api<T>(path: string, body: unknown): Promise<T> {
  const token = await getToken();
  if (!token) throw new Error("not_signed_in");
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (res.status === 401) {
    await saveSession(null);
    throw new Error("session_expired");
  }
  if (!res.ok) throw new Error(`api_error_${res.status}`);
  return (await res.json()) as T;
}

/* ------------------------------- routing ------------------------------- */

function conversationId(sender: chrome.runtime.MessageSender): string {
  // Derived here, never taken from the (less trusted) caller.
  return sender.tab?.id !== undefined ? `tab-${sender.tab.id}` : "popup";
}

async function handle(req: Request, sender: chrome.runtime.MessageSender): Promise<unknown> {
  switch (req.type) {
    case "lime/status":
      return publishStatus(await readSession());
    case "lime/login":
      return login();
    case "lime/logout":
      return logout();
    case "lime/setProtection": {
      const got = await chrome.storage.local.get(STATUS_KEY);
      const prev = (got[STATUS_KEY] as Status | undefined) ?? { signedIn: false, expiresAt: null, protectionEnabled: true };
      await chrome.storage.local.set({ [STATUS_KEY]: { ...prev, protectionEnabled: req.enabled } });
      return publishStatus(await readSession());
    }
    case "lime/inspect":
      return api<PolicyVerdict>("/api/inspect", {
        checkpoint: req.checkpoint,
        destination: req.destination,
        payload: req.payload,
        sessionId: conversationId(sender),
      });
    case "lime/rehydrate":
      return api<RehydrateResponse>("/api/rehydrate", { sessionId: conversationId(sender), text: req.text });
  }
}

chrome.runtime.onMessage.addListener((raw: unknown, sender, sendResponse: (r: Response) => void) => {
  if (sender.id !== chrome.runtime.id) return false;
  const req = parseRequest(raw);
  if (!req) {
    sendResponse({ ok: false, error: "bad_request" });
    return false;
  }
  const fromExtensionPage = sender.url?.startsWith(`chrome-extension://${chrome.runtime.id}/`) ?? false;
  if (!fromExtensionPage && !CONTENT_SCRIPT_ALLOWED.has(req.type)) {
    sendResponse({ ok: false, error: "forbidden" });
    return false;
  }
  handle(req, sender).then(
    (data) => sendResponse({ ok: true, data }),
    (err: unknown) => sendResponse({ ok: false, error: err instanceof Error ? err.message : "error" }),
  );
  return true; // async response
});

chrome.runtime.onStartup.addListener(() => void readSession().then(publishStatus));
chrome.runtime.onInstalled.addListener(() => void readSession().then(publishStatus));
