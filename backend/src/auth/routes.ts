import { Router, type RequestHandler } from "express";
import type { Config } from "../config.js";
import { createPkcePair, randomToken } from "../crypto.js";
import type { KeyValueStore } from "../store/kvStore.js";
import type { RedactionVault } from "../harness/vault.js";
import { OidcError, type OidcClient } from "./oidc.js";
import { validateClientState, validateRedirectUri } from "./redirect.js";
import type { SessionManager } from "./sessions.js";

interface AuthTransaction {
  redirectUri: string;
  clientState: string;
  codeVerifier: string;
  nonce: string;
}

const AUTH_TXN_TTL_SECONDS = 600;

/** Build `<redirect_uri>#k=v&...`. The fragment is never sent to any server. */
function fragmentRedirect(redirectUri: string, params: Record<string, string>): string {
  const url = new URL(redirectUri);
  url.hash = new URLSearchParams(params).toString();
  return url.toString();
}

export function authRouter(deps: {
  config: Config;
  store: KeyValueStore;
  oidc: OidcClient | null;
  sessions: SessionManager;
  vault: RedactionVault;
  requireSession: RequestHandler;
}): Router {
  const { config, store, sessions, vault } = deps;
  const router = Router();

  router.use((_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    next();
  });

  if (!deps.oidc) {
    router.use((req, res) => {
      res.status(503).json({ error: "auth_not_configured", requestId: req.requestId });
    });
    return router;
  }
  const oidc = deps.oidc;

  router.get("/login", async (req, res) => {
    const redirect = validateRedirectUri(req.query.redirect_uri, config.redirects);
    if (!redirect) {
      res.status(400).json({ error: "invalid_redirect_uri" });
      return;
    }
    const clientState = validateClientState(req.query.state);
    if (!clientState) {
      res.status(400).json({ error: "invalid_state" });
      return;
    }

    const txnId = randomToken(32);
    const { verifier, challenge } = createPkcePair();
    const nonce = randomToken(16);
    const txn: AuthTransaction = { redirectUri: redirect.toString(), clientState, codeVerifier: verifier, nonce };
    await store.set(`authtxn:${txnId}`, txn, AUTH_TXN_TTL_SECONDS);

    res.redirect(302, oidc.authorizationUrl({ state: txnId, codeChallenge: challenge, nonce }));
  });

  router.get("/callback", async (req, res) => {
    const txnId = typeof req.query.state === "string" ? req.query.state : "";
    // One-time use: the transaction is consumed whether or not the exchange succeeds.
    const txn = /^[A-Za-z0-9_-]{20,128}$/.test(txnId) ? await store.take<AuthTransaction>(`authtxn:${txnId}`) : undefined;
    if (!txn) {
      res.status(400).json({ error: "invalid_or_expired_state" });
      return;
    }
    const fail = (error: string) =>
      res.redirect(302, fragmentRedirect(txn.redirectUri, { error, state: txn.clientState }));

    if (typeof req.query.error === "string") {
      // Only forward a sanitised error code from the provider.
      return fail(/^[a-z_]{1,64}$/.test(req.query.error) ? req.query.error : "provider_error");
    }
    const code = req.query.code;
    if (typeof code !== "string" || code.length === 0 || code.length > 4096) return fail("invalid_request");

    try {
      const tokens = await oidc.exchangeCode(code, txn.codeVerifier);
      const identity = await oidc.identify(tokens, txn.nonce);
      const { issued } = await sessions.create(identity.userId, identity.actorRole, tokens.refresh_token);
      res.redirect(
        302,
        fragmentRedirect(txn.redirectUri, {
          session_token: issued.token,
          token_type: "Bearer",
          expires_in: String(issued.expiresIn),
          state: txn.clientState,
        }),
      );
    } catch (err) {
      const reason = err instanceof OidcError ? err.code : "server_error";
      console.warn(JSON.stringify({ level: "warn", msg: "auth_callback_failed", reason, requestId: req.requestId }));
      fail("access_denied");
    }
  });

  /** Rotate the short-lived session token, re-checking the provider when a refresh token is held. */
  router.post("/refresh", deps.requireSession, async (req, res) => {
    const auth = req.auth!;
    const refreshToken = await sessions.getRefreshToken(auth.sessionId);
    if (refreshToken) {
      try {
        const tokens = await oidc.refresh(refreshToken);
        if (tokens.refresh_token) await sessions.storeRefreshToken(auth.sessionId, tokens.refresh_token);
      } catch {
        await sessions.revoke(auth.sessionId);
        await vault.clearAuthSession(auth.sessionId);
        res.status(401).json({ error: "session_revoked", requestId: req.requestId });
        return;
      }
    }
    const issued = await sessions.reissue(auth.sessionId);
    if (!issued) {
      res.status(401).json({ error: "invalid_token", requestId: req.requestId });
      return;
    }
    res.json({ session_token: issued.token, token_type: "Bearer", expires_in: issued.expiresIn });
  });

  router.post("/logout", deps.requireSession, async (req, res) => {
    const auth = req.auth!;
    const refreshToken = await sessions.getRefreshToken(auth.sessionId).catch(() => undefined);
    await sessions.revoke(auth.sessionId);
    await vault.clearAuthSession(auth.sessionId);
    if (refreshToken) void oidc.revoke(refreshToken);
    res.status(204).end();
  });

  return router;
}
