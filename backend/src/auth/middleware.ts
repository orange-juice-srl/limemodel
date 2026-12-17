import type { RequestHandler } from "express";
import type { SessionManager } from "./sessions.js";

/** Validates `Authorization: Bearer <session token>` and attaches req.auth. */
export function requireSession(sessions: SessionManager): RequestHandler {
  return async (req, res, next) => {
    const header = req.headers.authorization;
    const match = typeof header === "string" ? /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header) : null;
    if (!match?.[1]) {
      res.setHeader("WWW-Authenticate", 'Bearer realm="lime"');
      res.status(401).json({ error: "unauthorized", requestId: req.requestId });
      return;
    }
    const auth = await sessions.verify(match[1]);
    if (!auth) {
      res.setHeader("WWW-Authenticate", 'Bearer realm="lime", error="invalid_token"');
      res.status(401).json({ error: "invalid_token", requestId: req.requestId });
      return;
    }
    req.auth = auth;
    next();
  };
}
