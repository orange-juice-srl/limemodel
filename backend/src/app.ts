import "./http/types.js";
import { randomUUID } from "node:crypto";
import cors from "cors";
import express, { type Express } from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import type { AuditSink } from "./audit/logger.js";
import { requireSession } from "./auth/middleware.js";
import { OidcClient, type FetchLike } from "./auth/oidc.js";
import { authRouter } from "./auth/routes.js";
import { SessionManager } from "./auth/sessions.js";
import type { Config } from "./config.js";
import { DataSealer } from "./crypto.js";
import type { PolicyClassifier } from "./harness/classifier.js";
import { InspectionPipeline } from "./harness/pipeline.js";
import { harnessRouter } from "./harness/routes.js";
import { RedactionVault } from "./harness/vault.js";
import { errorHandler, notFound } from "./http/errors.js";
import type { KeyValueStore } from "./store/kvStore.js";

export interface AppDeps {
  config: Config;
  store: KeyValueStore;
  audit: AuditSink;
  classifier: PolicyClassifier;
  fetch?: FetchLike;
  now?: () => number;
}

export interface App {
  app: Express;
  sessions: SessionManager;
  vault: RedactionVault;
}

export function createApp(deps: AppDeps): App {
  const { config, store, audit, classifier } = deps;
  const sealer = new DataSealer(config.dataEncryptionKey);
  const sessions = new SessionManager(config.session, store, sealer, deps.now);
  const vault = new RedactionVault(store, sealer, config.redactionTtlSeconds);
  const oidc = config.oidc ? new OidcClient(config.oidc, config.callbackUrl, deps.fetch) : null;
  const pipeline = new InspectionPipeline(vault, classifier);
  const sessionGuard = requireSession(sessions);

  const app = express();
  app.disable("x-powered-by");
  if (config.trustProxy) app.set("trust proxy", config.trustProxy);

  app.use((req, res, next) => {
    req.requestId = randomUUID();
    res.setHeader("X-Request-Id", req.requestId);
    next();
  });
  app.use(helmet());

  const allowedOrigins = new Set([
    ...config.redirects.allowedExtensionIds.map((id) => `chrome-extension://${id}`),
    ...config.corsAllowedOrigins,
  ]);
  app.use(
    cors({
      origin: (origin, cb) => cb(null, !origin || allowedOrigins.has(origin)),
      methods: ["GET", "POST"],
      allowedHeaders: ["Authorization", "Content-Type"],
      credentials: false,
      maxAge: 600,
    }),
  );

  app.use(express.json({ limit: config.maxPayloadBytes, strict: true }));

  const limiter = (limit: number) =>
    rateLimit({ windowMs: 60_000, limit, standardHeaders: "draft-7", legacyHeaders: false });

  app.get("/healthz", (_req, res) => {
    res.json({ status: "ok", auth: oidc ? "configured" : "not_configured" });
  });

  app.use("/auth", limiter(60), authRouter({ config, store, oidc, sessions, vault, requireSession: sessionGuard }));
  app.use("/api", limiter(600), sessionGuard, harnessRouter({ config, pipeline, vault, audit }));

  app.use(notFound);
  app.use(errorHandler);

  return { app, sessions, vault };
}
