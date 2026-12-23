import type { Express } from "express";
import { JsonlAuditLogger, type AuditSink } from "./audit/logger.js";
import { createApp } from "./app.js";
import type { Config } from "./config.js";
import { createClassifier } from "./harness/classifier.js";
import { MemoryTtlStore, type KeyValueStore } from "./store/kvStore.js";
import { PostgresKvStore } from "./store/postgresStore.js";

/** Wire production dependencies from config (shared by the Node server and the Vercel function). */
export function buildServer(config: Config): { app: Express; store: KeyValueStore; audit: AuditSink } {
  if (!config.oidc) {
    console.warn(JSON.stringify({ level: "warn", msg: "no identity provider configured: /auth returns 503" }));
  } else if (config.redirects.allowedExtensionIds.length === 0) {
    console.warn(JSON.stringify({ level: "warn", msg: "ALLOWED_EXTENSION_IDS empty: any chromiumapp.org redirect is accepted" }));
  }
  const store: KeyValueStore = config.databaseUrl ? new PostgresKvStore(config.databaseUrl) : new MemoryTtlStore();
  const audit = new JsonlAuditLogger(config.audit.path || null, config.audit.stdout);
  const classifier = createClassifier(config.classifier);
  const { app } = createApp({ config, store, audit, classifier });
  return { app, store, audit };
}
