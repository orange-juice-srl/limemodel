import "dotenv/config";
import { JsonlAuditLogger } from "./audit/logger.js";
import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { createClassifier } from "./harness/classifier.js";
import { MemoryTtlStore } from "./store/kvStore.js";

function main(): void {
  const config = loadConfig();
  if (config.redirects.allowedExtensionIds.length === 0) {
    console.warn(JSON.stringify({ level: "warn", msg: "ALLOWED_EXTENSION_IDS empty: any chromiumapp.org redirect is accepted" }));
  }

  const store = new MemoryTtlStore();
  const audit = new JsonlAuditLogger(config.audit.path, config.audit.stdout);
  const classifier = createClassifier(config.classifier);
  const { app } = createApp({ config, store, audit, classifier });

  const server = app.listen(config.port, () => {
    console.log(JSON.stringify({ level: "info", msg: "lime backend listening", port: config.port, env: config.env, classifier: config.classifier.enabled ? config.classifier.model : "disabled" }));
  });

  const shutdown = (signal: string) => {
    console.log(JSON.stringify({ level: "info", msg: "shutting down", signal }));
    server.close(async () => {
      await audit.close();
      await store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

try {
  main();
} catch (err) {
  console.error((err as Error).message);
  process.exit(1);
}
