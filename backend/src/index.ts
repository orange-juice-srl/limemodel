import "dotenv/config";
import { loadConfig } from "./config.js";
import { buildServer } from "./server.js";

function main(): void {
  const config = loadConfig();
  const { app, store, audit } = buildServer(config);

  const server = app.listen(config.port, () => {
    console.log(
      JSON.stringify({
        level: "info",
        msg: "lime backend listening",
        port: config.port,
        env: config.env,
        store: config.databaseUrl ? "postgres" : "memory",
        classifier: config.classifier.enabled ? config.classifier.model : "disabled",
      }),
    );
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
