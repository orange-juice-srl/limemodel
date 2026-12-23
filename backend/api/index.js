// Vercel Function entry point. Uses the compiled backend (built by vercel.json's buildCommand).
// One Express app per instance; all shared state lives in Postgres (DATABASE_URL).
import { loadConfig } from "../dist/config.js";
import { buildServer } from "../dist/server.js";

const { app } = buildServer(loadConfig());

export default app;
