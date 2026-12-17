import { InspectRequestSchema, RehydrateRequestSchema, type AuditLog, type PiiCategory } from "@lime/shared";
import { Router } from "express";
import type { AuditSink } from "../audit/logger.js";
import type { Config } from "../config.js";
import { HttpError } from "../http/errors.js";
import { exceedsDepth } from "./payload.js";
import type { InspectionPipeline } from "./pipeline.js";
import type { RedactionVault } from "./vault.js";

export function harnessRouter(deps: {
  config: Config;
  pipeline: InspectionPipeline;
  vault: RedactionVault;
  audit: AuditSink;
}): Router {
  const { config, pipeline, vault, audit } = deps;
  const router = Router();

  router.post("/inspect", async (req, res) => {
    const auth = req.auth!;
    if (exceedsDepth(req.body)) throw new HttpError(400, "payload_too_deep");
    const parsed = InspectRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      // Report field paths only; never echo the offending values.
      throw new HttpError(400, "invalid_request", parsed.error.issues.map((i) => i.path.join(".") || "body").join(", "));
    }

    const result = await pipeline.inspect(
      parsed.data,
      { userId: auth.userId, actorRole: auth.actorRole, authSessionId: auth.sessionId },
      req.requestId,
    );

    const entry: AuditLog = {
      timestamp: new Date().toISOString(),
      event: "inspect",
      requestId: result.requestId,
      userId: auth.userId,
      actorRole: auth.actorRole,
      checkpoint: parsed.data.checkpoint,
      destination: parsed.data.destination,
      verdict: result.verdict,
      risk_level: result.risk_level,
      triggered_rules: result.triggered_rules,
      tier_used: result.tier_used,
      latency_ms: result.latency_ms,
    };
    audit.write(entry);

    res.json(result);
  });

  router.post("/rehydrate", async (req, res) => {
    const started = performance.now();
    const auth = req.auth!;
    const parsed = RehydrateRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      throw new HttpError(400, "invalid_request", parsed.error.issues.map((i) => i.path.join(".") || "body").join(", "));
    }

    const allowed = new Set<PiiCategory>(config.rehydratePolicy[auth.actorRole] ?? []);
    const result = await vault.rehydrate(auth.sessionId, parsed.data.sessionId, parsed.data.text, allowed);

    const rules = [
      ...(result.restored > 0 ? ["REHYDRATE_RESTORED"] : []),
      ...(result.withheld.length > 0 ? ["REHYDRATE_WITHHELD_BY_ROLE"] : []),
      ...(result.unknown.length > 0 ? ["REHYDRATE_UNKNOWN_PLACEHOLDER"] : []),
    ];
    audit.write({
      timestamp: new Date().toISOString(),
      event: "rehydrate",
      requestId: req.requestId,
      userId: auth.userId,
      actorRole: auth.actorRole,
      checkpoint: null,
      destination: null,
      verdict: null,
      risk_level: null,
      triggered_rules: rules,
      tier_used: null,
      latency_ms: Math.round((performance.now() - started) * 100) / 100,
    });

    // Rehydrated text contains raw PII: make sure nothing caches it.
    res.setHeader("Cache-Control", "no-store");
    res.json({ requestId: req.requestId, ...result });
  });

  return router;
}
