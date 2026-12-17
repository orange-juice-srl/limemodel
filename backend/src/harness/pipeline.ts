import { randomUUID } from "node:crypto";
import {
  isPiiCategory,
  isSecretCategory,
  maxRisk,
  maxVerdict,
  type ActorRole,
  type Finding,
  type InspectRequest,
  type JsonValue,
  type PolicyVerdict,
  type RiskLevel,
  type Verdict,
} from "@lime/shared";
import { findAmbiguousTerms } from "./ambiguity.js";
import type { PolicyClassifier } from "./classifier.js";
import type { Detection } from "./detectors.js";
import { maskPayload, scanPayload, type LocatedDetection, type Payload } from "./payload.js";
import { itemKey, type RedactionVault, type VaultItem } from "./vault.js";

export interface InspectContext {
  userId: string;
  actorRole: ActorRole;
  authSessionId: string;
}

const EXTERNAL_DESTINATIONS = new Set(["external_llm", "third_party_api"]);
const DEFAULT_CONVERSATION = "default";

const RISK_BY_CATEGORY: Record<string, RiskLevel> = {
  PRIVATE_KEY: "HIGH",
  API_KEY: "HIGH",
  BEARER_TOKEN: "HIGH",
  SECRET: "HIGH",
  CREDIT_CARD: "MEDIUM",
  TAX_ID: "MEDIUM",
  EMAIL: "LOW",
  PHONE: "LOW",
};

const unique = (xs: Iterable<string>) => [...new Set(xs)];

function countByCategory(dets: LocatedDetection[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const d of dets) out[d.category] = (out[d.category] ?? 0) + 1;
  return out;
}

export class InspectionPipeline {
  constructor(
    private readonly vault: RedactionVault,
    private readonly classifier: PolicyClassifier,
    private readonly now: () => number = () => performance.now(),
  ) {}

  async inspect(req: InspectRequest, ctx: InspectContext, requestId: string = randomUUID()): Promise<PolicyVerdict> {
    const started = this.now();
    const conversationId = req.sessionId ?? DEFAULT_CONVERSATION;
    const payload = req.payload as Payload;

    /* ---------------- Tier 1: deterministic ---------------- */
    const { detections, texts } = scanPayload(payload);
    const secrets = detections.filter((d) => isSecretCategory(d.category));
    const ambiguous = findAmbiguousTerms(texts);
    const detectionRules = unique(detections.map((d) => d.rule));

    // Hard rule: a credential heading off-box is blocked outright; nothing is stored.
    if (secrets.length > 0 && EXTERNAL_DESTINATIONS.has(req.destination)) {
      return {
        requestId,
        verdict: "BLOCK",
        risk_level: "CRITICAL",
        triggered_rules: unique(["HARD_BLOCK_SECRET_TO_EXTERNAL", ...detectionRules]),
        findings: detections.map((d) => ({ category: d.category, source: "TIER_1", path: d.path, severity: RISK_BY_CATEGORY[d.category] })),
        sanitized_payload: null,
        audit_note: `Blocked: ${secrets.length} credential(s) detected in payload bound for ${req.destination}.`,
        tier_used: "TIER_1",
        latency_ms: this.elapsed(started),
      };
    }

    // Reversible masking for PII; irreversible redaction for secrets (internal destinations only reach here).
    const piiItems: VaultItem[] = detections
      .filter((d) => isPiiCategory(d.category))
      .map((d) => ({ category: d.category as VaultItem["category"], value: d.value }));
    const placeholders = piiItems.length
      ? await this.vault.assign(ctx.authSessionId, conversationId, piiItems)
      : new Map<string, string>();

    const replacement = (d: Detection): string =>
      isPiiCategory(d.category)
        ? placeholders.get(itemKey({ category: d.category, value: d.value })) ?? `[REDACTED_${d.category}]`
        : `[REDACTED_${d.category}]`;

    const masked = detections.length ? maskPayload(payload, replacement) : payload;

    const findings: Finding[] = detections.map((d) => ({
      category: d.category,
      source: "TIER_1",
      path: d.path,
      placeholder: isPiiCategory(d.category)
        ? placeholders.get(itemKey({ category: d.category, value: d.value }))
        : undefined,
      severity: RISK_BY_CATEGORY[d.category],
    }));

    let verdict: Verdict = detections.length ? "MASK" : "ALLOW";
    let risk: RiskLevel = detections.reduce<RiskLevel>((r, d) => maxRisk(r, RISK_BY_CATEGORY[d.category] ?? "LOW"), "LOW");
    let rules = detectionRules;
    let auditNote = detections.length
      ? `Tier 1 masked ${detections.length} sensitive value(s).`
      : "Tier 1 found no sensitive values.";
    let sanitized: Payload | null = masked;

    /* ---------------- Tier 2: LLM policy classifier (fallback only) ---------------- */
    const toolEgress = req.checkpoint === "TOOL_ARGS" && req.destination !== "internal_db";
    const needsTier2 = ambiguous.length > 0 || toolEgress;

    if (!needsTier2) {
      return { requestId, verdict, risk_level: risk, triggered_rules: rules, findings, sanitized_payload: sanitized as JsonValue, audit_note: auditNote, tier_used: "TIER_1", latency_ms: this.elapsed(started) };
    }

    const escalationRules = [...ambiguous, ...(toolEgress ? ["TOOL_ARGS_EGRESS"] : [])];
    const result = await this.classifier.classify({
      actorRole: ctx.actorRole,
      checkpoint: req.checkpoint,
      destination: req.destination,
      maskedPayload: typeof masked === "string" ? masked : JSON.stringify(masked),
      tier1Categories: countByCategory(detections),
      ambiguousTerms: ambiguous,
    });

    if (!result.ok) {
      // Fail closed.
      verdict = maxVerdict(verdict, "ROUTE_HUMAN");
      risk = maxRisk(risk, "HIGH");
      rules = unique([...rules, ...escalationRules, result.reason]);
      auditNote = `Tier 2 classifier did not return a valid decision (${result.reason}); routed to human review.`;
    } else {
      const out = result.output;
      verdict = maxVerdict(verdict, out.verdict);
      risk = maxRisk(risk, out.risk_level);
      rules = unique([...rules, ...escalationRules, ...out.triggered_rules]);
      findings.push(...out.findings.map((f) => ({ category: f.category, source: "TIER_2" as const, description: f.description, severity: f.severity })));
      auditNote = out.audit_note;

      if (out.verdict === "MASK" && out.sanitized_payload !== null) {
        const adopted = await this.adoptSanitized(out.sanitized_payload, masked, ctx, conversationId);
        if (adopted.ok) sanitized = adopted.payload;
        else rules = unique([...rules, "TIER2_SANITIZED_DISCARDED"]);
      }
    }

    if (verdict === "BLOCK") sanitized = null;

    return {
      requestId,
      verdict,
      risk_level: risk,
      triggered_rules: rules,
      findings,
      sanitized_payload: sanitized as JsonValue | null,
      audit_note: auditNote,
      tier_used: "TIER_1+TIER_2",
      latency_ms: this.elapsed(started),
    };
  }

  /**
   * Accept the classifier's sanitized payload only after re-running Tier 1 on
   * it (the model must never be able to re-introduce raw values), and only if
   * it keeps the payload's shape.
   */
  private async adoptSanitized(
    text: string,
    masked: Payload,
    ctx: InspectContext,
    conversationId: string,
  ): Promise<{ ok: true; payload: Payload } | { ok: false }> {
    let candidate: Payload = text;
    if (typeof masked !== "string") {
      try {
        const parsed = JSON.parse(text) as unknown;
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed) !== Array.isArray(masked)) return { ok: false };
        candidate = parsed as Payload;
      } catch {
        return { ok: false };
      }
    }
    const { detections } = scanPayload(candidate);
    if (detections.some((d) => isSecretCategory(d.category))) return { ok: false };
    if (detections.length === 0) return { ok: true, payload: candidate };
    const items = detections.map((d) => ({ category: d.category as VaultItem["category"], value: d.value }));
    const map = await this.vault.assign(ctx.authSessionId, conversationId, items);
    return {
      ok: true,
      payload: maskPayload(candidate, (d) => map.get(itemKey({ category: d.category as VaultItem["category"], value: d.value })) ?? `[REDACTED_${d.category}]`),
    };
  }

  private elapsed(started: number): number {
    return Math.round((this.now() - started) * 100) / 100;
  }
}
