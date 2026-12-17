import { z } from "zod";

/* ------------------------------------------------------------------ */
/* Enumerations                                                        */
/* ------------------------------------------------------------------ */

export const CheckpointSchema = z.enum([
  "USER_INPUT",
  "RETRIEVED_CONTEXT",
  "TOOL_ARGS",
  "MODEL_OUTPUT",
]);
export type Checkpoint = z.infer<typeof CheckpointSchema>;

export const DestinationSchema = z.enum([
  "external_llm",
  "internal_db",
  "third_party_api",
  "user_ui",
]);
export type Destination = z.infer<typeof DestinationSchema>;

export const VerdictSchema = z.enum(["ALLOW", "MASK", "ROUTE_HUMAN", "BLOCK"]);
export type Verdict = z.infer<typeof VerdictSchema>;

export const RiskLevelSchema = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const ActorRoleSchema = z.enum(["admin", "reviewer", "member", "viewer"]);
export type ActorRole = z.infer<typeof ActorRoleSchema>;

export const TierUsedSchema = z.enum(["TIER_1", "TIER_1+TIER_2"]);
export type TierUsed = z.infer<typeof TierUsedSchema>;

/** Categories that represent credentials. Never reversible, never rehydrated. */
export const SECRET_CATEGORIES = [
  "PRIVATE_KEY",
  "API_KEY",
  "BEARER_TOKEN",
  "SECRET",
] as const;

/** Categories that represent personal data. Reversibly masked. */
export const PII_CATEGORIES = ["CREDIT_CARD", "TAX_ID", "EMAIL", "PHONE"] as const;

export const SensitiveCategorySchema = z.enum([...SECRET_CATEGORIES, ...PII_CATEGORIES]);
export type SensitiveCategory = z.infer<typeof SensitiveCategorySchema>;
export type SecretCategory = (typeof SECRET_CATEGORIES)[number];
export type PiiCategory = (typeof PII_CATEGORIES)[number];

export function isSecretCategory(c: string): c is SecretCategory {
  return (SECRET_CATEGORIES as readonly string[]).includes(c);
}
export function isPiiCategory(c: string): c is PiiCategory {
  return (PII_CATEGORIES as readonly string[]).includes(c);
}

/** Ordering helpers: higher index == more severe. */
export const VERDICT_SEVERITY: readonly Verdict[] = ["ALLOW", "MASK", "ROUTE_HUMAN", "BLOCK"];
export const RISK_SEVERITY: readonly RiskLevel[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

export function maxVerdict(a: Verdict, b: Verdict): Verdict {
  return VERDICT_SEVERITY.indexOf(a) >= VERDICT_SEVERITY.indexOf(b) ? a : b;
}
export function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_SEVERITY.indexOf(a) >= RISK_SEVERITY.indexOf(b) ? a : b;
}

/* ------------------------------------------------------------------ */
/* /api/inspect                                                        */
/* ------------------------------------------------------------------ */

/** A JSON value (payloads may be arbitrary JSON objects). */
export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export const JsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.string(),
    z.number(),
    z.boolean(),
    z.null(),
    z.array(JsonValueSchema),
    z.record(JsonValueSchema),
  ]),
);

/** Conversation-scoped identifier for the redaction vault. */
export const ConversationIdSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9_.:-]+$/, "sessionId may only contain [A-Za-z0-9_.:-]");

export const InspectRequestSchema = z
  .object({
    checkpoint: CheckpointSchema,
    destination: DestinationSchema,
    payload: z.union([z.string(), z.record(JsonValueSchema), z.array(JsonValueSchema)]),
    sessionId: ConversationIdSchema.optional(),
  })
  .strict();
export type InspectRequest = z.infer<typeof InspectRequestSchema>;

/**
 * A finding NEVER carries the raw sensitive value: only its category,
 * placeholder (if reversibly masked), location and which tier produced it.
 */
export const FindingSchema = z.object({
  category: z.string().min(1).max(64),
  source: z.enum(["TIER_1", "TIER_2"]),
  placeholder: z.string().max(64).optional(),
  path: z.string().max(512).optional(),
  description: z.string().max(500).optional(),
  severity: RiskLevelSchema.optional(),
});
export type Finding = z.infer<typeof FindingSchema>;

/** The response of POST /api/inspect. */
export const PolicyVerdictSchema = z.object({
  requestId: z.string(),
  verdict: VerdictSchema,
  risk_level: RiskLevelSchema,
  triggered_rules: z.array(z.string()),
  findings: z.array(FindingSchema),
  sanitized_payload: z.union([z.string(), JsonValueSchema]).nullable(),
  audit_note: z.string(),
  tier_used: TierUsedSchema,
  latency_ms: z.number().nonnegative(),
});
export type PolicyVerdict = z.infer<typeof PolicyVerdictSchema>;

/* ------------------------------------------------------------------ */
/* Tier 2 classifier contract (what the LLM must return)              */
/* ------------------------------------------------------------------ */

/** Rule identifiers are constrained so free text can never leak into audit logs. */
export const RuleIdSchema = z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/);

export const ClassifierFindingSchema = z
  .object({
    category: z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/),
    description: z.string().max(500),
    severity: RiskLevelSchema,
  })
  .strict();

export const ClassifierOutputSchema = z
  .object({
    verdict: VerdictSchema,
    risk_level: RiskLevelSchema,
    triggered_rules: z.array(RuleIdSchema).max(32),
    findings: z.array(ClassifierFindingSchema).max(32),
    sanitized_payload: z.string().max(200_000).nullable(),
    audit_note: z.string().max(1000),
  })
  .strict();
export type ClassifierOutput = z.infer<typeof ClassifierOutputSchema>;

/* ------------------------------------------------------------------ */
/* /api/rehydrate                                                      */
/* ------------------------------------------------------------------ */

export const RehydrateRequestSchema = z
  .object({
    sessionId: ConversationIdSchema,
    text: z.string().max(500_000),
  })
  .strict();
export type RehydrateRequest = z.infer<typeof RehydrateRequestSchema>;

export const RehydrateResponseSchema = z.object({
  requestId: z.string(),
  text: z.string(),
  restored: z.number().int().nonnegative(),
  /** Placeholders left in place because the actor's role may not see that category. */
  withheld: z.array(z.object({ placeholder: z.string(), category: z.string() })),
  /** Placeholders that matched the pattern but are unknown/expired in this session. */
  unknown: z.array(z.string()),
});
export type RehydrateResponse = z.infer<typeof RehydrateResponseSchema>;

/* ------------------------------------------------------------------ */
/* Audit log                                                           */
/* ------------------------------------------------------------------ */

/**
 * The ONLY shape that may be written to the audit log. `.strict()` makes the
 * writer reject any extra key, so payloads / values can never slip in.
 */
export const AuditLogSchema = z
  .object({
    timestamp: z.string().datetime(),
    event: z.enum(["inspect", "rehydrate"]),
    requestId: z.string().max(64),
    userId: z.string().max(256),
    actorRole: ActorRoleSchema,
    checkpoint: CheckpointSchema.nullable(),
    destination: DestinationSchema.nullable(),
    verdict: VerdictSchema.nullable(),
    risk_level: RiskLevelSchema.nullable(),
    triggered_rules: z.array(RuleIdSchema),
    tier_used: TierUsedSchema.nullable(),
    latency_ms: z.number().nonnegative(),
  })
  .strict();
export type AuditLog = z.infer<typeof AuditLogSchema>;

/* ------------------------------------------------------------------ */
/* Placeholders                                                        */
/* ------------------------------------------------------------------ */

/** Matches placeholders like [EMAIL_1], [TAX_ID_12], [CREDIT_CARD_3]. */
export const PLACEHOLDER_PATTERN = /\[([A-Z][A-Z_]*?)_(\d{1,6})\]/g;
