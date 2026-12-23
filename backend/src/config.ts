import { ActorRoleSchema, PII_CATEGORIES, type ActorRole, type PiiCategory } from "@lime/shared";
import { z } from "zod";

const bool = z
  .enum(["true", "false", "1", "0", ""])
  .optional()
  .transform((v) => v === "true" || v === "1");

const csv = z
  .string()
  .optional()
  .transform((v) =>
    (v ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );

const optionalUrl = z
  .string()
  .optional()
  .transform((v) => (v && v.trim() !== "" ? v.trim() : undefined))
  .pipe(z.string().url().optional());

const RehydratePolicySchema = z.record(
  ActorRoleSchema,
  z.array(z.enum(PII_CATEGORIES)),
);

const DEFAULT_REHYDRATE_POLICY: Record<ActorRole, PiiCategory[]> = {
  admin: ["CREDIT_CARD", "TAX_ID", "EMAIL", "PHONE"],
  reviewer: ["CREDIT_CARD", "TAX_ID", "EMAIL", "PHONE"],
  member: ["EMAIL", "PHONE"],
  viewer: [],
};

const EnvSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().min(1).max(65535).default(8787),
    PUBLIC_BASE_URL: z.string().url().default("http://localhost:8787"),
    TRUST_PROXY: z.string().optional(),

    SESSION_JWT_SECRET: z.string().min(32, "SESSION_JWT_SECRET must be at least 32 characters"),
    SESSION_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
    SESSION_MAX_AGE_SECONDS: z.coerce.number().int().min(300).max(7 * 24 * 3600).default(12 * 3600),
    JWT_ISSUER: z.string().default("lime"),
    JWT_AUDIENCE: z.string().default("lime-extension"),
    DATA_ENCRYPTION_KEY: z
      .string()
      .refine((v) => Buffer.from(v, "base64").length === 32, "DATA_ENCRYPTION_KEY must be 32 bytes, base64-encoded"),

    OIDC_AUTHORIZATION_ENDPOINT: optionalUrl,
    OIDC_TOKEN_ENDPOINT: optionalUrl,
    OIDC_USERINFO_ENDPOINT: optionalUrl,
    OIDC_JWKS_URI: optionalUrl,
    OIDC_ISSUER: z.string().optional(),
    OIDC_REVOCATION_ENDPOINT: optionalUrl,
    OIDC_CLIENT_ID: z.string().optional(),
    OIDC_CLIENT_SECRET: z.string().optional(),
    OIDC_SCOPES: z.string().default("openid email profile offline_access"),
    OIDC_ROLE_CLAIM: z.string().default("lime_role"),
    DEFAULT_ACTOR_ROLE: ActorRoleSchema.default("member"),

    ALLOWED_EXTENSION_IDS: csv,
    ALLOW_DEV_REDIRECTS: z.enum(["true", "false", "1", "0", ""]).optional(),
    CORS_ALLOWED_ORIGINS: csv,

    CLASSIFIER_ENABLED: z.enum(["true", "false", "1", "0", ""]).optional(),
    LLM_BASE_URL: optionalUrl,
    LLM_API_KEY: z.string().optional(),
    LLM_MODEL: z.string().default("claude-opus-5-5"),
    LLM_EFFORT: z.enum(["low", "medium", "high", "xhigh", "max"]).default("low"),
    LLM_TIMEOUT_MS: z.coerce.number().int().min(500).max(120_000).default(15_000),
    LLM_SERVER_FALLBACKS: z.enum(["true", "false", "1", "0", ""]).optional(),

    REDACTION_TTL_SECONDS: z.coerce.number().int().min(60).max(7 * 24 * 3600).default(3600),
    REHYDRATE_POLICY: z.string().optional(),
    MAX_PAYLOAD_BYTES: z.coerce.number().int().min(1024).max(5 * 1024 * 1024).default(256 * 1024),

    DATABASE_URL: z.string().optional(),

    AUDIT_LOG_PATH: z.string().default("./logs/audit.jsonl"),
    AUDIT_LOG_STDOUT: bool,
  })
  .superRefine((env, ctx) => {
    const oidcCore = [env.OIDC_AUTHORIZATION_ENDPOINT, env.OIDC_TOKEN_ENDPOINT, env.OIDC_CLIENT_ID];
    const authConfigured = oidcCore.every(Boolean);
    if (!authConfigured && oidcCore.some(Boolean)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Set all of OIDC_AUTHORIZATION_ENDPOINT, OIDC_TOKEN_ENDPOINT and OIDC_CLIENT_ID, or none",
      });
    }
    if (authConfigured && !env.OIDC_USERINFO_ENDPOINT && !env.OIDC_JWKS_URI) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Set OIDC_JWKS_URI (+ OIDC_ISSUER) to verify id_tokens, or OIDC_USERINFO_ENDPOINT",
      });
    }
    if (env.OIDC_JWKS_URI && !env.OIDC_ISSUER) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "OIDC_ISSUER is required with OIDC_JWKS_URI" });
    }
    if (env.NODE_ENV === "production") {
      if (!env.PUBLIC_BASE_URL.startsWith("https://")) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: "PUBLIC_BASE_URL must be https in production" });
      }
      if (authConfigured && env.ALLOWED_EXTENSION_IDS.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: "ALLOWED_EXTENSION_IDS is required in production once sign-in is configured",
        });
      }
    }
  });

export interface Config {
  env: "development" | "test" | "production";
  port: number;
  publicBaseUrl: string;
  callbackUrl: string;
  trustProxy: string | undefined;
  session: {
    jwtSecret: Uint8Array;
    ttlSeconds: number;
    maxAgeSeconds: number;
    issuer: string;
    audience: string;
  };
  dataEncryptionKey: Buffer;
  /** null until an identity provider is configured; /auth then answers 503. */
  oidc: {
    authorizationEndpoint: string;
    tokenEndpoint: string;
    userinfoEndpoint?: string;
    jwksUri?: string;
    issuer?: string;
    revocationEndpoint?: string;
    clientId: string;
    clientSecret?: string;
    scopes: string;
    roleClaim: string;
    defaultRole: ActorRole;
  } | null;
  databaseUrl: string | undefined;
  redirects: {
    allowedExtensionIds: string[];
    allowDevRedirects: boolean;
  };
  corsAllowedOrigins: string[];
  classifier: {
    enabled: boolean;
    baseUrl?: string;
    apiKey?: string;
    model: string;
    effort: "low" | "medium" | "high" | "xhigh" | "max";
    timeoutMs: number;
    serverFallbacks: boolean;
  };
  redactionTtlSeconds: number;
  rehydratePolicy: Record<ActorRole, PiiCategory[]>;
  maxPayloadBytes: number;
  audit: { path: string; stdout: boolean };
}

function flag(v: string | undefined, fallback: boolean): boolean {
  if (v === undefined || v === "") return fallback;
  return v === "true" || v === "1";
}

export function loadConfig(source: NodeJS.ProcessEnv = process.env): Config {
  // On Vercel, default the public origin to the project's production domain.
  const vercelUrl = source.VERCEL_PROJECT_PRODUCTION_URL;
  const parsed = EnvSchema.safeParse({
    ...source,
    PUBLIC_BASE_URL: source.PUBLIC_BASE_URL || (vercelUrl ? `https://${vercelUrl}` : undefined),
    // Serverless filesystems are ephemeral: on Vercel, audit lines go to the platform log stream.
    ...(source.VERCEL && source.AUDIT_LOG_PATH === undefined ? { AUDIT_LOG_PATH: "", AUDIT_LOG_STDOUT: "true" } : {}),
  });
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  - ${i.path.join(".") || "(env)"}: ${i.message}`);
    throw new Error(`Invalid configuration:\n${issues.join("\n")}`);
  }
  const e = parsed.data;

  let rehydratePolicy = DEFAULT_REHYDRATE_POLICY;
  if (e.REHYDRATE_POLICY) {
    const custom = RehydratePolicySchema.safeParse(JSON.parse(e.REHYDRATE_POLICY));
    if (!custom.success) throw new Error("Invalid REHYDRATE_POLICY JSON");
    rehydratePolicy = { ...DEFAULT_REHYDRATE_POLICY, ...custom.data };
  }

  const publicBaseUrl = e.PUBLIC_BASE_URL.replace(/\/+$/, "");
  return {
    env: e.NODE_ENV,
    port: e.PORT,
    publicBaseUrl,
    callbackUrl: `${publicBaseUrl}/auth/callback`,
    trustProxy: e.TRUST_PROXY,
    session: {
      jwtSecret: new TextEncoder().encode(e.SESSION_JWT_SECRET),
      ttlSeconds: e.SESSION_TTL_SECONDS,
      maxAgeSeconds: e.SESSION_MAX_AGE_SECONDS,
      issuer: e.JWT_ISSUER,
      audience: e.JWT_AUDIENCE,
    },
    dataEncryptionKey: Buffer.from(e.DATA_ENCRYPTION_KEY, "base64"),
    oidc:
      e.OIDC_AUTHORIZATION_ENDPOINT && e.OIDC_TOKEN_ENDPOINT && e.OIDC_CLIENT_ID
        ? {
      authorizationEndpoint: e.OIDC_AUTHORIZATION_ENDPOINT,
      tokenEndpoint: e.OIDC_TOKEN_ENDPOINT,
      userinfoEndpoint: e.OIDC_USERINFO_ENDPOINT,
      jwksUri: e.OIDC_JWKS_URI,
      issuer: e.OIDC_ISSUER,
      revocationEndpoint: e.OIDC_REVOCATION_ENDPOINT,
      clientId: e.OIDC_CLIENT_ID,
      clientSecret: e.OIDC_CLIENT_SECRET || undefined,
      scopes: e.OIDC_SCOPES,
      roleClaim: e.OIDC_ROLE_CLAIM,
      defaultRole: e.DEFAULT_ACTOR_ROLE,
          }
        : null,
    databaseUrl: e.DATABASE_URL || undefined,
    redirects: {
      allowedExtensionIds: e.ALLOWED_EXTENSION_IDS,
      allowDevRedirects: flag(e.ALLOW_DEV_REDIRECTS, e.NODE_ENV !== "production"),
    },
    corsAllowedOrigins: e.CORS_ALLOWED_ORIGINS,
    classifier: {
      enabled: flag(e.CLASSIFIER_ENABLED, true),
      baseUrl: e.LLM_BASE_URL,
      apiKey: e.LLM_API_KEY || undefined,
      model: e.LLM_MODEL,
      effort: e.LLM_EFFORT,
      timeoutMs: e.LLM_TIMEOUT_MS,
      serverFallbacks: flag(e.LLM_SERVER_FALLBACKS, !e.LLM_BASE_URL),
    },
    redactionTtlSeconds: e.REDACTION_TTL_SECONDS,
    rehydratePolicy,
    maxPayloadBytes: e.MAX_PAYLOAD_BYTES,
    audit: { path: e.AUDIT_LOG_PATH, stdout: e.AUDIT_LOG_STDOUT },
  };
}
