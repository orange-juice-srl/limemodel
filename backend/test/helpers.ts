import { randomBytes } from "node:crypto";
import type { ClassifierOutput } from "@lime/shared";
import request from "supertest";
import { MemoryAuditSink } from "../src/audit/logger.js";
import { createApp } from "../src/app.js";
import { loadConfig, type Config } from "../src/config.js";
import type { ClassifierInput, ClassifierResult, PolicyClassifier } from "../src/harness/classifier.js";
import { MemoryTtlStore } from "../src/store/kvStore.js";

export const EXT_ID = "abcdefghijklmnopabcdefghijklmnop";
export const EXT_REDIRECT = `https://${EXT_ID}.chromiumapp.org/cb`;

export function testConfig(overrides: Record<string, string> = {}): Config {
  return loadConfig({
    NODE_ENV: "test",
    PUBLIC_BASE_URL: "http://localhost:8787",
    SESSION_JWT_SECRET: "x".repeat(48),
    DATA_ENCRYPTION_KEY: randomBytes(32).toString("base64"),
    OIDC_AUTHORIZATION_ENDPOINT: "https://idp.example.com/authorize",
    OIDC_TOKEN_ENDPOINT: "https://idp.example.com/token",
    OIDC_USERINFO_ENDPOINT: "https://idp.example.com/userinfo",
    OIDC_REVOCATION_ENDPOINT: "https://idp.example.com/revoke",
    OIDC_CLIENT_ID: "lime-client",
    OIDC_CLIENT_SECRET: "provider-secret",
    ALLOWED_EXTENSION_IDS: EXT_ID,
    CLASSIFIER_ENABLED: "false",
    AUDIT_LOG_PATH: "",
    ...overrides,
  });
}

export class StubClassifier implements PolicyClassifier {
  calls: ClassifierInput[] = [];
  constructor(public next: ClassifierResult | ((i: ClassifierInput) => ClassifierResult) = { ok: false, reason: "TIER2_UNAVAILABLE" }) {}
  async classify(input: ClassifierInput): Promise<ClassifierResult> {
    this.calls.push(input);
    return typeof this.next === "function" ? this.next(input) : this.next;
  }
  static returning(output: Partial<ClassifierOutput>): StubClassifier {
    return new StubClassifier({
      ok: true,
      output: {
        verdict: "ALLOW",
        risk_level: "LOW",
        triggered_rules: [],
        findings: [],
        sanitized_payload: null,
        audit_note: "ok",
        ...output,
      },
    });
  }
}

/** A fake OAuth provider reachable only through the injected fetch. */
export function fakeProvider(opts: { sub?: string; role?: string | string[]; failToken?: boolean; failRefresh?: boolean } = {}) {
  const calls: { url: string; body?: URLSearchParams; headers?: Record<string, string> }[] = [];
  const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const body = init?.body instanceof URLSearchParams ? init.body : undefined;
    calls.push({ url, body, headers: init?.headers as Record<string, string> });
    const json = (status: number, data: unknown) =>
      new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
    if (url === "https://idp.example.com/token") {
      if (body?.get("grant_type") === "refresh_token") {
        return opts.failRefresh ? json(400, { error: "invalid_grant" }) : json(200, { access_token: "at2", token_type: "Bearer", refresh_token: "rt2" });
      }
      if (opts.failToken) return json(400, { error: "invalid_grant" });
      return json(200, { access_token: "provider-access-token", token_type: "Bearer", refresh_token: "provider-refresh-token", expires_in: 3600 });
    }
    if (url === "https://idp.example.com/userinfo") {
      return json(200, { sub: opts.sub ?? "user-123", email: "u@example.com", lime_role: opts.role });
    }
    if (url === "https://idp.example.com/revoke") return new Response(null, { status: 200 });
    return json(404, {});
  }) as typeof fetch;
  return { fetchImpl, calls };
}

export function buildTestApp(opts: { classifier?: PolicyClassifier; config?: Config; provider?: ReturnType<typeof fakeProvider> } = {}) {
  const config = opts.config ?? testConfig();
  const store = new MemoryTtlStore();
  const audit = new MemoryAuditSink();
  const classifier = opts.classifier ?? new StubClassifier();
  const provider = opts.provider ?? fakeProvider();
  const built = createApp({ config, store, audit, classifier, fetch: provider.fetchImpl });
  return { ...built, config, store, audit, classifier, provider };
}

/** Run the full login -> callback dance and return the session token. */
export async function login(app: ReturnType<typeof buildTestApp>["app"]): Promise<string> {
  const state = "client-state-0123456789";
  const loginRes = await request(app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state });
  const providerState = new URL(loginRes.headers.location!).searchParams.get("state")!;
  const cb = await request(app).get("/auth/callback").query({ code: "auth-code", state: providerState });
  const frag = new URLSearchParams(new URL(cb.headers.location!).hash.slice(1));
  if (!frag.get("session_token")) throw new Error(`login failed: ${cb.headers.location}`);
  return frag.get("session_token")!;
}
