import { describe, expect, it } from "vitest";
import type { PolicyVerdict } from "@lime/shared";
import { buildLoginUrl, parseAuthRedirect, randomState } from "../src/lib/auth";
import { decidePaste } from "../src/lib/decision";
import { parseRequest } from "../src/lib/messages";
import { buildManifest } from "../manifest";

const REDIRECT = "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/cb";

describe("auth helpers", () => {
  it("builds the login URL", () => {
    const u = new URL(buildLoginUrl("https://api.lime.dev", REDIRECT, "s".repeat(20)));
    expect(u.pathname).toBe("/auth/login");
    expect(u.searchParams.get("redirect_uri")).toBe(REDIRECT);
  });
  it("generates url-safe states", () => {
    expect(randomState()).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
  it("parses a successful redirect", () => {
    const r = parseAuthRedirect(`${REDIRECT}#session_token=a.b.c&token_type=Bearer&expires_in=900&state=xyz`, REDIRECT, "xyz", 1000);
    expect(r).toEqual({ token: "a.b.c", expiresAt: 1000 + 900_000 });
  });
  it("rejects state mismatch, errors and foreign redirects", () => {
    expect(() => parseAuthRedirect(`${REDIRECT}#session_token=a.b.c&expires_in=900&state=evil`, REDIRECT, "xyz")).toThrow("state_mismatch");
    expect(() => parseAuthRedirect(`${REDIRECT}#error=access_denied&state=xyz`, REDIRECT, "xyz")).toThrow("access_denied");
    expect(() => parseAuthRedirect(`https://evil.com/cb#session_token=a&expires_in=1&state=xyz`, REDIRECT, "xyz")).toThrow("unexpected_redirect");
  });
});

describe("message validation", () => {
  it("accepts well-formed requests and rejects the rest", () => {
    expect(parseRequest({ type: "lime/inspect", checkpoint: "USER_INPUT", destination: "external_llm", payload: "x" })).toBeTruthy();
    expect(parseRequest({ type: "lime/inspect", checkpoint: "NOPE", destination: "external_llm", payload: "x" })).toBeNull();
    expect(parseRequest({ type: "lime/setProtection", enabled: "yes" })).toBeNull();
    expect(parseRequest({ type: "lime/evil" })).toBeNull();
    expect(parseRequest(null)).toBeNull();
  });
});

describe("paste decisions", () => {
  const v = (verdict: PolicyVerdict["verdict"], sanitized: string | null = null): PolicyVerdict => ({
    requestId: "r", verdict, risk_level: "LOW", triggered_rules: [], findings: [], sanitized_payload: sanitized, audit_note: "", tier_used: "TIER_1", latency_ms: 1,
  });
  it("inserts allowed or masked text and holds everything else", () => {
    expect(decidePaste("hi", v("ALLOW"))).toEqual({ action: "insert", text: "hi" });
    expect(decidePaste("a@b.io", v("MASK", "[EMAIL_1]"))).toMatchObject({ action: "insert", text: "[EMAIL_1]" });
    expect(decidePaste("x", v("MASK", null)).action).toBe("hold");
    expect(decidePaste("x", v("ROUTE_HUMAN")).action).toBe("hold");
    expect(decidePaste("x", v("BLOCK")).action).toBe("hold");
    expect(decidePaste("x", null).action).toBe("hold");
  });
});

describe("manifest", () => {
  it("requests only identity + storage and the backend host", () => {
    const m = buildManifest({ VITE_LIME_API_BASE: "https://api.lime.dev/" }, "1.0.0");
    expect(m.manifest_version).toBe(3);
    expect(m.permissions).toEqual(["identity", "storage"]);
    expect(m.host_permissions).toEqual(["https://api.lime.dev/*"]);
    expect(m.content_security_policy.extension_pages).toContain("script-src 'self'");
  });
});
