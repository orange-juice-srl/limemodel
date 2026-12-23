import { describe, expect, it } from "vitest";
import request from "supertest";
import { buildTestApp, login, StubClassifier } from "./helpers.js";

const RAW = {
  email: "jane.doe@acme.com",
  phone: "(415) 555-0132",
  ssn: "123-45-6789",
  card: "4111 1111 1111 1111",
  apiKey: "sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345",
};

async function setup(classifier?: StubClassifier) {
  const t = buildTestApp({ classifier });
  const token = await login(t.app);
  const inspect = (body: unknown) =>
    request(t.app).post("/api/inspect").set("Authorization", `Bearer ${token}`).send(body as object);
  return { ...t, token, inspect };
}

describe("POST /api/inspect", () => {
  it("requires a session", async () => {
    const { app } = buildTestApp();
    const res = await request(app).post("/api/inspect").send({ checkpoint: "USER_INPUT", destination: "external_llm", payload: "hi" });
    expect(res.status).toBe(401);
  });

  it("rejects malformed bodies without echoing values", async () => {
    const { inspect } = await setup();
    const res = await inspect({ checkpoint: "NOPE", destination: "external_llm", payload: RAW.ssn });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).not.toContain(RAW.ssn);
  });

  it("ALLOWs clean payloads on Tier 1 only", async () => {
    const stub = new StubClassifier();
    const { inspect } = await setup(stub);
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: "Summarise this article about bees." });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ verdict: "ALLOW", risk_level: "LOW", tier_used: "TIER_1", sanitized_payload: "Summarise this article about bees." });
    expect(stub.calls).toHaveLength(0);
  });

  it("hard-BLOCKs secrets heading to external_llm without storing anything", async () => {
    const stub = StubClassifier.returning({ verdict: "ALLOW" });
    const { inspect, store } = await setup(stub);
    const before = store.size();
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: `use ${RAW.apiKey} and mail ${RAW.email}, margin talk` });
    expect(res.body.verdict).toBe("BLOCK");
    expect(res.body.risk_level).toBe("CRITICAL");
    expect(res.body.tier_used).toBe("TIER_1");
    expect(res.body.sanitized_payload).toBeNull();
    expect(res.body.triggered_rules).toContain("HARD_BLOCK_SECRET_TO_EXTERNAL");
    expect(JSON.stringify(res.body)).not.toContain(RAW.apiKey);
    expect(stub.calls).toHaveLength(0);
    expect(store.size()).toBe(before);
  });

  it("hard-BLOCKs secrets heading to third_party_api", async () => {
    const { inspect } = await setup();
    const res = await inspect({ checkpoint: "TOOL_ARGS", destination: "third_party_api", payload: { headers: { Authorization: "Bearer abcDEF123456ghiJKL789" } } });
    expect(res.body.verdict).toBe("BLOCK");
  });

  it("irreversibly redacts secrets bound for internal destinations", async () => {
    const { inspect } = await setup();
    const res = await inspect({ checkpoint: "MODEL_OUTPUT", destination: "internal_db", payload: `key ${RAW.apiKey}` });
    expect(res.body.verdict).toBe("MASK");
    expect(res.body.sanitized_payload).toBe("key [REDACTED_API_KEY]");
  });

  it("MASKs PII with deterministic placeholders across strings, objects and calls", async () => {
    const { inspect } = await setup();
    const res = await inspect({
      checkpoint: "RETRIEVED_CONTEXT",
      destination: "external_llm",
      sessionId: "conv-1",
      payload: { note: `Email ${RAW.email} or ${RAW.phone}. Again: ${RAW.email}`, tax: RAW.ssn, cards: [RAW.card], [RAW.email]: 1 },
    });
    expect(res.body.verdict).toBe("MASK");
    expect(res.body.sanitized_payload).toEqual({
      note: "Email [EMAIL_1] or [PHONE_1]. Again: [EMAIL_1]",
      tax: "[TAX_ID_1]",
      cards: ["[CREDIT_CARD_1]"],
      "[EMAIL_1]": 1,
    });
    const body = JSON.stringify(res.body);
    for (const v of Object.values(RAW)) expect(body).not.toContain(v);
    expect(res.body.findings.every((f: { path?: string }) => typeof f.path === "string")).toBe(true);

    const again = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", sessionId: "conv-1", payload: `${RAW.phone} / other@acme.com` });
    expect(again.body.sanitized_payload).toBe("[PHONE_1] / [EMAIL_2]");
  });

  it("escalates ambiguous business terms to Tier 2 with only masked content", async () => {
    const stub = StubClassifier.returning({ verdict: "ROUTE_HUMAN", risk_level: "MEDIUM", triggered_rules: ["CONFIDENTIAL_PRICING"], audit_note: "pricing context" });
    const { inspect } = await setup(stub);
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: `Our pricing floor for ${RAW.email} is $40` });
    expect(stub.calls).toHaveLength(1);
    expect(stub.calls[0]!.maskedPayload).toBe("Our pricing floor for [EMAIL_1] is $40");
    expect(stub.calls[0]!.maskedPayload).not.toContain(RAW.email);
    expect(stub.calls[0]!.ambiguousTerms).toEqual(["AMBIGUOUS_TERM_PRICING_FLOOR"]);
    expect(res.body).toMatchObject({ verdict: "ROUTE_HUMAN", risk_level: "MEDIUM", tier_used: "TIER_1+TIER_2", audit_note: "pricing context" });
    expect(res.body.triggered_rules).toEqual(expect.arrayContaining(["PII_EMAIL", "AMBIGUOUS_TERM_PRICING_FLOOR", "CONFIDENTIAL_PRICING"]));
  });

  it("escalates TOOL_ARGS not bound for internal_db", async () => {
    const stub = StubClassifier.returning({ verdict: "ALLOW" });
    const { inspect } = await setup(stub);
    await inspect({ checkpoint: "TOOL_ARGS", destination: "internal_db", payload: { q: "select 1" } });
    expect(stub.calls).toHaveLength(0);
    const res = await inspect({ checkpoint: "TOOL_ARGS", destination: "user_ui", payload: { q: "weather" } });
    expect(stub.calls).toHaveLength(1);
    expect(res.body.triggered_rules).toContain("TOOL_ARGS_EGRESS");
  });

  it("never lets Tier 2 downgrade a Tier 1 MASK", async () => {
    const { inspect } = await setup(StubClassifier.returning({ verdict: "ALLOW" }));
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: `contract for ${RAW.email}` });
    expect(res.body.verdict).toBe("MASK");
    expect(res.body.sanitized_payload).toBe("contract for [EMAIL_1]");
  });

  it("adopts Tier 2 sanitized payloads only after re-scanning them", async () => {
    const stub = new StubClassifier(() => ({
      ok: true,
      output: { verdict: "MASK", risk_level: "MEDIUM", triggered_rules: ["MARGIN_DATA"], findings: [{ category: "MARGIN", description: "margin figure", severity: "MEDIUM" }], sanitized_payload: "Our margin is [REDACTED_MARGIN], ping leak@acme.com", audit_note: "masked" },
    }));
    const { inspect } = await setup(stub);
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: "Our margin is 42%" });
    expect(res.body.verdict).toBe("MASK");
    expect(res.body.sanitized_payload).toBe("Our margin is [REDACTED_MARGIN], ping [EMAIL_1]");
    expect(res.body.findings).toContainEqual(expect.objectContaining({ source: "TIER_2", category: "MARGIN" }));
  });

  it("nulls the payload when Tier 2 BLOCKs", async () => {
    const { inspect } = await setup(StubClassifier.returning({ verdict: "BLOCK", risk_level: "HIGH", triggered_rules: ["SALARY_DATA"] }));
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: "Bob's salary is 180k" });
    expect(res.body).toMatchObject({ verdict: "BLOCK", sanitized_payload: null, tier_used: "TIER_1+TIER_2" });
  });

  for (const reason of ["TIER2_UNAVAILABLE", "TIER2_PARSE_FAILURE", "TIER2_REFUSED", "TIER2_ERROR"] as const) {
    it(`fails closed to ROUTE_HUMAN on ${reason}`, async () => {
      const { inspect } = await setup(new StubClassifier({ ok: false, reason }));
      const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: "unpaid invoices list" });
      expect(res.body.verdict).toBe("ROUTE_HUMAN");
      expect(res.body.risk_level).toBe("HIGH");
      expect(res.body.triggered_rules).toContain(reason);
    });
  }

  it("rejects overly deep payloads", async () => {
    const { inspect } = await setup();
    let deep: unknown = "x";
    for (let i = 0; i < 40; i++) deep = { a: deep };
    const res = await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: deep });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("payload_too_deep");
  });

  it("writes a strict audit entry per inspection with no raw data", async () => {
    const { inspect, audit } = await setup(StubClassifier.returning({ verdict: "ALLOW" }));
    await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: `margin for ${RAW.email} ${RAW.ssn}` });
    await inspect({ checkpoint: "USER_INPUT", destination: "external_llm", payload: `key ${RAW.apiKey}` });
    expect(audit.entries).toHaveLength(2);
    const [first] = audit.entries;
    expect(Object.keys(first!).sort()).toEqual(
      ["actorRole", "checkpoint", "destination", "event", "latency_ms", "requestId", "risk_level", "tier_used", "timestamp", "triggered_rules", "userId", "verdict"].sort(),
    );
    expect(first).toMatchObject({ userId: "user-123", actorRole: "member", checkpoint: "USER_INPUT", destination: "external_llm", tier_used: "TIER_1+TIER_2" });
    const serialized = JSON.stringify(audit.entries);
    for (const v of Object.values(RAW)) expect(serialized).not.toContain(v);
  });
});
