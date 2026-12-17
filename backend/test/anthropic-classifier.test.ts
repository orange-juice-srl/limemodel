import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AnthropicClassifier } from "../src/harness/classifier.js";

let server: Server;
let baseUrl = "";
let lastBody: Record<string, unknown> = {};
let lastHeaders: Record<string, unknown> = {};
let reply: { status: number; body: unknown } = { status: 200, body: {} };

function message(text: string, stop_reason = "end_turn") {
  return {
    id: "msg_1", type: "message", role: "assistant", model: "claude-opus-5-5",
    content: [{ type: "text", text }], stop_reason, stop_sequence: null,
    usage: { input_tokens: 1, output_tokens: 1 },
  };
}

beforeAll(async () => {
  server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      lastBody = JSON.parse(raw || "{}");
      lastHeaders = req.headers;
      res.writeHead(reply.status, { "content-type": "application/json" });
      res.end(JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

const input = {
  actorRole: "member" as const, checkpoint: "USER_INPUT" as const, destination: "external_llm" as const,
  maskedPayload: "pricing floor for [EMAIL_1]", tier1Categories: { EMAIL: 1 }, ambiguousTerms: ["AMBIGUOUS_TERM_PRICING_FLOOR"],
};

const classifier = (serverFallbacks = true) =>
  new AnthropicClassifier({ enabled: true, baseUrl, apiKey: "test-key", model: "claude-opus-5-5", effort: "low", timeoutMs: 5000, serverFallbacks });

describe("AnthropicClassifier", () => {
  it("sends a structured-output request and parses the verdict", async () => {
    const out = { verdict: "ROUTE_HUMAN", risk_level: "HIGH", triggered_rules: ["CONFIDENTIAL_PRICING"], findings: [], sanitized_payload: null, audit_note: "needs review" };
    reply = { status: 200, body: message(JSON.stringify(out)) };
    const res = await classifier().classify(input);
    expect(res).toEqual({ ok: true, output: out });
    expect(lastBody.model).toBe("claude-opus-5-5");
    expect(lastBody.output_config).toMatchObject({ effort: "low", format: { type: "json_schema" } });
    expect(lastBody.fallbacks).toBe("default");
    expect(String(lastHeaders["anthropic-beta"])).toContain("server-side-fallback-2026-07-01");
    expect(JSON.stringify(lastBody.messages)).toContain("[EMAIL_1]");
  });

  it("omits server fallbacks when disabled", async () => {
    reply = { status: 200, body: message("{}") };
    await classifier(false).classify(input);
    expect(lastBody.fallbacks).toBeUndefined();
  });

  it("fails closed on invalid JSON, refusals and API errors", async () => {
    reply = { status: 200, body: message("I think ALLOW") };
    expect(await classifier().classify(input)).toEqual({ ok: false, reason: "TIER2_PARSE_FAILURE" });
    reply = { status: 200, body: message("", "refusal") };
    expect(await classifier().classify(input)).toEqual({ ok: false, reason: "TIER2_REFUSED" });
    reply = { status: 400, body: { type: "error", error: { type: "invalid_request_error", message: "bad" } } };
    expect(await classifier().classify(input)).toEqual({ ok: false, reason: "TIER2_ERROR" });
  });
});
