import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { JsonlAuditLogger } from "../src/audit/logger.js";

const base = {
  timestamp: new Date().toISOString(),
  event: "inspect" as const,
  requestId: "r1",
  userId: "u1",
  actorRole: "member" as const,
  checkpoint: "USER_INPUT" as const,
  destination: "external_llm" as const,
  verdict: "MASK" as const,
  risk_level: "LOW" as const,
  triggered_rules: ["PII_EMAIL"],
  tier_used: "TIER_1" as const,
  latency_ms: 1.2,
};

describe("JsonlAuditLogger", () => {
  it("appends one JSON object per line", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "lime-")), "audit.jsonl");
    const log = new JsonlAuditLogger(path);
    log.write(base);
    log.write({ ...base, requestId: "r2" });
    await log.close();
    const lines = readFileSync(path, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines.map((l) => l.requestId)).toEqual(["r1", "r2"]);
  });

  it("refuses entries carrying extra fields or free-text rules", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "lime-")), "audit.jsonl");
    const log = new JsonlAuditLogger(path);
    const err = vi.spyOn(console, "error").mockImplementation(() => undefined);
    log.write({ ...base, payload: "jane@acme.com" } as never);
    log.write({ ...base, triggered_rules: ["ssn 123-45-6789"] });
    await log.close();
    expect(readFileSync(path, "utf8")).toBe("");
    expect(err.mock.calls.flat().join(" ")).not.toContain("jane@acme.com");
    expect(err.mock.calls.flat().join(" ")).not.toContain("123-45-6789");
    err.mockRestore();
  });
});
