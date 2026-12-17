import { describe, expect, it } from "vitest";
import request from "supertest";
import { buildTestApp, fakeProvider, login } from "./helpers.js";

async function maskedFor(role: string) {
  const t = buildTestApp({ provider: fakeProvider({ role }) });
  const token = await login(t.app);
  const auth = (r: request.Test) => r.set("Authorization", `Bearer ${token}`);
  const res = await auth(request(t.app).post("/api/inspect")).send({
    checkpoint: "USER_INPUT",
    destination: "external_llm",
    sessionId: "conv",
    payload: "jane@acme.com 123-45-6789",
  });
  expect(res.body.sanitized_payload).toBe("[EMAIL_1] [TAX_ID_1]");
  const rehydrate = (body: object) => auth(request(t.app).post("/api/rehydrate")).send(body);
  return { ...t, token, rehydrate };
}

describe("POST /api/rehydrate", () => {
  it("restores every category for admins", async () => {
    const { rehydrate } = await maskedFor("admin");
    const res = await rehydrate({ sessionId: "conv", text: "Reply to [EMAIL_1] re [TAX_ID_1] and [EMAIL_9]" });
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toMatchObject({ text: "Reply to jane@acme.com re 123-45-6789 and [EMAIL_9]", restored: 2, withheld: [], unknown: ["[EMAIL_9]"] });
  });

  it("withholds categories the role is not authorized for", async () => {
    const { rehydrate, audit } = await maskedFor("member");
    const res = await rehydrate({ sessionId: "conv", text: "[EMAIL_1] [TAX_ID_1]" });
    expect(res.body.text).toBe("jane@acme.com [TAX_ID_1]");
    expect(res.body.withheld).toEqual([{ placeholder: "[TAX_ID_1]", category: "TAX_ID" }]);
    const entry = audit.entries.at(-1)!;
    expect(entry.event).toBe("rehydrate");
    expect(entry.triggered_rules).toEqual(["REHYDRATE_RESTORED", "REHYDRATE_WITHHELD_BY_ROLE"]);
    expect(JSON.stringify(audit.entries)).not.toContain("jane@acme.com");
  });

  it("restores nothing for viewers", async () => {
    const { rehydrate } = await maskedFor("viewer");
    const res = await rehydrate({ sessionId: "conv", text: "[EMAIL_1]" });
    expect(res.body).toMatchObject({ text: "[EMAIL_1]", restored: 0 });
  });

  it("is scoped to the authenticated session and conversation", async () => {
    const a = await maskedFor("admin");
    const other = await login(a.app); // second session for the same app
    const res = await request(a.app).post("/api/rehydrate").set("Authorization", `Bearer ${other}`).send({ sessionId: "conv", text: "[EMAIL_1]" });
    expect(res.body).toMatchObject({ text: "[EMAIL_1]", restored: 0, unknown: ["[EMAIL_1]"] });
    const wrongConv = await a.rehydrate({ sessionId: "other", text: "[EMAIL_1]" });
    expect(wrongConv.body.restored).toBe(0);
  });

  it("stores vault values encrypted", async () => {
    const { store, sessions, token } = await maskedFor("admin");
    const sid = (await sessions.verify(token))!.sessionId;
    const rec = await store.get<object>(`vault:${sid}:conv`);
    expect(JSON.stringify(rec)).not.toContain("jane@acme.com");
    expect(JSON.stringify(rec)).not.toContain("123-45-6789");
  });
});
