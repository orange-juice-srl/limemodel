import { describe, expect, it } from "vitest";
import request from "supertest";
import { validateRedirectUri } from "../src/auth/redirect.js";
import { buildTestApp, EXT_ID, EXT_REDIRECT, fakeProvider, login } from "./helpers.js";

const policy = { allowedExtensionIds: [] as string[], allowDevRedirects: true };

describe("redirect_uri allowlist", () => {
  it("accepts chromiumapp.org and localhost dev URLs", () => {
    expect(validateRedirectUri(EXT_REDIRECT, policy)).not.toBeNull();
    expect(validateRedirectUri("http://localhost:5173/cb", policy)).not.toBeNull();
    expect(validateRedirectUri("http://127.0.0.1:3000/", policy)).not.toBeNull();
  });
  it("rejects everything else", () => {
    for (const bad of [
      "https://evil.com/cb",
      "https://chromiumapp.org.evil.com/",
      `https://${EXT_ID}.chromiumapp.org.evil.com/`,
      `http://${EXT_ID}.chromiumapp.org/cb`,
      "https://short.chromiumapp.org/",
      `https://user:pw@${EXT_ID}.chromiumapp.org/`,
      `${EXT_REDIRECT}#frag`,
      "javascript:alert(1)",
      "not a url",
    ]) expect(validateRedirectUri(bad, policy), bad).toBeNull();
    expect(validateRedirectUri("http://localhost/cb", { ...policy, allowDevRedirects: false })).toBeNull();
  });
  it("enforces the extension id allowlist when configured", () => {
    const other = "https://ponmlkjihgfedcbaponmlkjihgfedcba.chromiumapp.org/";
    expect(validateRedirectUri(other, { allowedExtensionIds: [EXT_ID], allowDevRedirects: false })).toBeNull();
  });
});

describe("OAuth relay", () => {
  it("redirects to the provider with PKCE S256 and a server-side state", async () => {
    const { app } = buildTestApp();
    const res = await request(app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state: "client-state-0123456789" });
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.location!);
    expect(loc.origin + loc.pathname).toBe("https://idp.example.com/authorize");
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expect(loc.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(loc.searchParams.get("redirect_uri")).toBe("http://localhost:8787/auth/callback");
    expect(loc.searchParams.get("state")).not.toBe("client-state-0123456789");
    expect(loc.searchParams.get("nonce")).toBeTruthy();
  });

  it("rejects bad redirect_uri and state", async () => {
    const { app } = buildTestApp();
    expect((await request(app).get("/auth/login").query({ redirect_uri: "https://evil.com/", state: "client-state-0123456789" })).status).toBe(400);
    expect((await request(app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state: "short" })).status).toBe(400);
  });

  it("exchanges the code server-side and returns only a session token + state", async () => {
    const t = buildTestApp();
    const state = "client-state-0123456789";
    const loginRes = await request(t.app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state });
    const providerState = new URL(loginRes.headers.location!).searchParams.get("state")!;
    const cb = await request(t.app).get("/auth/callback").query({ code: "auth-code", state: providerState });
    expect(cb.status).toBe(302);
    const loc = new URL(cb.headers.location!);
    expect(loc.origin + loc.pathname).toBe(EXT_REDIRECT);
    expect(loc.search).toBe("");
    const frag = new URLSearchParams(loc.hash.slice(1));
    expect([...frag.keys()].sort()).toEqual(["expires_in", "session_token", "state", "token_type"]);
    expect(frag.get("state")).toBe(state);
    expect(cb.headers.location).not.toContain("provider-refresh-token");
    expect(cb.headers.location).not.toContain("provider-access-token");

    const tokenCall = t.provider.calls.find((c) => c.url.endsWith("/token"))!;
    expect(tokenCall.body!.get("code_verifier")).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(tokenCall.body!.get("client_secret")).toBe("provider-secret");

    // The refresh token is stored encrypted, never in clear.
    const sid = JSON.parse(Buffer.from(frag.get("session_token")!.split(".")[1]!, "base64url").toString()).sid;
    const sealed = await t.store.get<string>(`refresh:${sid}`);
    expect(sealed).toMatch(/^v1\./);
    expect(sealed).not.toContain("provider-refresh-token");
  });

  it("state is single-use", async () => {
    const { app } = buildTestApp();
    const loginRes = await request(app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state: "client-state-0123456789" });
    const providerState = new URL(loginRes.headers.location!).searchParams.get("state")!;
    await request(app).get("/auth/callback").query({ code: "c", state: providerState });
    const replay = await request(app).get("/auth/callback").query({ code: "c", state: providerState });
    expect(replay.status).toBe(400);
  });

  it("returns access_denied to the extension when the exchange fails", async () => {
    const { app } = buildTestApp({ provider: fakeProvider({ failToken: true }) });
    const loginRes = await request(app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state: "client-state-0123456789" });
    const providerState = new URL(loginRes.headers.location!).searchParams.get("state")!;
    const cb = await request(app).get("/auth/callback").query({ code: "c", state: providerState });
    const frag = new URLSearchParams(new URL(cb.headers.location!).hash.slice(1));
    expect(frag.get("error")).toBe("access_denied");
    expect(frag.get("session_token")).toBeNull();
  });

  it("maps the role claim, preferring the most privileged valid role", async () => {
    const t = buildTestApp({ provider: fakeProvider({ role: ["viewer", "reviewer", "superuser"] }) });
    const token = await login(t.app);
    const auth = await t.sessions.verify(token);
    expect(auth?.actorRole).toBe("reviewer");
  });
});

describe("requireSession, refresh and logout", () => {
  it("rejects missing, malformed and forged tokens", async () => {
    const t = buildTestApp();
    const token = await login(t.app);
    const call = (h?: string) => {
      const r = request(t.app).post("/api/rehydrate");
      return (h ? r.set("Authorization", h) : r).send({ sessionId: "c", text: "x" });
    };
    expect((await call()).status).toBe(401);
    expect((await call("Basic abc")).status).toBe(401);
    const [h, p] = token.split(".");
    expect((await call(`Bearer ${h}.${p}.forgedsignature`)).status).toBe(401);
    expect((await call(`Bearer ${token}`)).status).toBe(200);
  });

  it("refresh rotates the token and the provider refresh token", async () => {
    const t = buildTestApp();
    const token = await login(t.app);
    const res = await request(t.app).post("/auth/refresh").set("Authorization", `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(res.body.session_token).toBeTruthy();
    expect(res.body.session_token).not.toBe(token);
    const sid = (await t.sessions.verify(res.body.session_token))!.sessionId;
    expect(await t.sessions.getRefreshToken(sid)).toBe("rt2");
  });

  it("refresh revokes the session if the provider rejects the refresh token", async () => {
    const t = buildTestApp({ provider: fakeProvider({ failRefresh: true }) });
    const token = await login(t.app);
    const res = await request(t.app).post("/auth/refresh").set("Authorization", `Bearer ${token}`);
    expect(res.status).toBe(401);
    expect(await t.sessions.verify(token)).toBeNull();
  });

  it("logout revokes the session, the refresh token and the redaction maps", async () => {
    const t = buildTestApp();
    const token = await login(t.app);
    const sid = (await t.sessions.verify(token))!.sessionId;
    await request(t.app).post("/api/inspect").set("Authorization", `Bearer ${token}`).send({ checkpoint: "USER_INPUT", destination: "external_llm", sessionId: "c1", payload: "a@b.io" });
    expect(await t.store.get(`vault:${sid}:c1`)).toBeDefined();

    const out = await request(t.app).post("/auth/logout").set("Authorization", `Bearer ${token}`);
    expect(out.status).toBe(204);
    expect(await t.store.get(`vault:${sid}:c1`)).toBeUndefined();
    expect(await t.store.get(`refresh:${sid}`)).toBeUndefined();
    expect(t.provider.calls.some((c) => c.url.endsWith("/revoke"))).toBe(true);
    const after = await request(t.app).post("/api/inspect").set("Authorization", `Bearer ${token}`).send({ checkpoint: "USER_INPUT", destination: "external_llm", payload: "x" });
    expect(after.status).toBe(401);
  });
});

describe("without an identity provider", () => {
  it("answers 503 on /auth and still serves health", async () => {
    const { testConfig } = await import("./helpers.js");
    const config = testConfig({ OIDC_AUTHORIZATION_ENDPOINT: "", OIDC_TOKEN_ENDPOINT: "", OIDC_CLIENT_ID: "", OIDC_USERINFO_ENDPOINT: "" });
    expect(config.oidc).toBeNull();
    const { app } = buildTestApp({ config });
    const res = await request(app).get("/auth/login").query({ redirect_uri: EXT_REDIRECT, state: "client-state-0123456789" });
    expect(res.status).toBe(503);
    expect(res.body.error).toBe("auth_not_configured");
    expect((await request(app).get("/healthz")).body).toEqual({ status: "ok", auth: "not_configured" });
  });

  it("defaults PUBLIC_BASE_URL from Vercel's production domain", async () => {
    const { testConfig } = await import("./helpers.js");
    const config = testConfig({ PUBLIC_BASE_URL: "", VERCEL_PROJECT_PRODUCTION_URL: "lime.example.vercel.app" });
    expect(config.callbackUrl).toBe("https://lime.example.vercel.app/auth/callback");
  });
});
