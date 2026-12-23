import { ActorRoleSchema, type ActorRole } from "@lime/shared";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { z } from "zod";
import type { Config } from "../config.js";

export type FetchLike = typeof fetch;

const TokenResponseSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.string(),
  id_token: z.string().optional(),
  refresh_token: z.string().optional(),
  expires_in: z.coerce.number().optional(),
});
export type TokenResponse = z.infer<typeof TokenResponseSchema>;

const UserinfoSchema = z.object({ sub: z.string().min(1) }).passthrough();

export interface Identity {
  userId: string;
  actorRole: ActorRole;
}

export class OidcError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

const ROLE_PRIORITY: ActorRole[] = ["admin", "reviewer", "member", "viewer"];

/** Server-side OAuth 2.0 / OIDC client (Authorization Code + PKCE). */
export class OidcClient {
  private readonly jwks?: ReturnType<typeof createRemoteJWKSet>;

  constructor(
    private readonly cfg: NonNullable<Config["oidc"]>,
    private readonly callbackUrl: string,
    private readonly fetchImpl: FetchLike = fetch,
  ) {
    if (cfg.jwksUri) this.jwks = createRemoteJWKSet(new URL(cfg.jwksUri));
  }

  authorizationUrl(params: { state: string; codeChallenge: string; nonce: string }): string {
    const url = new URL(this.cfg.authorizationEndpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.cfg.clientId);
    url.searchParams.set("redirect_uri", this.callbackUrl);
    url.searchParams.set("scope", this.cfg.scopes);
    url.searchParams.set("state", params.state);
    url.searchParams.set("nonce", params.nonce);
    url.searchParams.set("code_challenge", params.codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    return url.toString();
  }

  async exchangeCode(code: string, codeVerifier: string): Promise<TokenResponse> {
    return this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.callbackUrl,
      code_verifier: codeVerifier,
    });
  }

  async refresh(refreshToken: string): Promise<TokenResponse> {
    return this.tokenRequest({ grant_type: "refresh_token", refresh_token: refreshToken });
  }

  async revoke(token: string): Promise<void> {
    if (!this.cfg.revocationEndpoint) return;
    const body = new URLSearchParams({ token, token_type_hint: "refresh_token", client_id: this.cfg.clientId });
    if (this.cfg.clientSecret) body.set("client_secret", this.cfg.clientSecret);
    await this.fetchImpl(this.cfg.revocationEndpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(5000),
    }).catch(() => undefined);
  }

  /** Resolve the user from a verified id_token (preferred) or the userinfo endpoint. */
  async identify(tokens: TokenResponse, expectedNonce: string): Promise<Identity> {
    let claims: Record<string, unknown>;
    if (this.jwks && tokens.id_token) {
      let payload: JWTPayload;
      try {
        ({ payload } = await jwtVerify(tokens.id_token, this.jwks, {
          issuer: this.cfg.issuer,
          audience: this.cfg.clientId,
        }));
      } catch {
        throw new OidcError("invalid_id_token");
      }
      if (payload.nonce !== expectedNonce) throw new OidcError("nonce_mismatch");
      claims = payload;
    } else if (this.cfg.userinfoEndpoint) {
      const res = await this.fetchImpl(this.cfg.userinfoEndpoint, {
        headers: { authorization: `Bearer ${tokens.access_token}`, accept: "application/json" },
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) throw new OidcError("userinfo_failed");
      const parsed = UserinfoSchema.safeParse(await res.json());
      if (!parsed.success) throw new OidcError("userinfo_invalid");
      claims = parsed.data;
    } else {
      throw new OidcError("no_identity_source");
    }

    const sub = claims.sub;
    if (typeof sub !== "string" || sub.length === 0 || sub.length > 256) throw new OidcError("missing_sub");
    return { userId: sub, actorRole: this.resolveRole(claims[this.cfg.roleClaim]) };
  }

  private resolveRole(claim: unknown): ActorRole {
    const candidates = (Array.isArray(claim) ? claim : [claim])
      .map((c) => ActorRoleSchema.safeParse(c))
      .flatMap((r) => (r.success ? [r.data] : []));
    return ROLE_PRIORITY.find((r) => candidates.includes(r)) ?? this.cfg.defaultRole;
  }

  private async tokenRequest(params: Record<string, string>): Promise<TokenResponse> {
    const body = new URLSearchParams({ ...params, client_id: this.cfg.clientId });
    if (this.cfg.clientSecret) body.set("client_secret", this.cfg.clientSecret);
    let res: Response;
    try {
      res = await this.fetchImpl(this.cfg.tokenEndpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body,
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      throw new OidcError("token_endpoint_unreachable");
    }
    if (!res.ok) throw new OidcError("token_exchange_failed");
    const parsed = TokenResponseSchema.safeParse(await res.json().catch(() => null));
    if (!parsed.success) throw new OidcError("token_response_invalid");
    return parsed.data;
  }
}
