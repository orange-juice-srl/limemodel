import { ActorRoleSchema, type ActorRole } from "@lime/shared";
import { jwtVerify, SignJWT } from "jose";
import type { Config } from "../config.js";
import { randomToken, type DataSealer } from "../crypto.js";
import type { KeyValueStore } from "../store/kvStore.js";

export interface SessionRecord {
  userId: string;
  actorRole: ActorRole;
  createdAt: number;
}

export interface AuthContext {
  userId: string;
  actorRole: ActorRole;
  sessionId: string;
}

export interface IssuedToken {
  token: string;
  expiresIn: number;
}

/**
 * Server-side sessions. The extension only ever holds a short-lived HS256 JWT
 * that references a server-side session record; provider tokens stay here,
 * refresh tokens encrypted at rest. Revocation == deleting the record.
 */
export class SessionManager {
  constructor(
    private readonly cfg: Config["session"],
    private readonly store: KeyValueStore,
    private readonly sealer: DataSealer,
    private readonly now: () => number = Date.now,
  ) {}

  async create(userId: string, actorRole: ActorRole, refreshToken?: string): Promise<{ sessionId: string; issued: IssuedToken }> {
    const sessionId = randomToken(24);
    const record: SessionRecord = { userId, actorRole, createdAt: this.now() };
    await this.store.set(`session:${sessionId}`, record, this.cfg.maxAgeSeconds);
    if (refreshToken) await this.storeRefreshToken(sessionId, refreshToken);
    return { sessionId, issued: await this.sign(sessionId, record) };
  }

  async storeRefreshToken(sessionId: string, refreshToken: string): Promise<void> {
    const remaining = await this.remainingSeconds(sessionId);
    if (remaining <= 0) return;
    await this.store.set(`refresh:${sessionId}`, this.sealer.seal(refreshToken, `refresh:${sessionId}`), remaining);
  }

  async getRefreshToken(sessionId: string): Promise<string | undefined> {
    const sealed = await this.store.get<string>(`refresh:${sessionId}`);
    return sealed ? this.sealer.open(sealed, `refresh:${sessionId}`) : undefined;
  }

  /** Verify a bearer token and confirm its session is still live. */
  async verify(token: string): Promise<AuthContext | null> {
    try {
      const { payload } = await jwtVerify(token, this.cfg.jwtSecret, {
        issuer: this.cfg.issuer,
        audience: this.cfg.audience,
        algorithms: ["HS256"],
        currentDate: new Date(this.now()),
      });
      const sid = payload.sid;
      if (typeof sid !== "string" || typeof payload.sub !== "string") return null;
      const record = await this.store.get<SessionRecord>(`session:${sid}`);
      if (!record || record.userId !== payload.sub) return null;
      // Role comes from the server-side record, never from the token alone.
      const role = ActorRoleSchema.safeParse(record.actorRole);
      if (!role.success) return null;
      return { userId: record.userId, actorRole: role.data, sessionId: sid };
    } catch {
      return null;
    }
  }

  async reissue(sessionId: string): Promise<IssuedToken | null> {
    const record = await this.store.get<SessionRecord>(`session:${sessionId}`);
    return record ? this.sign(sessionId, record) : null;
  }

  async revoke(sessionId: string): Promise<void> {
    await this.store.delete(`session:${sessionId}`);
    await this.store.delete(`refresh:${sessionId}`);
  }

  private async remainingSeconds(sessionId: string): Promise<number> {
    const record = await this.store.get<SessionRecord>(`session:${sessionId}`);
    if (!record) return 0;
    return Math.floor((record.createdAt + this.cfg.maxAgeSeconds * 1000 - this.now()) / 1000);
  }

  private async sign(sessionId: string, record: SessionRecord): Promise<IssuedToken> {
    const remaining = Math.floor((record.createdAt + this.cfg.maxAgeSeconds * 1000 - this.now()) / 1000);
    const expiresIn = Math.max(1, Math.min(this.cfg.ttlSeconds, remaining));
    const iat = Math.floor(this.now() / 1000);
    const token = await new SignJWT({ sid: sessionId, role: record.actorRole })
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setSubject(record.userId)
      .setIssuer(this.cfg.issuer)
      .setAudience(this.cfg.audience)
      .setIssuedAt(iat)
      .setExpirationTime(iat + expiresIn)
      .setJti(randomToken(12))
      .sign(this.cfg.jwtSecret);
    return { token, expiresIn };
  }
}
