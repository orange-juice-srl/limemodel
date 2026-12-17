import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** RFC 7636 PKCE pair (S256). */
export function createPkcePair(): { verifier: string; challenge: string } {
  const verifier = randomToken(48); // 64 chars, within the 43..128 range
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/**
 * Authenticated encryption for data at rest (refresh tokens, vault values).
 * Sub-keys are derived from the master key with HKDF so each purpose is isolated.
 */
export class DataSealer {
  private readonly encKey: Buffer;
  private readonly macKey: Buffer;

  constructor(masterKey: Buffer) {
    if (masterKey.length !== 32) throw new Error("master key must be 32 bytes");
    this.encKey = Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), "lime/enc/v1", 32));
    this.macKey = Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), "lime/mac/v1", 32));
  }

  seal(plaintext: string, aad = ""): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.encKey, iv);
    cipher.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `v1.${iv.toString("base64url")}.${ct.toString("base64url")}.${tag.toString("base64url")}`;
  }

  open(sealed: string, aad = ""): string {
    const [v, iv, ct, tag] = sealed.split(".");
    if (v !== "v1" || !iv || ct === undefined || !tag) throw new Error("malformed sealed value");
    const decipher = createDecipheriv("aes-256-gcm", this.encKey, Buffer.from(iv, "base64url"));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(Buffer.from(tag, "base64url"));
    return Buffer.concat([decipher.update(Buffer.from(ct, "base64url")), decipher.final()]).toString("utf8");
  }

  /** Keyed, deterministic fingerprint: lets us index values without storing them in clear. */
  fingerprint(value: string): string {
    return createHmac("sha256", this.macKey).update(value).digest("base64url");
  }
}
