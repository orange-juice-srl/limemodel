import { neon, type NeonQueryFunction } from "@neondatabase/serverless";
import type { KeyValueStore } from "./kvStore.js";

/**
 * KeyValueStore on Postgres (Neon serverless driver, one HTTP round trip per
 * call). Shared across serverless instances; expired rows are ignored on read
 * and swept opportunistically.
 */
export class PostgresKvStore implements KeyValueStore {
  private readonly sql: NeonQueryFunction<false, false>;
  private schemaReady: Promise<void> | null = null;

  constructor(
    connectionString: string,
    private readonly table = "lime_kv",
  ) {
    if (!/^[a-z_][a-z0-9_]*$/.test(table)) throw new Error("invalid table name");
    this.sql = neon(connectionString);
  }

  private async q<R = Record<string, unknown>>(text: string, params: unknown[] = []): Promise<R[]> {
    await this.ensureSchema();
    return (await this.sql.query(text, params)) as R[];
  }

  private ensureSchema(): Promise<void> {
    this.schemaReady ??= (async () => {
      await this.sql.query(
        `CREATE TABLE IF NOT EXISTS ${this.table} (key text PRIMARY KEY, value jsonb NOT NULL, version bigint NOT NULL DEFAULT 1, expires_at timestamptz NOT NULL)`,
      );
      await this.sql.query(`CREATE INDEX IF NOT EXISTS ${this.table}_expires_at_idx ON ${this.table} (expires_at)`);
    })().catch((err) => {
      this.schemaReady = null;
      throw err;
    });
    return this.schemaReady;
  }

  async get<T>(key: string): Promise<T | undefined> {
    return (await this.getVersioned<T>(key))?.value;
  }

  async getVersioned<T>(key: string): Promise<{ value: T; version: number } | undefined> {
    const rows = await this.q<{ value: T; version: string }>(
      `SELECT value, version FROM ${this.table} WHERE key = $1 AND expires_at > now()`,
      [key],
    );
    const row = rows[0];
    return row ? { value: row.value, version: Number(row.version) } : undefined;
  }

  async set<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
    if (!(ttlSeconds > 0)) throw new Error("ttlSeconds must be > 0");
    await this.q(
      `INSERT INTO ${this.table} (key, value, version, expires_at)
       VALUES ($1, $2::jsonb, 1, now() + make_interval(secs => $3))
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, version = ${this.table}.version + 1, expires_at = EXCLUDED.expires_at`,
      [key, JSON.stringify(value), ttlSeconds],
    );
    this.maybeSweep();
  }

  async setIfVersion<T>(key: string, value: T, ttlSeconds: number, expectedVersion: number | null): Promise<boolean> {
    if (!(ttlSeconds > 0)) throw new Error("ttlSeconds must be > 0");
    const json = JSON.stringify(value);
    const rows =
      expectedVersion === null
        ? await this.q(
            `INSERT INTO ${this.table} (key, value, version, expires_at)
             VALUES ($1, $2::jsonb, 1, now() + make_interval(secs => $3))
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, version = ${this.table}.version + 1, expires_at = EXCLUDED.expires_at
             WHERE ${this.table}.expires_at <= now()
             RETURNING version`,
            [key, json, ttlSeconds],
          )
        : await this.q(
            `UPDATE ${this.table} SET value = $2::jsonb, version = version + 1, expires_at = now() + make_interval(secs => $3)
             WHERE key = $1 AND version = $4 AND expires_at > now()
             RETURNING version`,
            [key, json, ttlSeconds, expectedVersion],
          );
    return rows.length === 1;
  }

  async take<T>(key: string): Promise<T | undefined> {
    const rows = await this.q<{ value: T; live: boolean }>(
      `DELETE FROM ${this.table} WHERE key = $1 RETURNING value, expires_at > now() AS live`,
      [key],
    );
    const row = rows[0];
    return row?.live ? row.value : undefined;
  }

  async delete(key: string): Promise<void> {
    await this.q(`DELETE FROM ${this.table} WHERE key = $1`, [key]);
  }

  async deleteByPrefix(prefix: string): Promise<number> {
    const pattern = `${prefix.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    const rows = await this.q(`DELETE FROM ${this.table} WHERE key LIKE $1 ESCAPE '\\' RETURNING key`, [pattern]);
    return rows.length;
  }

  async close(): Promise<void> {}

  private maybeSweep(): void {
    if (Math.random() < 0.02) {
      void this.sql.query(`DELETE FROM ${this.table} WHERE expires_at <= now()`).catch(() => undefined);
    }
  }
}
