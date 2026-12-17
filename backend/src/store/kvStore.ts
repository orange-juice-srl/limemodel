/**
 * Minimal async key-value store with per-key TTL.
 *
 * Every method is async and every value is JSON-serialisable so a Redis
 * implementation (GET/SET EX/GETDEL/DEL/SCAN MATCH prefix*) can be dropped in
 * without touching callers.
 */
export interface KeyValueStore {
  get<T>(key: string): Promise<T | undefined>;
  set<T>(key: string, value: T, ttlSeconds: number): Promise<void>;
  /** Atomically read and delete (Redis: GETDEL). Used for one-time values. */
  take<T>(key: string): Promise<T | undefined>;
  delete(key: string): Promise<void>;
  /** Delete every key starting with `prefix`; returns the count removed. */
  deleteByPrefix(prefix: string): Promise<number>;
  close(): Promise<void>;
}

interface Entry {
  json: string;
  expiresAt: number;
}

export class MemoryTtlStore implements KeyValueStore {
  private readonly map = new Map<string, Entry>();
  private readonly sweeper: NodeJS.Timeout;

  constructor(
    private readonly now: () => number = Date.now,
    sweepIntervalMs = 30_000,
  ) {
    this.sweeper = setInterval(() => this.sweep(), sweepIntervalMs);
    this.sweeper.unref();
  }

  async get<T>(key: string): Promise<T | undefined> {
    const entry = this.live(key);
    return entry ? (JSON.parse(entry.json) as T) : undefined;
  }

  async set<T>(key: string, value: T, ttlSeconds: number): Promise<void> {
    if (!(ttlSeconds > 0)) throw new Error("ttlSeconds must be > 0");
    // Store serialised copies so callers can never mutate stored state by reference.
    this.map.set(key, { json: JSON.stringify(value), expiresAt: this.now() + ttlSeconds * 1000 });
  }

  async take<T>(key: string): Promise<T | undefined> {
    const entry = this.live(key);
    this.map.delete(key);
    return entry ? (JSON.parse(entry.json) as T) : undefined;
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }

  async deleteByPrefix(prefix: string): Promise<number> {
    let n = 0;
    for (const key of [...this.map.keys()]) {
      if (key.startsWith(prefix)) {
        this.map.delete(key);
        n++;
      }
    }
    return n;
  }

  async close(): Promise<void> {
    clearInterval(this.sweeper);
    this.map.clear();
  }

  /** Visible for tests. */
  size(): number {
    return this.map.size;
  }

  private live(key: string): Entry | undefined {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.map.delete(key);
      return undefined;
    }
    return entry;
  }

  private sweep(): void {
    const t = this.now();
    for (const [key, entry] of this.map) if (entry.expiresAt <= t) this.map.delete(key);
  }
}
