import { isPiiCategory, PLACEHOLDER_PATTERN, type PiiCategory } from "@lime/shared";
import type { DataSealer } from "../crypto.js";
import type { KeyValueStore } from "../store/kvStore.js";

/**
 * Redaction vault: per (auth session, conversation) map of
 * placeholder -> raw value, stored encrypted in the TTL store.
 * Raw values are never used as keys; a keyed HMAC fingerprint provides the
 * reverse index that keeps placeholders deterministic within a conversation.
 */

interface VaultRecord {
  counters: Record<string, number>;
  /** placeholder -> { category, sealed value } */
  entries: Record<string, { c: PiiCategory; v: string }>;
  /** fingerprint(category + value) -> placeholder */
  index: Record<string, string>;
}

export interface VaultItem {
  category: PiiCategory;
  value: string;
}

export const itemKey = (i: VaultItem) => `${i.category}\u0000${i.value}`;

const MAX_ENTRIES_PER_CONVERSATION = 10_000;

export class RedactionVault {
  private readonly locks = new Map<string, Promise<unknown>>();

  constructor(
    private readonly store: KeyValueStore,
    private readonly sealer: DataSealer,
    private readonly ttlSeconds: number,
  ) {}

  private key(authSessionId: string, conversationId: string): string {
    return `vault:${authSessionId}:${conversationId}`;
  }

  /**
   * Assign (or reuse) placeholders for each item. Returns itemKey -> placeholder.
   * Uses optimistic concurrency so counters never race, even across instances.
   */
  async assign(authSessionId: string, conversationId: string, items: VaultItem[]): Promise<Map<string, string>> {
    const key = this.key(authSessionId, conversationId);
    // In-process lock avoids self-contention; the versioned write makes it safe across instances.
    return this.withLock(key, async () => {
      for (let attempt = 0; attempt < 5; attempt++) {
        const current = await this.store.getVersioned<VaultRecord>(key);
        const rec: VaultRecord = current?.value ?? { counters: {}, entries: {}, index: {} };
        const out = this.assignInto(rec, key, items);
        if (await this.store.setIfVersion(key, rec, this.ttlSeconds, current?.version ?? null)) return out;
      }
      throw new Error("redaction vault write conflict");
    });
  }

  private assignInto(rec: VaultRecord, key: string, items: VaultItem[]): Map<string, string> {
    const out = new Map<string, string>();
    for (const item of items) {
      const k = itemKey(item);
      if (out.has(k)) continue;
      const fp = this.sealer.fingerprint(k);
      let placeholder = rec.index[fp];
      if (!placeholder) {
        if (Object.keys(rec.entries).length >= MAX_ENTRIES_PER_CONVERSATION) {
          throw new Error("redaction vault capacity exceeded for conversation");
        }
        const n = (rec.counters[item.category] ?? 0) + 1;
        rec.counters[item.category] = n;
        placeholder = `[${item.category}_${n}]`;
        rec.index[fp] = placeholder;
        rec.entries[placeholder] = { c: item.category, v: this.sealer.seal(item.value, `${key}|${placeholder}`) };
      }
      out.set(k, placeholder);
    }
    return out;
  }

  /** Resolve placeholders in `text` for a caller allowed to see `allowed` categories. */
  async rehydrate(
    authSessionId: string,
    conversationId: string,
    text: string,
    allowed: ReadonlySet<PiiCategory>,
  ): Promise<{ text: string; restored: number; withheld: { placeholder: string; category: string }[]; unknown: string[] }> {
    const key = this.key(authSessionId, conversationId);
    const rec = await this.store.get<VaultRecord>(key);
    let restored = 0;
    const withheld = new Map<string, string>();
    const unknown = new Set<string>();

    const out = text.replace(new RegExp(PLACEHOLDER_PATTERN.source, "g"), (match) => {
      const entry = rec?.entries[match];
      if (!entry || !isPiiCategory(entry.c)) {
        unknown.add(match);
        return match;
      }
      if (!allowed.has(entry.c)) {
        withheld.set(match, entry.c);
        return match;
      }
      restored++;
      return this.sealer.open(entry.v, `${key}|${match}`);
    });

    return {
      text: out,
      restored,
      withheld: [...withheld].map(([placeholder, category]) => ({ placeholder, category })),
      unknown: [...unknown],
    };
  }

  async clearAuthSession(authSessionId: string): Promise<number> {
    return this.store.deleteByPrefix(`vault:${authSessionId}:`);
  }

  private async withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    const run = prev.catch(() => undefined).then(fn);
    this.locks.set(key, run);
    try {
      return await run;
    } finally {
      if (this.locks.get(key) === run) this.locks.delete(key);
    }
  }
}
