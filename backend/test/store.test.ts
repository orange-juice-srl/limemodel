import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { DataSealer } from "../src/crypto.js";
import { RedactionVault } from "../src/harness/vault.js";
import { MemoryTtlStore, type KeyValueStore } from "../src/store/kvStore.js";
import { PostgresKvStore } from "../src/store/postgresStore.js";

const pgUrl = process.env.LIME_TEST_DATABASE_URL;

const backends: Array<[string, () => KeyValueStore, boolean]> = [
  ["memory", () => new MemoryTtlStore(), true],
  ["postgres", () => new PostgresKvStore(pgUrl ?? "postgres://unused", "lime_kv_test"), !!pgUrl],
];

for (const [name, make, enabled] of backends) {
  describe.skipIf(!enabled)(`KeyValueStore contract: ${name}`, () => {
    const ns = `t${randomBytes(6).toString("hex")}:`;

    it("get/set/delete with JSON values", async () => {
      const s = make();
      await s.set(`${ns}a`, { x: 1, y: ["z"] }, 60);
      expect(await s.get(`${ns}a`)).toEqual({ x: 1, y: ["z"] });
      await s.delete(`${ns}a`);
      expect(await s.get(`${ns}a`)).toBeUndefined();
    });

    it("take is one-shot", async () => {
      const s = make();
      await s.set(`${ns}once`, "v", 60);
      expect(await s.take(`${ns}once`)).toBe("v");
      expect(await s.take(`${ns}once`)).toBeUndefined();
    });

    it("deleteByPrefix only removes matching keys (and treats % and _ literally)", async () => {
      const s = make();
      await s.set(`${ns}p_1:a`, 1, 60);
      await s.set(`${ns}p_1:b`, 2, 60);
      await s.set(`${ns}pX1:c`, 3, 60);
      expect(await s.deleteByPrefix(`${ns}p_1:`)).toBe(2);
      expect(await s.get(`${ns}pX1:c`)).toBe(3);
    });

    it("setIfVersion detects conflicts", async () => {
      const s = make();
      expect(await s.setIfVersion(`${ns}v`, "a", 60, null)).toBe(true);
      expect(await s.setIfVersion(`${ns}v`, "b", 60, null)).toBe(false);
      const cur = await s.getVersioned<string>(`${ns}v`);
      expect(cur?.value).toBe("a");
      expect(await s.setIfVersion(`${ns}v`, "c", 60, cur!.version)).toBe(true);
      expect(await s.setIfVersion(`${ns}v`, "d", 60, cur!.version)).toBe(false);
      expect(await s.get(`${ns}v`)).toBe("c");
    });

    it("vault placeholders stay unique under concurrent writers on separate instances", async () => {
      const store = make();
      const sealer = new DataSealer(randomBytes(32));
      // Two vaults = two "serverless instances" with independent in-process locks.
      const a = new RedactionVault(store, sealer, 60);
      const b = new RedactionVault(store, sealer, 60);
      const emails = Array.from({ length: 6 }, (_, i) => `u${i}@x.io`);
      const results = await Promise.all(
        emails.map((e, i) => (i % 2 ? a : b).assign(`${ns}sid`, "conv", [{ category: "EMAIL", value: e }])),
      );
      const placeholders = results.map((m) => [...m.values()][0]);
      expect(new Set(placeholders).size).toBe(emails.length);
    });
  });
}
