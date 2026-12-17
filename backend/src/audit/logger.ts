import { mkdirSync, createWriteStream, type WriteStream } from "node:fs";
import { dirname } from "node:path";
import { AuditLogSchema, type AuditLog } from "@lime/shared";

export interface AuditSink {
  write(entry: AuditLog): void;
  close(): Promise<void>;
}

/**
 * Append-only JSON-lines audit log.
 *
 * Every entry is re-validated against the strict AuditLog schema before it is
 * written: unknown keys (payloads, values, notes) are rejected, and rule ids
 * must be UPPER_SNAKE identifiers, so raw data cannot reach the log.
 */
export class JsonlAuditLogger implements AuditSink {
  private readonly stream: WriteStream | null;

  constructor(path: string | null, private readonly toStdout = false) {
    if (path) {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      this.stream = createWriteStream(path, { flags: "a", mode: 0o600 });
      this.stream.on("error", (err) =>
        console.error(JSON.stringify({ level: "error", msg: "audit_stream_error", code: (err as NodeJS.ErrnoException).code })),
      );
    } else {
      this.stream = null;
    }
  }

  write(entry: AuditLog): void {
    const parsed = AuditLogSchema.safeParse(entry);
    if (!parsed.success) {
      // Report which fields failed, never their values.
      const fields = parsed.error.issues.map((i) => i.path.join(".") || i.code);
      console.error(JSON.stringify({ level: "error", msg: "audit_entry_rejected", requestId: String(entry.requestId).slice(0, 64), fields }));
      return;
    }
    const line = `${JSON.stringify(parsed.data)}\n`;
    this.stream?.write(line);
    if (this.toStdout) process.stdout.write(line);
  }

  close(): Promise<void> {
    return new Promise((resolve) => (this.stream ? this.stream.end(resolve) : resolve()));
  }
}

/** In-memory sink for tests. */
export class MemoryAuditSink implements AuditSink {
  readonly entries: AuditLog[] = [];
  write(entry: AuditLog): void {
    this.entries.push(AuditLogSchema.parse(entry));
  }
  async close(): Promise<void> {}
}
