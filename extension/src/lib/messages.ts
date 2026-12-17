import type { Checkpoint, Destination, JsonValue, PolicyVerdict, RehydrateResponse } from "@lime/shared";

/** Messages accepted by the background service worker. */
export type Request =
  | { type: "lime/status" }
  | { type: "lime/login" }
  | { type: "lime/logout" }
  | { type: "lime/setProtection"; enabled: boolean }
  | { type: "lime/inspect"; checkpoint: Checkpoint; destination: Destination; payload: string | { [k: string]: JsonValue } }
  | { type: "lime/rehydrate"; text: string };

export interface Status {
  signedIn: boolean;
  protectionEnabled: boolean;
  expiresAt: number | null;
}

export type Response<T = unknown> = { ok: true; data: T } | { ok: false; error: string };
export type InspectResponse = Response<PolicyVerdict>;
export type RehydrateResult = Response<RehydrateResponse>;

const CHECKPOINTS = new Set(["USER_INPUT", "RETRIEVED_CONTEXT", "TOOL_ARGS", "MODEL_OUTPUT"]);
const DESTINATIONS = new Set(["external_llm", "internal_db", "third_party_api", "user_ui"]);
const MAX_TEXT = 200_000;

/** Structural validation of untrusted runtime messages. */
export function parseRequest(raw: unknown): Request | null {
  if (!raw || typeof raw !== "object") return null;
  const m = raw as Record<string, unknown>;
  switch (m.type) {
    case "lime/status":
    case "lime/login":
    case "lime/logout":
      return { type: m.type };
    case "lime/setProtection":
      return typeof m.enabled === "boolean" ? { type: m.type, enabled: m.enabled } : null;
    case "lime/inspect": {
      if (typeof m.checkpoint !== "string" || !CHECKPOINTS.has(m.checkpoint)) return null;
      if (typeof m.destination !== "string" || !DESTINATIONS.has(m.destination)) return null;
      const p = m.payload;
      const okPayload = (typeof p === "string" && p.length <= MAX_TEXT) || (p !== null && typeof p === "object" && !Array.isArray(p));
      if (!okPayload) return null;
      return { type: m.type, checkpoint: m.checkpoint as Checkpoint, destination: m.destination as Destination, payload: p as string };
    }
    case "lime/rehydrate":
      return typeof m.text === "string" && m.text.length <= MAX_TEXT ? { type: m.type, text: m.text } : null;
    default:
      return null;
  }
}

/** Messages that content scripts (which run inside web pages) may send. */
export const CONTENT_SCRIPT_ALLOWED = new Set<Request["type"]>(["lime/status", "lime/inspect"]);
