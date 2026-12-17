import type { JsonValue } from "@lime/shared";
import { scanText, type Detection } from "./detectors.js";

export type Payload = string | JsonValue[] | { [key: string]: JsonValue };

export interface LocatedDetection extends Detection {
  /** JSONPath-ish location, e.g. `$.messages[2].content` (never contains values). */
  path: string;
}

export const MAX_DEPTH = 32;

/** Iterative depth check so hostile nesting can't blow the stack. */
export function exceedsDepth(value: unknown, max = MAX_DEPTH): boolean {
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length) {
    const [v, d] = stack.pop()!;
    if (d > max) return true;
    if (v && typeof v === "object") for (const child of Object.values(v)) stack.push([child, d + 1]);
  }
  return false;
}

/** Build a location path; sensitive spans inside object keys are replaced so paths never carry raw values. */
function keyPath(base: string, rawKey: string): string {
  const key = replaceSpans(rawKey, (d) => `<${d.category}>`);
  return /^[A-Za-z_$][\w$]*$/.test(key) ? `${base}.${key}` : `${base}[${JSON.stringify(key).slice(0, 64)}]`;
}

/** Visit every scannable string in the payload (string leaves, object keys, long integers). */
function visit(value: JsonValue, path: string, fn: (text: string, path: string) => void): void {
  if (typeof value === "string") fn(value, path);
  else if (typeof value === "number") {
    if (Number.isInteger(value) && Math.abs(value) >= 1e8) fn(String(value), path);
  } else if (Array.isArray(value)) value.forEach((v, i) => visit(v, `${path}[${i}]`, fn));
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      fn(k, `${keyPath(path, k)}<key>`);
      visit(v, keyPath(path, k), fn);
    }
  }
}

export function scanPayload(payload: Payload): { detections: LocatedDetection[]; texts: string[] } {
  const detections: LocatedDetection[] = [];
  const texts: string[] = [];
  visit(payload, "$", (text, path) => {
    texts.push(text);
    for (const d of scanText(text)) detections.push({ ...d, path });
  });
  return { detections, texts };
}

/** Replace detected spans in a single string using `replacement(detection)`. */
export function replaceSpans(text: string, replacement: (d: Detection) => string): string {
  const dets = scanText(text);
  if (dets.length === 0) return text;
  let out = "";
  let cursor = 0;
  for (const d of dets) {
    out += text.slice(cursor, d.start) + replacement(d);
    cursor = d.end;
  }
  return out + text.slice(cursor);
}

/** Return a deep copy of `payload` with every detection replaced. */
export function maskPayload(payload: Payload, replacement: (d: Detection) => string): Payload {
  const maskValue = (value: JsonValue): JsonValue => {
    if (typeof value === "string") return replaceSpans(value, replacement);
    if (typeof value === "number") {
      if (Number.isInteger(value) && Math.abs(value) >= 1e8) {
        const s = String(value);
        const masked = replaceSpans(s, replacement);
        return masked === s ? value : masked;
      }
      return value;
    }
    if (Array.isArray(value)) return value.map(maskValue);
    if (value && typeof value === "object") {
      const out: Record<string, JsonValue> = {};
      for (const [k, v] of Object.entries(value)) out[replaceSpans(k, replacement)] = maskValue(v);
      return out;
    }
    return value;
  };
  return maskValue(payload) as Payload;
}
