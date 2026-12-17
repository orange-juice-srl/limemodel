import type { SensitiveCategory } from "@lime/shared";

/**
 * Tier 1: fast deterministic detectors (regex + entropy + checksum).
 * Detectors are listed in priority order; when spans overlap the earlier
 * (more specific / more dangerous) detector wins.
 */

export interface Detection {
  category: SensitiveCategory;
  /** Stable UPPER_SNAKE rule id, safe to put in audit logs. */
  rule: string;
  start: number;
  end: number;
  /** Raw matched value. Lives only in memory for the duration of the request. */
  value: string;
}

interface Detector {
  rule: string;
  category: SensitiveCategory;
  /** Must carry the `g` and `d` flags. */
  pattern: RegExp;
  /** Capture group holding the sensitive value (default: whole match). */
  group?: number;
  validate?: (value: string, text: string, start: number) => boolean;
}

/* ----------------------------- helpers ------------------------------ */

export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function luhnValid(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

const onlyDigits = (s: string) => s.replace(/\D/g, "");

const NON_SECRET_VALUES = new Set([
  "null", "undefined", "true", "false", "none", "changeme", "example", "redacted", "xxxxxxxx",
]);

function looksLikeAssignedSecret(value: string): boolean {
  const v = value.replace(/^["']|["']$/g, "");
  if (v.length < 8) return false;
  if (NON_SECRET_VALUES.has(v.toLowerCase())) return false;
  if (/^\*+$/.test(v) || /^\[[A-Z_0-9]+\]$/.test(v) || /^\$\{?[A-Z_]+\}?$/.test(v)) return false; // masks, placeholders, env refs
  return shannonEntropy(v) >= 2.5;
}

function hasContext(text: string, start: number, words: RegExp, window = 24): boolean {
  return words.test(text.slice(Math.max(0, start - window), start));
}

/* ---------------------------- detectors ----------------------------- */

const TOKEN_END = "(?![A-Za-z0-9_-])";

const DETECTORS: Detector[] = [
  // --- Credentials (any of these heading off-box => BLOCK) -------------
  {
    rule: "SECRET_PRIVATE_KEY",
    category: "PRIVATE_KEY",
    pattern:
      /-----BEGIN ((?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----[\s\S]+?-----END \1?PRIVATE KEY\2?-----/dg,
  },
  {
    rule: "SECRET_PRIVATE_KEY_HEADER",
    category: "PRIVATE_KEY",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----/dg,
  },
  { rule: "SECRET_AWS_ACCESS_KEY", category: "API_KEY", pattern: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/dg },
  { rule: "SECRET_SK_API_KEY", category: "API_KEY", pattern: new RegExp(`\\bsk-[A-Za-z0-9_-]{20,}${TOKEN_END}`, "dg") },
  {
    rule: "SECRET_GITHUB_TOKEN",
    category: "API_KEY",
    pattern: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/dg,
  },
  { rule: "SECRET_SLACK_TOKEN", category: "API_KEY", pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}/dg },
  { rule: "SECRET_GOOGLE_API_KEY", category: "API_KEY", pattern: new RegExp(`\\bAIza[0-9A-Za-z_-]{35}${TOKEN_END}`, "dg") },
  { rule: "SECRET_STRIPE_KEY", category: "API_KEY", pattern: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/dg },
  { rule: "SECRET_GITLAB_TOKEN", category: "API_KEY", pattern: new RegExp(`\\bglpat-[0-9A-Za-z_-]{20,}${TOKEN_END}`, "dg") },
  {
    rule: "SECRET_JWT",
    category: "BEARER_TOKEN",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/dg,
  },
  {
    rule: "SECRET_BEARER_TOKEN",
    category: "BEARER_TOKEN",
    pattern: /\bBearer\s+([A-Za-z0-9\-._~+/]{16,}=*)/dgi,
    group: 1,
    validate: (v) => shannonEntropy(v) >= 3,
  },
  {
    rule: "SECRET_BASIC_AUTH",
    category: "SECRET",
    pattern: /\bBasic\s+([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])/dg,
    group: 1,
    validate: (v, text, start) => hasContext(text, start, /authorization|auth/i, 40),
  },
  {
    rule: "SECRET_CREDENTIAL_ASSIGNMENT",
    category: "SECRET",
    pattern:
      /\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|pwd|private[_-]?key)["']?\s*[:=]\s*["']?([^\s"',;}]{8,})/dgi,
    group: 1,
    validate: looksLikeAssignedSecret,
  },
  {
    rule: "SECRET_HIGH_ENTROPY_STRING",
    category: "SECRET",
    pattern: /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/=_-])/dg,
    validate: (v) => {
      if (!/[a-z]/.test(v) || !/[A-Z]/.test(v) || !/\d/.test(v)) return false;
      if (/^[0-9a-fA-F]+$/.test(v)) return false; // hashes / ids
      const slashes = (v.match(/\//g) ?? []).length;
      if (slashes > v.length / 12) return false; // URL paths
      return shannonEntropy(v) >= 4.2;
    },
  },

  // --- Personal data (reversibly masked) -------------------------------
  {
    rule: "PII_CREDIT_CARD",
    category: "CREDIT_CARD",
    pattern: /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/dg,
    validate: (v) => {
      const d = onlyDigits(v);
      return d.length >= 13 && d.length <= 19 && /^[2-6]/.test(d) && !/^(\d)\1+$/.test(d) && luhnValid(d);
    },
  },
  {
    rule: "PII_US_SSN",
    category: "TAX_ID",
    pattern: /(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/dg,
  },
  {
    rule: "PII_CA_SIN",
    category: "TAX_ID",
    pattern: /(?<![\d-])\d{3}[ -]\d{3}[ -]\d{3}(?![\d-])/dg,
    validate: (v) => {
      const d = onlyDigits(v);
      return !/^8/.test(d) && !/^(\d)\1+$/.test(d) && luhnValid(d);
    },
  },
  {
    rule: "PII_US_EIN",
    category: "TAX_ID",
    pattern: /(?<![\d-])\d{2}-\d{7}(?![\d-])/dg,
    validate: (_v, text, start) => hasContext(text, start, /\b(?:ein|tin|tax\s*id|employer\s*id)/i),
  },
  {
    rule: "PII_EMAIL",
    category: "EMAIL",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/dg,
  },
  {
    rule: "PII_PHONE",
    category: "PHONE",
    pattern:
      /(?<![\w+])(?:\+[1-9]\d{0,2}[\s.-]?)?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?![\w])/dg,
    validate: (v) => {
      const d = onlyDigits(v);
      if (d.length < 10 || d.length > 15) return false;
      // A bare digit run with no separators/+ is too ambiguous (ids, timestamps).
      return /[\s().+-]/.test(v);
    },
  },
];

/** Scan a single string. Returns non-overlapping detections sorted by position. */
export function scanText(text: string): Detection[] {
  const accepted: Detection[] = [];
  const overlaps = (s: number, e: number) => accepted.some((d) => s < d.end && e > d.start);

  for (const det of DETECTORS) {
    det.pattern.lastIndex = 0;
    for (const m of text.matchAll(det.pattern)) {
      const g = det.group ?? 0;
      const span = m.indices?.[g];
      const value = m[g];
      if (!span || value === undefined) continue;
      const [start, end] = span;
      if (overlaps(start, end)) continue;
      if (det.validate && !det.validate(value, text, start)) continue;
      accepted.push({ category: det.category, rule: det.rule, start, end, value });
    }
  }
  return accepted.sort((a, b) => a.start - b.start);
}
