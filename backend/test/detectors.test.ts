import { describe, expect, it } from "vitest";
import { luhnValid, scanText, shannonEntropy } from "../src/harness/detectors.js";
import { findAmbiguousTerms } from "../src/harness/ambiguity.js";

const cats = (t: string) => scanText(t).map((d) => d.category);
const rules = (t: string) => scanText(t).map((d) => d.rule);

describe("Tier 1 detectors", () => {
  it("validates Luhn", () => {
    expect(luhnValid("4111111111111111")).toBe(true);
    expect(luhnValid("4111111111111112")).toBe(false);
  });

  it("computes entropy", () => {
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBe(2);
  });

  it("detects credit cards only when Luhn-valid", () => {
    expect(cats("card 4111 1111 1111 1111 exp")).toEqual(["CREDIT_CARD"]);
    expect(cats("card 4111-1111-1111-1111")).toEqual(["CREDIT_CARD"]);
    expect(cats("order 4111111111111112")).toEqual([]);
  });

  it("detects SSN, SIN and contextual EIN", () => {
    expect(cats("ssn 123-45-6789")).toEqual(["TAX_ID"]);
    expect(cats("bad 000-12-3456")).toEqual([]);
    expect(cats("SIN 046 454 286")).toEqual(["TAX_ID"]);
    expect(cats("EIN: 12-3456789")).toEqual(["TAX_ID"]);
    expect(cats("ratio 12-3456789")).toEqual([]);
  });

  it("detects emails and phones", () => {
    expect(cats("mail jane.doe+x@corp.example.co.uk now")).toEqual(["EMAIL"]);
    expect(cats("call (415) 555-0132 today")).toEqual(["PHONE"]);
    expect(cats("call +1 415 555 0132")).toEqual(["PHONE"]);
    expect(cats("call +44 20 7946 0958")).toEqual(["PHONE"]);
    expect(cats("id 4155550132")).toEqual([]);
  });

  it("detects provider API keys", () => {
    expect(rules("AKIAIOSFODNN7EXAMPLE")).toEqual(["SECRET_AWS_ACCESS_KEY"]);
    expect(rules("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345")).toEqual(["SECRET_SK_API_KEY"]);
    expect(rules("ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ")).toEqual(["SECRET_GITHUB_TOKEN"]);
    expect(rules("sk_live_abcdefghijklmnop1234")).toEqual(["SECRET_STRIPE_KEY"]);
    expect(rules("AIzaSyA1234567890abcdefghijklmnopqrstuv")).toEqual(["SECRET_GOOGLE_API_KEY"]);
  });

  it("detects bearer tokens and JWTs", () => {
    expect(cats("Authorization: Bearer abcDEF123456ghiJKL789")).toEqual(["BEARER_TOKEN"]);
    expect(cats("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")).toEqual([
      "BEARER_TOKEN",
    ]);
  });

  it("detects private keys", () => {
    const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    expect(rules(`here ${pem} there`)).toEqual(["SECRET_PRIVATE_KEY"]);
    expect(rules("-----BEGIN OPENSSH PRIVATE KEY----- truncated")).toEqual(["SECRET_PRIVATE_KEY_HEADER"]);
  });

  it("detects credential assignments but ignores placeholders and env refs", () => {
    expect(cats('password = "Tr0ub4dor&3xyz"')).toEqual(["SECRET"]);
    expect(cats("api_key: ${API_KEY}")).toEqual([]);
    expect(cats("password: ********")).toEqual([]);
  });

  it("detects high-entropy strings but not hex hashes or prose", () => {
    expect(cats("token Zx9Qm2Lp7Rt4Vw8Ky3Bn6Hc1Jd5Fg0Ae")).toEqual(["SECRET"]);
    expect(cats("commit 3f786850e387550fdab836ed7e6dc881de23001b")).toEqual([]);
    expect(cats("The quick brown fox jumps over the lazy dog")).toEqual([]);
  });

  it("returns non-overlapping, ordered spans", () => {
    const text = "a@b.io then 4111111111111111 then 123-45-6789";
    const d = scanText(text);
    expect(d.map((x) => x.category)).toEqual(["EMAIL", "CREDIT_CARD", "TAX_ID"]);
    for (const x of d) expect(text.slice(x.start, x.end)).toBe(x.value);
  });

  it("runs well under 10ms on a typical payload", () => {
    const text = "Customer jane@corp.com (415) 555-0132 paid with 4111 1111 1111 1111. ".repeat(50);
    scanText(text);
    const t = performance.now();
    scanText(text);
    expect(performance.now() - t).toBeLessThan(10);
  });
});

describe("ambiguous business terms", () => {
  it("flags listed terms", () => {
    expect(findAmbiguousTerms(["Our pricing floor and margin are confidential"])).toEqual([
      "AMBIGUOUS_TERM_MARGIN",
      "AMBIGUOUS_TERM_PRICING_FLOOR",
      "AMBIGUOUS_TERM_CONFIDENTIAL",
    ]);
    expect(findAmbiguousTerms(["unpaid invoices", "salary bands"])).toEqual(["AMBIGUOUS_TERM_UNPAID", "AMBIGUOUS_TERM_SALARY"]);
    expect(findAmbiguousTerms(["hello world"])).toEqual([]);
  });
});
