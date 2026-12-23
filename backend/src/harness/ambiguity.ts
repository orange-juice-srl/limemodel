/**
 * Business terms that Tier 1 cannot judge on its own. Their presence escalates
 * the request to the Tier 2 policy classifier.
 */
const AMBIGUOUS_TERMS: ReadonlyArray<{ id: string; pattern: RegExp }> = [
  { id: "MARGIN", pattern: /\bmargins?\b/i },
  { id: "PRICING_FLOOR", pattern: /\bpric(?:e|ing)[\s-]+floors?\b/i },
  { id: "UNPAID", pattern: /\bunpaid\b/i },
  { id: "CONTRACT", pattern: /\bcontracts?\b/i },
  { id: "CONFIDENTIAL", pattern: /\bconfidential(?:ity)?\b/i },
  { id: "SALARY", pattern: /\bsalar(?:y|ies)\b/i },
  { id: "SSN", pattern: /\bssns?\b|\bsocial\s+security\b/i },
  { id: "COMPENSATION", pattern: /\bcompensation\b/i },
  { id: "NDA", pattern: /\bnda\b|\bnon[- ]disclosure\b/i },
  { id: "INTERNAL_ONLY", pattern: /\binternal[- ]only\b/i },
  { id: "TRADE_SECRET", pattern: /\btrade\s+secrets?\b|\bproprietary\b/i },
  { id: "M_AND_A", pattern: /\bmergers?\b|\bacquisitions?\b/i },
  { id: "LAYOFF", pattern: /\blay[- ]?offs?\b/i },
];

/** Returns rule ids like AMBIGUOUS_TERM_MARGIN for every term present. */
export function findAmbiguousTerms(texts: Iterable<string>): string[] {
  const hits = new Set<string>();
  for (const text of texts) {
    for (const t of AMBIGUOUS_TERMS) if (!hits.has(t.id) && t.pattern.test(text)) hits.add(t.id);
    if (hits.size === AMBIGUOUS_TERMS.length) break;
  }
  return [...hits].map((id) => `AMBIGUOUS_TERM_${id}`);
}
