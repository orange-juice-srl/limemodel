import type { PolicyVerdict } from "@lime/shared";

export type PasteDecision =
  | { action: "insert"; text: string; notice?: string }
  | { action: "hold"; notice: string };

/** Map a verdict to what the paste guard does. Anything unexpected fails closed. */
export function decidePaste(original: string, verdict: PolicyVerdict | null): PasteDecision {
  if (!verdict) return { action: "hold", notice: "lime couldn't verify this paste, so it was held back." };
  switch (verdict.verdict) {
    case "ALLOW":
      return { action: "insert", text: original };
    case "MASK":
      return typeof verdict.sanitized_payload === "string"
        ? { action: "insert", text: verdict.sanitized_payload, notice: "lime masked sensitive data in this paste." }
        : { action: "hold", notice: "lime couldn't mask this paste safely, so it was held back." };
    case "ROUTE_HUMAN":
      return { action: "hold", notice: "This paste may contain confidential business data and needs review. It was held back." };
    case "BLOCK":
      return { action: "hold", notice: "lime blocked this paste: it contains credentials or confidential data." };
    default:
      return { action: "hold", notice: "lime couldn't verify this paste, so it was held back." };
  }
}
