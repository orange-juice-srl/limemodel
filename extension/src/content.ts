/**
 * Paste guard. Runs on configured AI chat sites; when protection is on and the
 * user is signed in, pasted text is inspected (USER_INPUT -> external_llm)
 * before it reaches the page. Never holds the session token.
 */
import type { PolicyVerdict } from "@lime/shared";
import { decidePaste } from "./lib/decision";
import type { InspectResponse, Status } from "./lib/messages";

const STATUS_KEY = "lime_status";
let active = false;

function applyStatus(s: Partial<Status> | undefined): void {
  active = !!s?.signedIn && (s.protectionEnabled ?? true);
}

chrome.storage.local.get(STATUS_KEY).then((got) => applyStatus(got[STATUS_KEY] as Status | undefined));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[STATUS_KEY]) applyStatus(changes[STATUS_KEY].newValue as Status | undefined);
});

type Target =
  | { kind: "text"; el: HTMLTextAreaElement | HTMLInputElement; start: number; end: number }
  | { kind: "rich"; el: HTMLElement; range: Range | null };

function captureTarget(node: EventTarget | null): Target | null {
  if (node instanceof HTMLTextAreaElement || (node instanceof HTMLInputElement && /^(text|search|email|url)$/.test(node.type))) {
    return { kind: "text", el: node, start: node.selectionStart ?? node.value.length, end: node.selectionEnd ?? node.value.length };
  }
  const el = node instanceof HTMLElement ? node.closest<HTMLElement>("[contenteditable=''],[contenteditable='true'],[contenteditable='plaintext-only']") : null;
  if (!el) return null;
  const sel = window.getSelection();
  return { kind: "rich", el, range: sel && sel.rangeCount > 0 ? sel.getRangeAt(0).cloneRange() : null };
}

function insert(target: Target, text: string): void {
  target.el.focus();
  if (target.kind === "text") {
    target.el.setRangeText(text, target.start, target.end, "end");
    target.el.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertFromPaste", data: text }));
    return;
  }
  if (target.range) {
    const sel = window.getSelection();
    sel?.removeAllRanges();
    sel?.addRange(target.range);
  }
  // insertText goes through the editor's own input pipeline (ProseMirror, Lexical, etc.).
  // eslint-disable-next-line @typescript-eslint/no-deprecated
  document.execCommand("insertText", false, text);
}

function toast(message: string): void {
  const host = document.createElement("div");
  host.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;";
  const root = host.attachShadow({ mode: "closed" });
  const box = document.createElement("div");
  box.setAttribute("role", "status");
  box.style.cssText =
    "font:13px/1.4 system-ui,sans-serif;background:#1f2a1a;color:#eaffd9;border-left:4px solid #8bd346;padding:10px 14px;border-radius:6px;max-width:320px;box-shadow:0 4px 16px rgba(0,0,0,.3)";
  box.textContent = message; // never innerHTML
  root.appendChild(box);
  document.documentElement.appendChild(host);
  setTimeout(() => host.remove(), 5000);
}

async function inspect(text: string): Promise<PolicyVerdict | null> {
  try {
    const res = (await chrome.runtime.sendMessage({
      type: "lime/inspect",
      checkpoint: "USER_INPUT",
      destination: "external_llm",
      payload: text,
    })) as InspectResponse | undefined;
    return res?.ok ? res.data : null;
  } catch {
    return null;
  }
}

document.addEventListener(
  "paste",
  (event) => {
    if (!active || !event.isTrusted) return;
    const text = event.clipboardData?.getData("text/plain");
    if (!text) return;
    const target = captureTarget(event.target);
    if (!target) return;

    // Hold the paste until the backend has decided.
    event.preventDefault();
    event.stopImmediatePropagation();

    void inspect(text).then((verdict) => {
      const decision = decidePaste(text, verdict);
      if (decision.action === "insert") insert(target, decision.text);
      if (decision.notice) toast(decision.notice);
    });
  },
  { capture: true },
);
