import type { Destination, PolicyVerdict, RehydrateResponse } from "@lime/shared";
import type { Request, Response, Status } from "./lib/messages";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

async function send<T>(req: Request): Promise<T> {
  const res = (await chrome.runtime.sendMessage(req)) as Response<T> | undefined;
  if (!res) throw new Error("no_response");
  if (!res.ok) throw new Error(res.error);
  return res.data;
}

function show(el: HTMLElement, visible: boolean): void {
  el.classList.toggle("hidden", !visible);
}

function setError(message: string | null): void {
  $("error").textContent = message ?? "";
  show($("error"), !!message);
}

function render(status: Status): void {
  $("status").textContent = status.signedIn ? "signed in" : "signed out";
  show($("signed-in"), status.signedIn);
  show($("signed-out"), !status.signedIn);
  $<HTMLInputElement>("protection").checked = status.protectionEnabled;
}

async function run(fn: () => Promise<void>): Promise<void> {
  setError(null);
  try {
    await fn();
  } catch (err) {
    setError(err instanceof Error ? err.message.replace(/_/g, " ") : "Something went wrong");
  }
}

$("login").addEventListener("click", () => run(async () => render(await send<Status>({ type: "lime/login" }))));
$("logout").addEventListener("click", () => run(async () => render(await send<Status>({ type: "lime/logout" }))));
$("protection").addEventListener("change", (e) =>
  run(async () => render(await send<Status>({ type: "lime/setProtection", enabled: (e.target as HTMLInputElement).checked }))),
);

let lastSanitized = "";
$("check").addEventListener("click", () =>
  run(async () => {
    const text = $<HTMLTextAreaElement>("input").value;
    if (!text.trim()) return;
    const v = await send<PolicyVerdict>({
      type: "lime/inspect",
      checkpoint: "USER_INPUT",
      destination: $<HTMLSelectElement>("destination").value as Destination,
      payload: text,
    });
    const verdictEl = $("verdict");
    verdictEl.textContent = v.verdict;
    verdictEl.className = `verdict ${v.verdict}`;
    $("risk").textContent = `${v.risk_level} · ${v.tier_used} · ${v.latency_ms}ms`;
    lastSanitized = typeof v.sanitized_payload === "string" ? v.sanitized_payload : v.sanitized_payload === null ? "" : JSON.stringify(v.sanitized_payload, null, 2);
    $("sanitized").textContent = lastSanitized || "(nothing may be sent)";
    show($("reveal"), lastSanitized.includes("["));
    show($("revealed"), false);
    show($("result"), true);
  }),
);

$("reveal").addEventListener("click", () =>
  run(async () => {
    const r = await send<RehydrateResponse>({ type: "lime/rehydrate", text: lastSanitized });
    const note = r.withheld.length ? `\n\n(${r.withheld.length} value(s) withheld for your role)` : "";
    $("revealed").textContent = r.text + note;
    show($("revealed"), true);
  }),
);

void run(async () => render(await send<Status>({ type: "lime/status" })));
