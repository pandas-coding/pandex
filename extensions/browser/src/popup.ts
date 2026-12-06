import { request, type EntrySummary, type Response } from "./protocol.js";

const state = document.querySelector<HTMLDivElement>("#state");
const list = document.querySelector<HTMLDivElement>("#entries");

function send(message: ReturnType<typeof request>): Promise<Response> {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (response: Response | undefined) => {
      resolve(response ?? { type: "error", code: "host_unavailable" });
    });
  });
}

function setState(text: string, muted: boolean): void {
  if (!state) return;
  state.textContent = text;
  state.className = muted ? "locked" : "";
}

function errorState(code: string): void {
  if (code === "locked") setState("Unlock Pandex to fill", true);
  else if (code === "disabled") setState("Browser access is off in Pandex", true);
  else if (code === "approval_required") setState("Request denied in Pandex", true);
  else setState("Pandex is unavailable", true);
}

async function main(): Promise<void> {
  const status = await send(request("status"));
  if (status.type === "error") return errorState(status.code);
  if (status.type !== "status") return setState("Pandex is unavailable", true);
  if (status.locked) return setState("Unlock Pandex to fill", true);
  setState("Pandex is unlocked", false);

  // The popup's own origin is chrome-extension:// — query the active tab's.
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  let origin = "";
  try {
    if (tab?.url) origin = new URL(tab.url).origin;
  } catch { /* not a web page */ }
  if (!/^https?:/.test(origin)) return setState("Open a website to fill", true);

  const matches = await send(request("query", { origin }));
  if (matches.type === "error") return errorState(matches.code);
  if (matches.type !== "matches" || !list) return;
  setState(`${matches.entries.length} matching item(s)`, false);
  for (const entry of matches.entries) renderEntry(entry, tab?.id);
}

function renderEntry(entry: EntrySummary, tabId: number | undefined): void {
  if (!list) return;
  const row = document.createElement("button");
  row.className = "entry";
  const title = document.createElement("span");
  title.className = "title";
  title.textContent = entry.title;
  const username = document.createElement("span");
  username.className = "username";
  username.textContent = entry.username;
  row.append(title, username);
  row.addEventListener("click", async () => {
    setState("Approve this request in Pandex", true);
    const response = await send(request("get", { id: entry.id }));
    if (response.type === "entry" && tabId !== undefined) {
      chrome.tabs.sendMessage(tabId, {
        type: "fill",
        username: response.entry.username,
        password: response.entry.password,
      });
      setState("Filled", false);
      window.close();
    } else if (response.type === "error") {
      errorState(response.code);
    } else {
      setState("Pandex is unavailable", true);
    }
  });
  list.append(row);
}

void main();
