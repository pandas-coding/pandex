import { currentOrigin, request } from "./protocol.js";

const state = document.querySelector<HTMLDivElement>("#state");
const port = chrome.runtime.connectNative("com.pandex.app.browser");
port.onDisconnect.addListener(() => setState("Pandex is unavailable", true));
port.onMessage.addListener((response: { type?: string; locked?: boolean; entries?: unknown[]; code?: string }) => {
  if (response.type === "status") {
    setState(response.locked ? "Unlock Pandex to fill" : "Pandex is unlocked", response.locked === true);
  } else if (response.type === "matches") {
    setState(`${response.entries?.length ?? 0} matching item(s)`, false);
  } else if (response.type === "error") {
    setState(response.code === "approval_required" ? "Approve this request in Pandex" : "Pandex is locked", true);
  }
});
port.postMessage(request("status"));
port.postMessage(request("query", { origin: currentOrigin() }));

function setState(text: string, muted: boolean): void {
  if (!state) return;
  state.textContent = text;
  state.className = muted ? "locked" : "";
}
