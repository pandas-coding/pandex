import { currentOrigin, isMatchResponse, type EntrySummary } from "./protocol.js";

let entries: EntrySummary[] = [];
const username = document.querySelector<HTMLInputElement>('input[type="email"], input[name*="user" i], input[name*="login" i]');
const password = document.querySelector<HTMLInputElement>('input[type="password"]');

if (username || password) {
  chrome.runtime.sendMessage({ type: "query", origin: currentOrigin() }, (response: unknown) => {
    if (isMatchResponse(response)) {
      entries = response.entries;
      renderButton();
    }
  });
}

function renderButton(): void {
  if (document.getElementById("pandex-fill")) return;
  const button = document.createElement("button");
  button.id = "pandex-fill";
  button.type = "button";
  button.textContent = entries.length ? "Fill with Pandex" : "Pandex locked";
  button.disabled = entries.length === 0;
  button.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;padding:8px 12px;border:0;border-radius:8px;background:#6d4aff;color:white;font:14px sans-serif";
  button.addEventListener("click", () => {
    const selected = entries[0];
    if (!selected) return;
    chrome.runtime.sendMessage({ type: "get", id: selected.id }, (response: { type?: string; entry?: { username: string; password: string } }) => {
      if (response?.type !== "entry" || !response.entry) return;
      if (username) username.value = response.entry.username;
      if (password) password.value = response.entry.password;
      username?.dispatchEvent(new Event("input", { bubbles: true }));
      password?.dispatchEvent(new Event("input", { bubbles: true }));
    });
  });
  document.documentElement.append(button);
}
