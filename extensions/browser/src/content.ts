import { currentOrigin, isMatchResponse, type EntrySummary } from "./protocol.js";

let entries: EntrySummary[] = [];

const USERNAME_SELECTOR = 'input[type="email"], input[name*="user" i], input[name*="login" i]';

function usernameField(root: ParentNode): HTMLInputElement | null {
  return root.querySelector<HTMLInputElement>(USERNAME_SELECTOR);
}

function passwordField(root: ParentNode): HTMLInputElement | null {
  return root.querySelector<HTMLInputElement>('input[type="password"]');
}

// Set the value through the prototype setter so frameworks that track the
// value descriptor (React & co) see the change, then notify the page.
function setValue(input: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function fill(username: string, password: string): void {
  const usernameInput = usernameField(document);
  const passwordInput = passwordField(document);
  if (usernameInput) setValue(usernameInput, username);
  if (passwordInput) setValue(passwordInput, password);
}

function toast(message: string): void {
  document.getElementById("pandex-toast")?.remove();
  const el = document.createElement("div");
  el.id = "pandex-toast";
  el.textContent = message;
  el.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:64px;padding:8px 12px;border-radius:8px;background:#1c1b22;color:white;font:14px sans-serif";
  document.documentElement.append(el);
  setTimeout(() => el.remove(), 4000);
}

if (usernameField(document) || passwordField(document)) {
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
    chrome.runtime.sendMessage({ type: "get", id: selected.id }, (response: { type?: string; entry?: { username: string; password: string }; code?: string }) => {
      if (response?.type === "entry" && response.entry) {
        fill(response.entry.username, response.entry.password);
      } else if (response?.code === "approval_required") {
        toast("Request denied in Pandex");
      } else if (response?.code === "locked") {
        toast("Pandex is locked");
      } else if (response?.code === "disabled") {
        toast("Browser access is off in Pandex");
      }
    });
  });
  document.documentElement.append(button);
}

// Capture login submissions (capture phase: before the page's own handlers)
// and offer them to the app. The app alone decides whether to write; the
// submitted password is never stored in the extension.
document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const passwordInput = passwordField(form);
  if (!passwordInput || !passwordInput.value) return;
  const usernameInput = usernameField(form) ?? form.querySelector<HTMLInputElement>('input[type="text"]');
  chrome.runtime.sendMessage(
    { type: "save", origin: currentOrigin(), fields: [usernameInput?.value ?? "", passwordInput.value] },
    (response: { type?: string; accepted?: boolean; code?: string }) => {
      if (response?.type === "saved") {
        toast(response.accepted ? "Saved to Pandex" : "Not saved");
      } else if (response?.code === "locked") {
        toast("Pandex is locked");
      } else if (response?.code === "disabled") {
        toast("Browser access is off in Pandex");
      } else if (response?.type === "error") {
        toast("Could not save to Pandex");
      }
    },
  );
}, true);

// Fill requests from the popup (the user picked an entry there).
chrome.runtime.onMessage.addListener((message: { type: string; username?: string; password?: string }) => {
  if (message.type === "fill") fill(message.username ?? "", message.password ?? "");
});
