// Semi-automated Chromium e2e check (fill + save approval roundtrips).
// Prerequisites:
//   - node e2e/serve.mjs  (http://localhost:8123)
//   - Chrome launched with --remote-debugging-port=9222, the unpacked
//     extension loaded, and the e2e page open
//   - the Pandex app running and unlocked, with an entry whose URL is
//     http://localhost:8123 and the username/password given below
// The Allow clicks in the Pandex app are manual; everything else is driven
// over CDP and asserted.
// Usage: node chrome-fill-check.mjs <username> <password> [rotatedPassword] [port]
const [username, password, rotated = password + "-rotated", port = "9222"] = process.argv.slice(2);
if (!username || !password) {
  console.error("usage: node chrome-fill-check.mjs <username> <password> [rotatedPassword] [port]");
  process.exit(2);
}

const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const page = targets.find((t) => t.type === "page" && t.url.startsWith("http://localhost:8123"));
if (!page) throw new Error("e2e page not found among Chrome targets");

const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
let nextId = 1;
const pending = new Map();
ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
};
function send(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve) => { pending.set(id, resolve); ws.send(JSON.stringify({ id, method, params })); });
}
async function evaluate(expression) {
  const msg = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (msg.result?.exceptionDetails) throw new Error(JSON.stringify(msg.result.exceptionDetails));
  return msg.result?.result?.value;
}
async function waitFor(expression, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await evaluate(expression)) return;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("timeout waiting for " + label);
}

// 1. The fill button appears once the unlocked app answers the query.
await waitFor(
  `!!document.getElementById('pandex-fill') && !document.getElementById('pandex-fill').disabled`,
  15000,
  "fill button",
);
console.log("fill button ready — clicking; APPROVE the request in the Pandex app");
await evaluate(`document.getElementById('pandex-fill').click()`);

// 2. After Allow, the fields carry the credential.
await waitFor(
  `document.querySelector('input[name=username]').value === ${JSON.stringify(username)} && document.querySelector('input[name=password]').value === ${JSON.stringify(password)}`,
  90000,
  "filled credentials",
);
console.log("PASS fill: username/password filled after approval");

// 3. Submit a rotated password; approve the save in the app.
await evaluate(`(() => {
  const p = document.querySelector('input[name=password]');
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  setter.call(p, ${JSON.stringify(rotated)});
  p.dispatchEvent(new Event('input', { bubbles: true }));
  document.getElementById('login').requestSubmit();
})()`);
console.log("save submitted — APPROVE the save in the Pandex app");
await waitFor(
  `document.getElementById('pandex-toast')?.textContent === 'Saved to Pandex'`,
  90000,
  "save toast",
);
console.log("PASS save: app accepted and stored the rotated login");
ws.close();
