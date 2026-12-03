import { PROTOCOL_VERSION, request } from "./protocol.js";

const HOST = "com.pandex.app.browser";
let port: chrome.runtime.Port | undefined;

function connect(): chrome.runtime.Port {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST);
  port.onDisconnect.addListener(() => { port = undefined; });
  port.postMessage(request("hello", { client: "pandex-extension", version: PROTOCOL_VERSION }));
  return port;
}

async function send(message: ReturnType<typeof request>): Promise<unknown> {
  const channel = connect();
  return new Promise((resolve, reject) => {
    const listener = (response: unknown) => {
      channel.onMessage.removeListener(listener);
      resolve(response);
    };
    channel.onMessage.addListener(listener);
    try {
      channel.postMessage(message);
    } catch {
      channel.onMessage.removeListener(listener);
      reject(new Error("host_unavailable"));
    }
  });
}

chrome.runtime.onMessage.addListener((message: { type: string; origin?: string; id?: string; fields?: string[] }, _sender, sendResponse) => {
  const data = message.type === "query"
    ? request("query", { origin: message.origin ?? "" })
    : message.type === "get"
      ? request("get", { id: message.id ?? "" })
      : request("save", { origin: message.origin ?? "", fields: message.fields ?? [] });
  send(data).then(sendResponse).catch(() => sendResponse({ type: "error", code: "host_unavailable" }));
  return true;
});
