import { PROTOCOL_VERSION, request } from "./protocol.js";

const HOST = "com.pandex.app.browser";

type Connection = { port: chrome.runtime.Port; ready: Promise<void> };
let connection: Connection | undefined;

function connect(): Connection {
  if (connection) return connection;
  const port = chrome.runtime.connectNative(HOST);
  let settleHello: () => void = () => {};
  let failHello: (error: Error) => void = () => {};
  const ready = new Promise<void>((resolve, reject) => {
    settleHello = resolve;
    failHello = reject;
  });
  const helloListener = () => {
    port.onMessage.removeListener(helloListener);
    settleHello();
  };
  port.onMessage.addListener(helloListener);
  port.onDisconnect.addListener(() => {
    port.onMessage.removeListener(helloListener);
    failHello(new Error("host_unavailable"));
    connection = undefined;
  });
  port.postMessage(request("hello", { client: "pandex-extension", version: PROTOCOL_VERSION }));
  connection = { port, ready };
  return connection;
}

async function sendNow(message: ReturnType<typeof request>): Promise<unknown> {
  const { port, ready } = connect();
  // The handshake response belongs to connect(), never to a caller.
  await ready;
  return new Promise((resolve, reject) => {
    // An approval can park for up to a minute; MV3 kills idle service
    // workers after 30s. Extension API calls reset the idle timer.
    const keepAlive = setInterval(() => {
      chrome.runtime.getPlatformInfo(() => undefined);
    }, 20000);
    const cleanup = () => {
      clearInterval(keepAlive);
      port.onMessage.removeListener(listener);
      port.onDisconnect.removeListener(disconnect);
    };
    const listener = (response: unknown) => {
      cleanup();
      resolve(response);
    };
    const disconnect = () => {
      cleanup();
      reject(new Error("host_unavailable"));
    };
    port.onMessage.addListener(listener);
    port.onDisconnect.addListener(disconnect);
    try {
      port.postMessage(message);
    } catch {
      cleanup();
      reject(new Error("host_unavailable"));
    }
  });
}

// Native Messaging has no request ids: responses arrive in request order on
// one port. Serialize sends so concurrent callers (popup + content) cannot
// steal each other's responses. get/save may park in the app's approval UI
// for up to a minute; the queue simply waits.
let queue: Promise<unknown> = Promise.resolve();
function send(message: ReturnType<typeof request>): Promise<unknown> {
  const result = queue.then(() => sendNow(message));
  queue = result.catch(() => undefined);
  return result;
}

chrome.runtime.onMessage.addListener((message: { type: string; origin?: string; id?: string; fields?: string[] }, _sender, sendResponse) => {
  const data = message.type === "status"
    ? request("status")
    : message.type === "query"
      ? request("query", { origin: message.origin ?? "" })
      : message.type === "get"
        ? request("get", { id: message.id ?? "" })
        : request("save", { origin: message.origin ?? "", fields: message.fields ?? [] });
  send(data).then(sendResponse).catch(() => sendResponse({ type: "error", code: "host_unavailable" }));
  return true;
});
