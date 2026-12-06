// Static server for the e2e login page: http://localhost:8123
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";

const html = await readFile(new URL("./login.html", import.meta.url));
createServer((_req, res) => {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(html);
}).listen(8123, "127.0.0.1", () => console.log("e2e login page: http://localhost:8123"));
