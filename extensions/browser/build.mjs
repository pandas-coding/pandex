// Bundle the extension for both browsers. Content scripts and the Firefox
// MV2 event page must be classic scripts (no ES modules); only the Chromium
// MV3 service worker may be ESM. tsc (build script) type-checks first.
import { build } from "esbuild";

const common = { bundle: true, target: "es2020", logLevel: "info" };

await build({ ...common, entryPoints: ["src/content.ts"], outfile: "dist/content.js", format: "iife" });
await build({ ...common, entryPoints: ["src/popup.ts"], outfile: "dist/popup.js", format: "iife" });
await build({ ...common, entryPoints: ["src/background.ts"], outfile: "dist/background.chrome.js", format: "esm" });
await build({ ...common, entryPoints: ["src/background.ts"], outfile: "dist/background.firefox.js", format: "iife" });
