# Pandex browser extension

P11 WebExtension for Chromium (Chrome/Edge) and Firefox. The extension stores
no vault image, key, password, or notes; every disclosure and write is decided
by the running Pandex app.

## Build

```sh
npm ci
npm run build
```

`tsc` type-checks, then `build.mjs` (esbuild) bundles:

- `dist/content.js`, `dist/popup.js` — classic scripts (both browsers)
- `dist/background.chrome.js` — ESM (MV3 service worker)
- `dist/background.firefox.js` — classic script (MV2 event page)

Content scripts and MV2 background pages cannot use ES modules, which is why
the build bundles instead of emitting `tsc` output directly.

## Load the extension

- **Chrome / Edge / Chromium**: `chrome://extensions` → Developer mode →
  Load unpacked → select this directory (after copying `manifest.chrome.json`
  to `manifest.json`, see note). The manifest `key` pins the extension ID
  to `nfheclachpbfejcdaojpomfcdedhdbkn` on every machine.
- **Firefox**: `about:debugging#/runtime/this-firefox` → Load Temporary
  Add-on → select `manifest.firefox.json`. The gecko ID is
  `pandex-browser@pandex.app`.

> Chrome's "Load unpacked" reads `manifest.json` from the directory. Copy or
> symlink `manifest.chrome.json` to `manifest.json` first (the CI and e2e
> scripts do this automatically). Firefox lets you pick the file directly —
> but once a Chrome `manifest.json` copy exists in the same directory, picking
> it by mistake fails with "Error processing background … unexpected type".
> For Firefox, stage a separate directory whose `manifest.json` is a copy of
> `manifest.firefox.json` (plus `dist/` and `popup.html`), or pick
> `manifest.firefox.json` explicitly.

## Register the Native Messaging host (Windows)

```sh
cargo build --release --locked -p pandex-native-host
pwsh -File crates/pandex-native-host/windows/register-host.ps1 \
  -HostExe target/release/pandex-native-host.exe
```

The script copies the host into `%LOCALAPPDATA%\Pandex\browser`, renders the
Chrome/Firefox manifests with the installed path, and registers them under
HKCU for Chrome, Chromium, Edge and Firefox (per-user, no admin). Remove
everything with `register-host.ps1 -Uninstall`. The Windows package artifact
(`.nsh/out/browser/`) ships the same script with the host exe beside it, so
end users run it without arguments.

## Fill and save flow

- The content script queries domain-matched entries while the app is
  unlocked and shows a **Fill with Pandex** button; the popup lists matches
  and fills the active tab on click.
- `get` parks in the app: a **Browser request** card asks Allow/Deny. Only
  Allow reveals the credential (username + password, never notes). Deny,
  60-second timeout, lock, or revoking access all refuse.
- Submitting a login form offers the credentials to the app (`save`); the
  same approval card decides. Allow updates the domain-matched entry with
  the same username or adds a new one.
- **Browser filling: On/Off** in the app revokes the whole browser session
  (queries included), mirroring the P10 autofill gate.

## Security boundary

- Only the NSH app reads the vault. Windows rejects remote pipe clients and
  limits the pipe to the current Windows logon SID. This does not authenticate
  individual processes in that logon session or prove that a request's origin
  is the active tab.
- `query` accepts canonical HTTP(S) origins and returns only domain-matched
  IDs, titles, and usernames.
- A missing or unresponsive app produces `host_unavailable`; a revoked
  session produces `disabled`.

The wire contract is versioned in `crates/pandex-native-protocol`.
