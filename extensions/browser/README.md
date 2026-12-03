# Pandex browser extension

This directory contains the first P11 WebExtension slice for Chromium and Firefox.

## Build

```sh
npm ci
npm run build
```

Load `manifest.chrome.json` as an unpacked extension in Chromium or
`manifest.firefox.json` as a temporary add-on in Firefox after copying the
manifest to `dist/` (the build output is `dist/`). On Windows, build the Native
Messaging host with `cargo build --release --locked -p pandex-native-host`.
The host relays browser messages to the running NSH app over a local named pipe;
the browser registration manifests and installer integration are not wired yet.
The Windows CI smoke test exercises the packaged app and host without installing an extension.

## Security boundary

- The extension stores no vault image, key, password, or notes.
- Only the NSH app reads the vault. Windows rejects remote clients and limits the
  pipe to the current Windows logon SID. This does not authenticate individual
  processes in that logon session or prove that a request's origin is the active tab.
- `query` is available only while unlocked. It accepts canonical HTTP(S) origins
  and returns only domain-matched IDs, titles, and usernames.
- `get` and `save` return `locked` or `approval_required` in this slice. No
  password is disclosed or written, and the host drops submitted save fields
  rather than forwarding them. The app-side approval and revocation UI remains to be implemented.
- A missing or unresponsive app produces `host_unavailable`.

The wire contract is versioned in `crates/pandex-native-protocol`.
