// The Rust root tested from TypeScript: `nsh test` runs this file in a
// headless runner it builds with the crate, and `open(".")` starts the root
// (`nsh.json` "root"). Headless runs have no data directory, so the app uses
// an in-memory store and every `open(".")` starts at first run.
import { type App, expect, open, test } from "nsh/test";

async function createVault(app: App, pw = "correct horse") {
  await app.type("id:create-password", pw);
  await app.type("id:create-confirm", pw);
  await app.press("Create vault");
}

test("first run: create vault, add entry, lock/unlock roundtrip", async () => {
  const app = await open(".");
  expect(app.texts()).toContain("Create your vault");
  expect(app.texts()).not.toContain("Vault");

  await createVault(app);
  expect(app.texts()).toContain("Vault");

  // Add an entry; the list shows title/username but never the password.
  await app.press("Add");
  expect(app.texts()).toContain("Add entry");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-username", "octocat@example.com");
  await app.type("id:entry-password", "s3cret");
  await app.press("Save");
  expect(app.texts()).toContain("GitHub");
  expect(app.texts()).toContain("octocat@example.com");
  expect(app.texts()).not.toContain("s3cret");

  // Lock clears the list and the password field.
  await app.press("Lock");
  expect(app.texts()).toContain("Pandex");
  expect(app.texts()).not.toContain("GitHub");
  expect(app.value("id:master-password")).toBe("");

  // Unlock restores the persisted entry.
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Vault");
  expect(app.texts()).toContain("GitHub");

  await app.press("Lock");
  expect(app.texts()).not.toContain("GitHub");
});

test("return key submits the create form", async () => {
  const app = await open(".");
  await app.type("id:create-password", "correct horse");
  await app.type("id:create-confirm", "correct horse");
  await app.submit("id:create-confirm");
  expect(app.texts()).toContain("Vault");
});

test("mismatched confirmation is rejected", async () => {
  const app = await open(".");
  await app.type("id:create-password", "correct horse");
  await app.type("id:create-confirm", "different");
  await app.press("Create vault");
  expect(app.texts()).toContain("Passwords do not match.");
  expect(app.texts()).toContain("Create your vault");
  expect(app.texts()).not.toContain("Vault");
});

test("wrong master password is rejected", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Lock");
  await app.type("id:master-password", "wrong-password");
  await app.press("Unlock");
  expect(app.texts()).toContain("Wrong password.");
  expect(app.texts()).toContain("Pandex");
  expect(app.texts()).not.toContain("Vault");
});

test("idle timeout auto-locks and wipes the open form", async () => {
  const app = await open(".", { clock: {} });
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-password", "s3cret");

  // 4 idle minutes: under the 5-minute default, still unlocked.
  await app.clock!.fastForward(240_000);
  expect(app.texts()).toContain("Add entry");

  // Crossing the boundary auto-locks: the form and its plaintext are gone.
  await app.clock!.fastForward(61_000);
  expect(app.texts()).toContain("Unlock your vault");
  expect(app.texts()).not.toContain("Add entry");
  expect(app.value("id:master-password")).toBe("");

  // Unlocking restores the vault with the form closed and empty.
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Vault");
  expect(app.texts()).not.toContain("Add entry");
});

test("activity resets the idle timer", async () => {
  const app = await open(".", { clock: {} });
  await createVault(app);
  await app.clock!.fastForward(240_000);

  // Opening the form counts as activity: the timer restarts here.
  await app.press("Add");
  await app.clock!.fastForward(240_000);
  expect(app.texts()).toContain("Add entry");

  // 301s after the last activity: locked.
  await app.clock!.fastForward(61_000);
  expect(app.texts()).toContain("Unlock your vault");
});

test("going to background locks immediately and stays locked", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-password", "s3cret");

  await app.setLifecycle("background");
  expect(app.texts()).toContain("Unlock your vault");
  expect(app.texts()).not.toContain("Add entry");

  // Returning to the foreground does not unlock.
  await app.setLifecycle("active");
  expect(app.texts()).toContain("Unlock your vault");

  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Vault");
  expect(app.texts()).not.toContain("Add entry");
});

// P8: the biometric path talks to the embedding host over pandex:// URLs
// (headless: openWithUrl plays the host, openedUrls records the app's side).
test("biometric unlock roundtrip through the host channel", async () => {
  const app = await open(".");
  await createVault(app);
  // Without a host report there is no biometric UI.
  expect(app.texts()).not.toContain("Enable biometric unlock");

  await app.openWithUrl(
    "pandex://app/hello?token=t0k&available=1&enrolled=0&bootlocked=0",
  );
  expect(app.texts()).toContain("Enable biometric unlock");

  // Enabling exports the VEK to the host for its platform wrap.
  await app.press("Enable biometric unlock");
  const enable = app
    .openedUrls()
    .find((u) => u.startsWith("pandex://host/biometric/enable?vek="));
  expect(enable).toBeTruthy();
  const vek = enable!.split("vek=")[1];
  expect(vek.length).toBe(64);

  await app.openWithUrl("pandex://app/biometric/enabled?token=t0k");
  expect(app.texts()).toContain("Disable biometric unlock");

  // Locked: the host unwraps the VEK after a biometric and hands it back.
  await app.press("Lock");
  expect(app.texts()).toContain("Unlock with biometrics");
  await app.press("Unlock with biometrics");
  expect(app.openedUrls()).toContain("pandex://host/biometric/unlock");

  await app.openWithUrl(`pandex://app/biometric/unlocked?token=t0k&vek=${vek}`);
  expect(app.texts()).toContain("Vault");
  expect(app.texts()).not.toContain("Unlock your vault");
});

test("reboot forces master password and re-arms after it", async () => {
  const app = await open(".");
  await createVault(app);
  await app.openWithUrl(
    "pandex://app/hello?token=t0k&available=1&enrolled=1&bootlocked=1",
  );
  await app.press("Lock");
  expect(app.texts()).not.toContain("Unlock with biometrics");

  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.openedUrls()).toContain("pandex://host/biometric/rearm");

  // The host confirms the boot lock cleared: biometrics are offered again.
  await app.openWithUrl(
    "pandex://app/biometric/status?token=t0k&available=1&enrolled=1&bootlocked=0",
  );
  await app.press("Lock");
  expect(app.texts()).toContain("Unlock with biometrics");
});

test("host messages without the launch token are ignored", async () => {
  const app = await open(".");
  await createVault(app);
  await app.openWithUrl(
    "pandex://app/hello?token=t0k&available=1&enrolled=1&bootlocked=0",
  );
  await app.press("Lock");
  expect(app.texts()).toContain("Unlock with biometrics");

  // An injected unlock (wrong token) neither unlocks nor errors.
  await app.openWithUrl(
    `pandex://app/biometric/unlocked?token=evil&vek=${"00".repeat(32)}`,
  );
  expect(app.texts()).toContain("Unlock your vault");
  expect(app.texts()).not.toContain(
    "Biometric unlock failed. Use your master password.",
  );
});

test("a wrong platform VEK is rejected and the error report shows", async () => {
  const app = await open(".");
  await createVault(app);
  await app.openWithUrl(
    "pandex://app/hello?token=t0k&available=1&enrolled=1&bootlocked=0",
  );
  await app.press("Lock");

  await app.openWithUrl(
    `pandex://app/biometric/unlocked?token=t0k&vek=${"ab".repeat(32)}`,
  );
  expect(app.texts()).toContain("Biometric unlock failed. Use your master password.");
  expect(app.texts()).toContain("Unlock your vault");

  // The host's failure report surfaces; a user cancel stays silent.
  const invalidated =
    "Biometrics changed on this device. Unlock with your master password to re-enable.";
  await app.openWithUrl("pandex://app/biometric/error?token=t0k&reason=invalidated");
  expect(app.texts()).toContain(invalidated);
  await app.openWithUrl("pandex://app/biometric/error?token=t0k&reason=canceled");
  expect(app.texts()).toContain(invalidated);
});

// P10: the autofill authorization toggle talks to the host over pandex:// URLs
// (the host writes the flag the main-process ContentProvider reads).
test("autofill authorization toggle through the host channel", async () => {
  const app = await open(".");
  await createVault(app);
  // Default on, even before the host reports.
  expect(app.texts()).toContain("Autofill: On");

  await app.openWithUrl("pandex://app/autofill/hello?token=af0&enabled=1");
  expect(app.texts()).toContain("Autofill: On");

  // Toggle off: the app asks the host to disable; the host confirms.
  await app.press("Autofill: On");
  expect(app.openedUrls()).toContain("pandex://host/autofill/disable");
  await app.openWithUrl("pandex://app/autofill/status?token=af0&enabled=0");
  expect(app.texts()).toContain("Autofill: Off");

  // Toggle back on.
  await app.press("Autofill: Off");
  expect(app.openedUrls()).toContain("pandex://host/autofill/enable");
  await app.openWithUrl("pandex://app/autofill/status?token=af0&enabled=1");
  expect(app.texts()).toContain("Autofill: On");
});

test("autofill host messages without the launch token are ignored", async () => {
  const app = await open(".");
  await createVault(app);
  await app.openWithUrl("pandex://app/autofill/hello?token=af0&enabled=1");

  // An injected status (wrong token) must not flip the authorization.
  await app.openWithUrl("pandex://app/autofill/status?token=evil&enabled=0");
  expect(app.texts()).toContain("Autofill: On");
  expect(app.texts()).not.toContain("Autofill: Off");
});

test("edit and delete an entry", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-username", "octocat");
  await app.type("id:entry-password", "old-pw");
  await app.type("id:entry-url", "https://github.com");
  await app.press("Save");
  expect(app.texts()).toContain("GitHub");

  // Pressing the row opens the edit form, prefilled via on-demand disclosure.
  await app.press("GitHub");
  expect(app.texts()).toContain("Edit entry");
  expect(app.value("id:entry-title")).toBe("GitHub");
  expect(app.value("id:entry-password")).toBe("old-pw");
  expect(app.value("id:entry-url")).toBe("https://github.com");

  await app.clear("id:entry-title");
  await app.type("id:entry-title", "GitHub Enterprise");
  await app.clear("id:entry-password");
  await app.type("id:entry-password", "new-pw");
  await app.press("Save");
  expect(app.texts()).toContain("GitHub Enterprise");
  expect(app.texts()).not.toContain("GitHub");

  // Delete removes the row.
  await app.press("Delete");
  expect(app.texts()).not.toContain("GitHub Enterprise");
  expect(app.texts()).toContain("Vault");
});

test("entry password reveal toggle keeps the value and resets on reopen", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-password", "s3cret");
  await app.press("Save");

  // The edit form starts masked with a Show toggle (Proton-style reveal).
  await app.press("GitHub");
  expect(app.texts()).toContain("Show");
  expect(app.texts()).not.toContain("Hide");
  await app.press("Show");
  expect(app.texts()).toContain("Hide");
  expect(app.texts()).not.toContain("Show");
  expect(app.value("id:entry-password")).toBe("s3cret");
  await app.press("Hide");
  expect(app.texts()).toContain("Show");
  expect(app.value("id:entry-password")).toBe("s3cret");

  // Reopening the form starts masked again.
  await app.press("Cancel");
  await app.press("GitHub");
  expect(app.texts()).toContain("Show");
  expect(app.texts()).not.toContain("Hide");
});

// P12: sync settings render from the core snapshot. The HTTP transport runs
// on a background thread (real network), so these cases assert the
// deterministic UI states — pairing display, disable, lock wipe, rotation
// and restore validation — not the network-dependent status transitions
// (those are covered by the core's mock-transport tests).
test("enable sync shows the pairing material and copy action", async () => {
  const app = await open(".");
  await createVault(app);
  expect(app.texts()).toContain("Sync: Off");

  await app.type("id:sync-url", "http://127.0.0.1:9");
  await app.press("Enable sync");
  const pairing = app.texts().find((t) => t.includes("http://127.0.0.1:9\n"));
  expect(pairing).toBeTruthy();
  expect(
    /http:\/\/127\.0\.0\.1:9\n[0-9a-f]{32}\n[0-9a-f]{64}/.test(pairing!),
  ).toBe(true);
  expect(app.texts()).toContain("Copy pairing");
  expect(app.count("id:sync-pairing-qr")).toBe(1);
  expect(app.texts()).toContain("Sync now");
  expect(app.texts()).toContain("Rotate token");
  expect(app.texts()).toContain("Disable sync");
  expect(app.texts()).toContain(
    "Transport not encrypted (LAN only) — content stays end-to-end encrypted.",
  );
});

test("disable sync returns to off", async () => {
  const app = await open(".");
  await createVault(app);
  await app.type("id:sync-url", "http://127.0.0.1:9");
  await app.press("Enable sync");
  await app.press("Disable sync");
  expect(app.texts()).toContain("Sync: Off");
  expect(app.texts()).not.toContain("Copy pairing");
  expect(app.count("id:sync-pairing-qr")).toBe(0);
});

// QR pairing (docs/qr-pairing.md): the paste box parses the three-line
// pairing string into the restore fields; the user still confirms restore.
test("paste pairing string fills the restore fields", async () => {
  const app = await open(".");
  // Focus the input first: paste lands in the focused field.
  await app.type("id:restore-paste", "x");
  await app.clear("id:restore-paste");
  await app.paste("id:restore-paste", {
    text:
      "http://127.0.0.1:9\n0123456789abcdef0123456789abcdef\n" +
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  });
  await app.press("Fill from pairing string");
  expect(app.value("id:restore-url")).toBe("http://127.0.0.1:9");
  expect(app.value("id:restore-vid")).toBe("0123456789abcdef0123456789abcdef");
  expect(app.value("id:restore-tok")).toBe(
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  );
  expect(app.value("id:restore-paste")).toBe("");
});

test("paste pairing string rejects a wrong shape", async () => {
  const app = await open(".");
  await app.type("id:restore-paste", "not-a-pairing-string");
  await app.press("Fill from pairing string");
  expect(app.texts()).toContain(
    "Paste the three-line pairing string (URL, vault ID, token).",
  );
  expect(app.value("id:restore-url")).toBe("");
});

// QR pairing (docs/qr-pairing.md): the Android scanner channel — the
// button opens the host scanner; the hex-encoded result fills the restore
// fields (headless plays the host, as with the SAF export channel).
test("android scan pairing fills the restore fields via the host channel", async () => {
  const app = await open(".", { platform: "android" });
  await app.openWithUrl("pandex://app/hello?token=t0k&available=0");
  expect(app.texts()).toContain("Scan QR code");
  await app.press("Scan QR code");
  expect(
    app.openedUrls().some((u) => u.startsWith("pandex://host/scan-pairing")),
  ).toBe(true);

  const raw =
    "http://127.0.0.1:9\n0123456789abcdef0123456789abcdef\n" +
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const hex = Array.from(raw, (c) =>
    c.charCodeAt(0).toString(16).padStart(2, "0"),
  ).join("");

  // A result without the launch token is ignored.
  await app.openWithUrl(`pandex://app/sync/pairing?token=evil&data=${hex}`);
  expect(app.value("id:restore-url")).toBe("");
  await app.openWithUrl(`pandex://app/sync/pairing?token=t0k&data=${hex}`);
  expect(app.value("id:restore-url")).toBe("http://127.0.0.1:9");
  expect(app.value("id:restore-vid")).toBe("0123456789abcdef0123456789abcdef");
  expect(app.value("id:restore-tok")).toBe(
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  );

  // A denied camera permission surfaces; a user cancel stays silent.
  await app.openWithUrl("pandex://app/sync/pairing?token=t0k&code=permission");
  expect(app.texts()).toContain(
    "Camera permission is needed to scan the pairing QR.",
  );
  await app.openWithUrl("pandex://app/sync/pairing?token=t0k&code=canceled");
  expect(app.texts()).toContain(
    "Camera permission is needed to scan the pairing QR.",
  );
});

test("the scanner entry is Android-only", async () => {
  const app = await open(".");
  expect(app.texts()).not.toContain("Scan QR code");
  expect(app.texts()).toContain("Fill from pairing string");
});

test("lock wipes the pairing material but keeps the configuration", async () => {
  const app = await open(".");
  await createVault(app);
  await app.type("id:sync-url", "http://127.0.0.1:9");
  await app.press("Enable sync");
  const pairing = app.texts().find((t) => t.includes("http://127.0.0.1:9\n"));
  const token = pairing!.split("\n")[2];
  await app.press("Lock");
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts().join("\n")).not.toContain(token);
  expect(app.texts().join("\n")).not.toContain("Sync: Off");
});

test("rotate token shows fresh pairing material", async () => {
  const app = await open(".");
  await createVault(app);
  await app.type("id:sync-url", "http://127.0.0.1:9");
  await app.press("Enable sync");
  const first = app.texts().find((t) => t.includes("http://127.0.0.1:9\n"));
  await app.press("Rotate token");
  const second = app.texts().find((t) => t.includes("http://127.0.0.1:9\n"));
  expect(second).toBeTruthy();
  expect(second).not.toBe(first);
});

test("restore requires all three pairing fields", async () => {
  const app = await open(".");
  expect(app.texts()).toContain("Or restore from another device");
  await app.type("id:restore-url", "http://127.0.0.1:9");
  await app.press("Restore vault");
  expect(app.texts()).toContain("Enter the server URL, vault ID and token.");
  expect(app.texts()).toContain("Create your vault");
});

// P12 acceptance: master-password change re-wraps the same VEK. The core
// covers the crypto and sync propagation; these cases assert the form
// validation, the roundtrip and the lock wipe.
test("change master password roundtrip", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Change master password");
  await app.type("id:pw-current", "correct horse");
  await app.type("id:pw-new", "new horse");
  await app.type("id:pw-confirm", "new horse");
  await app.press("Change password");
  expect(app.texts()).not.toContain("Change password");
  expect(app.texts()).toContain("Change master password");

  await app.press("Lock");
  await app.type("id:master-password", "new horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Vault");
});

test("old master password stops working after a change", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Change master password");
  await app.type("id:pw-current", "correct horse");
  await app.type("id:pw-new", "new horse");
  await app.type("id:pw-confirm", "new horse");
  await app.press("Change password");
  await app.press("Lock");
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Wrong password.");
  expect(app.texts()).not.toContain("Vault");
});

test("change master password rejects mismatched confirmation", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Change master password");
  await app.type("id:pw-current", "correct horse");
  await app.type("id:pw-new", "new horse");
  await app.type("id:pw-confirm", "different");
  await app.press("Change password");
  expect(app.texts()).toContain("New passwords do not match.");
  expect(app.texts()).toContain("Change password");
});

test("change master password rejects a wrong current password", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Change master password");
  await app.type("id:pw-current", "wrong");
  await app.type("id:pw-new", "new horse");
  await app.type("id:pw-confirm", "new horse");
  await app.press("Change password");
  expect(app.texts()).toContain("Wrong password.");
  expect(app.texts()).toContain("Change password");
});

test("lock wipes the open change-password form", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Change master password");
  await app.type("id:pw-current", "correct horse");
  await app.type("id:pw-new", "new horse");
  await app.press("Lock");
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).not.toContain("Current password");
  expect(app.texts()).toContain("Change master password");
});

// Backup & restore (docs/backup.md). The import fixture is a real encrypted
// PANDEX v2 image generated with pandex-core: master password "backup horse",
// one entry "FixtureBank" / "fixture-user" / "fixture-pw". Ciphertext only —
// safe to commit, like the core's known-answer vectors.
const BACKUP_FIXTURE_HEX =
  "50414e4445580200004c00000200000001000000f87e86e30fb7aba14caed39ec09c0a50e947" +
  "ef9210080348ba1ad5900adb06cf13965a9889687e0b30000000c3f8fc78243d5d0a0b654d54" +
  "4253cd6000a0363d165ee785262665128d74b01ba1396f3ce00b82019317d277326a4cad3f14" +
  "1def30d758344d5e9a29864f3562db5b85c55e69234e01010000be5fc4ce879fa6692e4a9094" +
  "952830c8d40766690ab9f5a41808e6011dd52535bf158933e10e66719de9728f0a080a8f5549" +
  "aae87a65f599dd2f81efe5cdb0704f7ff392f2b39f99068528dfe3a265510bc8448432ac36a2" +
  "337aadf47bba75844a3b4ab9e7552b56e834307f8585a2ebead5563382f883edcc5af21b2034" +
  "f34d2fe2889de6194e243bec3d59e758fd2661d51225fa34b3faf2a9ec07a1beeacf91c082cc" +
  "9fd1212703dddbfdd6671a596f5c581d3c12fe87bb01b184f1cf9afa3ff635d3e699e50d9620" +
  "487eab0e2635443ba3dea351a0b09e728563c7e2dd4c638e1091769f5fcd02306bfb571872ce" +
  "f64d43eb4042b82aeb605ded8e80aaa9d5";

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function pickFixture(app: App, bytes: Uint8Array = hexToBytes(BACKUP_FIXTURE_HEX)) {
  app.onPick(() => [{ name: "backup.pandex", data: bytes }]);
}

test("backup section renders on the vault screen", async () => {
  const app = await open(".");
  await createVault(app);
  expect(app.texts()).toContain("Backup & restore");
  expect(app.texts()).toContain("Export encrypted backup");
  expect(app.texts()).toContain("Export plaintext…");
  expect(app.texts()).toContain("Import backup");
});

test("plaintext export walks format choice and risk confirmation", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Export plaintext…");
  expect(app.texts()).toContain("Choose the plaintext format");
  await app.press("CSV");
  expect(app.texts()).toContain("Plaintext export is risky");
  expect(app.texts()).toContain(
    "Anyone who gets this file can read every password in it. Delete the file after importing it into the other manager.",
  );
  await app.press("Cancel");
  expect(app.texts()).toContain("Export encrypted backup");
  expect(app.texts()).not.toContain("Plaintext export is risky");

  // Confirming closes the flow and hands the bytes to the save dialog.
  // Headless never answers save dialogs, so the write itself is verified
  // on the desktop and on device (slice ③), not here.
  await app.press("Export plaintext…");
  await app.press("JSON");
  await app.press("Export plaintext");
  expect(app.texts()).toContain("Export encrypted backup");
  expect(app.texts()).not.toContain("Plaintext export is risky");
});

// Android has no save dialog: the export goes through the Kotlin host's SAF
// channel (headless plays the host; platform "android" selects the channel).
test("android export goes through the host SAF channel", async () => {
  const app = await open(".", { platform: "android" });
  await createVault(app);

  await app.press("Export encrypted backup");
  const encrypted = app
    .openedUrls()
    .find((u) => u.startsWith("pandex://host/export-file?path="));
  expect(encrypted).toBeTruthy();
  expect(encrypted).toContain("name=pandex-backup-");
  expect(encrypted!.endsWith(".pandex")).toBe(true);

  // A result without the launch token is ignored.
  await app.openWithUrl("pandex://app/export-result?token=evil&ok=1");
  expect(app.texts()).not.toContain("Backup saved.");

  await app.openWithUrl("pandex://app/hello?token=t0k&available=0");
  // A user cancel stays silent.
  await app.openWithUrl(
    "pandex://app/export-result?token=t0k&ok=0&code=canceled",
  );
  expect(app.texts()).not.toContain("Could not save the backup file.");
  // A host failure surfaces.
  await app.press("Export encrypted backup");
  await app.openWithUrl("pandex://app/export-result?token=t0k&ok=0&code=io");
  expect(app.texts()).toContain("Could not save the backup file.");
  // Success reports and clears the error.
  await app.press("Export encrypted backup");
  await app.openWithUrl("pandex://app/export-result?token=t0k&ok=1");
  expect(app.texts()).toContain("Backup saved.");
  expect(app.texts()).not.toContain("Could not save the backup file.");
});

test("android plaintext export suggests csv and json filenames", async () => {
  const app = await open(".", { platform: "android" });
  await createVault(app);
  await app.press("Export plaintext…");
  await app.press("CSV");
  await app.press("Export plaintext");
  const csv = app
    .openedUrls()
    .find((u) => u.includes("name=pandex-plaintext-") && u.endsWith(".csv"));
  expect(csv).toBeTruthy();

  await app.press("Export plaintext…");
  await app.press("JSON");
  await app.press("Export plaintext");
  const json = app
    .openedUrls()
    .find((u) => u.includes("name=pandex-plaintext-") && u.endsWith(".json"));
  expect(json).toBeTruthy();
});

test("import replace restores the backup and relocks", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-password", "s3cret");
  await app.press("Save");

  pickFixture(app);
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.type("id:backup-password", "backup horse");
  await app.press("Continue");
  expect(app.texts()).toContain("Merge into this vault");
  await app.press("Replace this vault");
  expect(app.texts()).toContain("Replace this vault?");
  await app.press("Replace vault");

  // Relocked with the result banner; the backup's password takes over.
  expect(app.texts()).toContain("Unlock your vault");
  expect(app.texts()).toContain(
    "Backup restored. Unlock with the backup's master password.",
  );
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Wrong password.");
  await app.clear("id:master-password");
  await app.type("id:master-password", "backup horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("FixtureBank");
  expect(app.texts()).not.toContain("GitHub");
});

test("import replace clears the sync pairing", async () => {
  const app = await open(".");
  await createVault(app);
  await app.type("id:sync-url", "http://127.0.0.1:9");
  await app.press("Enable sync");

  pickFixture(app);
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.type("id:backup-password", "backup horse");
  await app.press("Continue");
  await app.press("Replace this vault");
  await app.press("Replace vault");
  await app.type("id:master-password", "backup horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Sync: Off");
});

test("import merge adds the backup entries to the current vault", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-password", "s3cret");
  await app.press("Save");

  pickFixture(app);
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.type("id:backup-password", "backup horse");
  await app.press("Continue");
  await app.press("Merge into this vault");
  expect(app.texts()).toContain("Backup merged.");
  expect(app.texts()).toContain("GitHub");
  expect(app.texts()).toContain("FixtureBank");
  // The current master password still unlocks the merged vault.
  await app.press("Lock");
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("FixtureBank");
});

test("import rejects a wrong backup password and keeps the vault", async () => {
  const app = await open(".");
  await createVault(app);
  await app.press("Add");
  await app.type("id:entry-title", "GitHub");
  await app.type("id:entry-password", "s3cret");
  await app.press("Save");

  pickFixture(app);
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.type("id:backup-password", "wrong password");
  await app.press("Continue");
  await app.press("Merge into this vault");
  expect(app.texts()).toContain("Wrong backup password.");
  // Back at the password card for a retry; the vault is untouched.
  expect(app.texts()).toContain("Continue");
  expect(app.texts()).toContain("GitHub");
});

test("import rejects a file that is no backup", async () => {
  const app = await open(".");
  await createVault(app);
  pickFixture(app, new TextEncoder().encode("not a pandex vault"));
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.type("id:backup-password", "backup horse");
  await app.press("Continue");
  await app.press("Merge into this vault");
  expect(app.texts()).toContain("That file is not a valid Pandex backup.");
});

test("import cancel returns to the entry actions", async () => {
  const app = await open(".");
  await createVault(app);
  pickFixture(app);
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.press("Cancel");
  expect(app.texts()).toContain("Import backup");
  expect(app.texts()).not.toContain("Continue");
});

test("lock wipes the open import password card", async () => {
  const app = await open(".");
  await createVault(app);
  pickFixture(app);
  await app.press("Import backup");
  await app.waitFor("id:backup-password");
  await app.type("id:backup-password", "backup horse");
  await app.press("Lock");
  await app.type("id:master-password", "correct horse");
  await app.press("Unlock");
  expect(app.texts()).toContain("Import backup");
  expect(app.texts()).not.toContain("Continue");
});

// The SAF dialog backgrounds the app; a bounded 60s grace keeps the session
// alive while the user picks, then the default immediate lock returns.
test("file dialog grace keeps the session, expiry locks", async () => {
  const app = await open(".", { platform: "android", clock: {} });
  await createVault(app);
  await app.press("Export encrypted backup"); // dialog pending, no host answer
  await app.setLifecycle("background");
  await app.clock!.fastForward(30_000);
  expect(app.texts()).toContain("Vault"); // within the grace: still unlocked
  await app.clock!.fastForward(31_000);
  expect(app.texts()).toContain("Unlock your vault"); // grace expired
});

// OEM lifecycle flicker around system dialogs must not end the grace early:
// only the dialog's result restores the default immediate-lock policy.
test("dialog grace survives lifecycle flicker until the result", async () => {
  const app = await open(".", { platform: "android", clock: {} });
  await createVault(app);
  await app.press("Export encrypted backup");
  await app.setLifecycle("background");
  await app.setLifecycle("active"); // flicker before the real background
  await app.setLifecycle("background");
  await app.clock!.fastForward(5_000);
  expect(app.texts()).toContain("Vault"); // grace still applies: no lock
  await app.openWithUrl("pandex://app/hello?token=t0k&available=0");
  await app.openWithUrl("pandex://app/export-result?token=t0k&ok=1");
  expect(app.texts()).toContain("Backup saved.");
  expect(app.texts()).toContain("Vault");
});

test("a dialog result before resume keeps the session unlocked", async () => {
  const app = await open(".", { platform: "android", clock: {} });
  await createVault(app);
  await app.press("Export encrypted backup");
  await app.setLifecycle("background");
  await app.openWithUrl("pandex://app/hello?token=t0k&available=0");
  await app.openWithUrl("pandex://app/export-result?token=t0k&ok=1");
  await app.clock!.fastForward(1_000);
  expect(app.texts()).toContain("Vault");
  await app.setLifecycle("active");
  expect(app.texts()).toContain("Vault");
  expect(app.texts()).toContain("Backup saved.");
  await app.setLifecycle("background");
  expect(app.texts()).toContain("Unlock your vault");
});

test("returning from the dialog restores immediate background lock", async () => {
  const app = await open(".", { platform: "android", clock: {} });
  await createVault(app);
  await app.press("Export encrypted backup");
  await app.setLifecycle("background");
  await app.clock!.fastForward(10_000);
  expect(app.texts()).toContain("Vault");
  await app.setLifecycle("active");
  await app.openWithUrl("pandex://app/hello?token=t0k&available=0");
  await app.openWithUrl("pandex://app/export-result?token=t0k&ok=1");
  expect(app.texts()).toContain("Backup saved.");
  expect(app.texts()).toContain("Vault"); // stayed unlocked through the dialog
  await app.setLifecycle("background");
  await app.clock!.fastForward(1_000);
  expect(app.texts()).toContain("Unlock your vault"); // default grace 0 is back
});
