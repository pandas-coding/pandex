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
