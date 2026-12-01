// The Rust root tested from TypeScript: `nsh test` runs this file in a
// headless runner it builds with the crate, and `open(".")` starts the root
// (`nsh.json` "root"). Headless runs have no data directory, so the app uses
// an in-memory store and every `open(".")` starts at first run.
import { expect, open, test } from "nsh/test";

async function createVault(app, pw = "correct horse") {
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
  await app.clock.fastForward(240_000);
  expect(app.texts()).toContain("Add entry");

  // Crossing the boundary auto-locks: the form and its plaintext are gone.
  await app.clock.fastForward(61_000);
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
  await app.clock.fastForward(240_000);

  // Opening the form counts as activity: the timer restarts here.
  await app.press("Add");
  await app.clock.fastForward(240_000);
  expect(app.texts()).toContain("Add entry");

  // 301s after the last activity: locked.
  await app.clock.fastForward(61_000);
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
  const vek = enable.split("vek=")[1];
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
