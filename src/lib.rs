//! NSH thin shell: user events go to pandex-core and the UI renders snapshots.
//!
//! Storage path is injected by the host: `data_dir()` is the app-private
//! directory NSH provides (Android `filesDir/nsh/<id>`, Windows `%APPDATA%/<id>`,
//! Linux `~/.local/share/<id>`). Headless tests have no data directory, so they
//! fall back to an in-memory store and each session starts at first run.
//!
//! The look follows Proton Pass: the Proton-purple theme lives in `nsh.json`
//! `"theme"` (light/dark, following the system), cards for entries, letter
//! avatars, rounded inputs and full-width primary actions.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use nsh_base::theme;
use nsh_core::cache_dir;
use nsh_core::element::{AutoFill, ImageSrc, input, svg};
use nsh_core::file_dialog::{FileFilter, SaveDialog};
use nsh_core::picker::{FilePickRequest, PickedStatus};
use nsh_core::platform::{Lifecycle, Os};
use nsh_core::prelude::*;
use pandex_core::{
    Core, EntryDraft, EntrySummary, Error, FileStore, LockPolicy, MemoryStore, PlaintextFormat,
    Snapshot, SyncErrorKind, SyncPhase, SyncSnapshot, SyncState, VaultStore, backup_filename,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(windows, test))]
mod biometric;
#[cfg(windows)]
mod ipc;
#[cfg(any(windows, test))]
mod ipc_dispatch;
mod sync_transport;

#[native_module("pandex/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

struct AppState {
    core: Rc<RefCell<Core>>,
    snapshot: Signal<Snapshot>,
    entries: Signal<Vec<EntrySummary>>,
    /// The configured sync server URL (non-secret projection for the UI).
    sync_server: Signal<String>,
}

/// Root Pandex screen exported to NSH and TSX.
#[component]
pub fn App() -> impl IntoElement {
    apply_app_theme();
    let data_path = data_dir();
    #[cfg(windows)]
    let browser_ipc_enabled = data_path.is_some();
    // P8 Windows Hello: the in-process host half of the biometric path (NSH's
    // Windows backend has no URL interception hook; see src/biometric.rs).
    // Headless tests have no data directory, so the path stays unavailable.
    #[cfg(windows)]
    let biometric_host = data_path
        .as_ref()
        .map(|dir| Rc::new(biometric::Biometric::start(dir)));
    let store: Box<dyn VaultStore> = match &data_path {
        Some(dir) => Box::new(FileStore::new(dir.join("vault.pandex"))),
        None => Box::new(MemoryStore::new()),
    };
    // P12 sync: the configuration store sits next to the vault (sync.json).
    let sync_store: Box<dyn VaultStore> = match &data_path {
        Some(dir) => Box::new(FileStore::new(dir.join("sync.json"))),
        None => Box::new(MemoryStore::new()),
    };
    let mut core = Core::new(store).expect("load vault");
    core.set_sync_store(sync_store);
    let state = Rc::new(AppState {
        core: Rc::new(RefCell::new(core)),
        snapshot: signal(Core::new(Box::new(MemoryStore::new())).unwrap().snapshot()),
        entries: signal(Vec::new()),
        sync_server: signal(String::new()),
    });

    // Unlock / create password (the two screens are mutually exclusive).
    let password = signal(String::new());
    let confirm = signal(String::new());
    let error = signal(String::new());
    // Minimal entry form: hidden / add (editing_id empty) / edit (id set).
    let form_open = signal(false);
    let editing_id = signal(String::new());
    let f_title = signal(String::new());
    let f_username = signal(String::new());
    let f_password = signal(String::new());
    // Proton-style reveal toggle for the entry password. Always reset on
    // form open/close and on lock so a password is never left exposed.
    let f_reveal = signal(false);
    // P10: the login's website (or native app package) — autofill matches on it.
    let f_url = signal(String::new());
    // P8 biometric unlock: the host's report of its platform-key path.
    let bio_available = signal(false);
    let bio_enrolled = signal(false);
    let bio_boot_locked = signal(false);
    #[cfg(not(windows))]
    let bio_token = signal(String::new());
    // P10 autofill authorization: the host's report of the revocable gate.
    let af_enabled = signal(true);
    #[cfg(not(windows))]
    let af_token = signal(String::new());
    // P11 browser access: the revocable session gate and the get/save request
    // parked for the user's decision. Only the Windows app serves the pipe;
    // on other platforms these signals stay inert and the UI helpers no-op.
    let browser_enabled = signal(true);
    let browser_request = signal(Option::<BrowserRequest>::None);
    #[cfg(windows)]
    let browser_pending: Rc<RefCell<Option<ipc::Pending>>> = Rc::new(RefCell::new(None));
    // P12 sync: the enable/restore forms and the pairing display. The
    // pairing string carries the capability token — wiped on lock with the
    // other secrets.
    let sync_url = signal(String::new());
    let sync_vid = signal(String::new());
    let sync_tok = signal(String::new());
    let sync_paste = signal(String::new());
    let sync_pairing = signal(String::new());
    // P12 acceptance: master-password change form. The core re-wraps the
    // same VEK; these inputs carry passwords and are wiped on lock.
    let pw_current = signal(String::new());
    let pw_new = signal(String::new());
    let pw_confirm = signal(String::new());
    let pw_form_open = signal(false);
    // Backup & restore (docs/backup.md). `bk_stage` drives the flow cards
    // ("" idle / plain-format / plain-risk / import-password / import-choose
    // / import-replace); `bk_bytes` holds the picked backup ciphertext and
    // `bk_password` its master password — both wiped on lock. `bk_result`
    // is a non-secret status line that survives the relock a replace
    // causes, so the unlock screen can show it. `bk_pending` tracks the
    // Android export temp file awaiting the host's SAF result.
    let bk_stage = signal(String::new());
    let bk_format = signal(String::new());
    let bk_bytes = signal(Option::<Vec<u8>>::None);
    let bk_password = signal(String::new());
    let bk_result = signal(String::new());
    let bk_pending = signal(Option::<(PathBuf, usize)>::None);
    let bk_restore_on_active = signal(false);

    let refresh: Rc<dyn Fn()> = {
        let state = Rc::clone(&state);
        Rc::new(move || {
            let core = state.core.borrow();
            state.snapshot.set(core.snapshot());
            state.entries.set(core.entries());
            state.sync_server.set(
                core.sync_config_view()
                    .map(|v| v.server_url)
                    .unwrap_or_default(),
            );
        })
    };
    // Seed the initial snapshot from the real core (has_vault drives the branch).
    refresh();

    // P7 auto-lock. User events reset the idle timer; a 1s tick and the
    // platform lifecycle enforce the core's policy (default: 5 idle minutes,
    // immediate lock on background — docs/threat-model.md).
    let touch: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        Rc::new(move || core.borrow_mut().record_activity(now_secs()))
    };
    // Wipe every plaintext-bearing input: master password, entry form and
    // the sync pairing material (it carries the capability token).
    let clear_secrets: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        Rc::new(move || {
            password.set(String::new());
            confirm.set(String::new());
            error.set(String::new());
            form_open.set(false);
            editing_id.set(String::new());
            f_title.set(String::new());
            f_username.set(String::new());
            f_password.set(String::new());
            f_reveal.set(false);
            f_url.set(String::new());
            sync_url.set(String::new());
            sync_vid.set(String::new());
            sync_tok.set(String::new());
            sync_paste.set(String::new());
            sync_pairing.set(String::new());
            pw_current.set(String::new());
            pw_new.set(String::new());
            pw_confirm.set(String::new());
            pw_form_open.set(false);
            bk_stage.set(String::new());
            bk_format.set(String::new());
            bk_bytes.set(None);
            bk_password.set(String::new());
            let mut pending = bk_pending.get();
            cleanup_export(&mut pending);
            bk_pending.set(None);
            // A lock ends any in-flight dialog grace: the next session starts
            // under the default policy.
            bk_restore_on_active.set(false);
            core.borrow_mut().set_lock_policy(LockPolicy::default());
        })
    };
    let bk_dialog_begin: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        Rc::new(move || {
            bk_restore_on_active.set(false);
            core.borrow_mut().set_lock_policy(LockPolicy {
                idle_timeout_secs: 300,
                background_grace_secs: 60,
            });
        })
    };
    let bk_dialog_end: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        Rc::new(move || {
            // Android can deliver the result before onResume. Restoring zero
            // grace now would let tick/on_foreground lock on the old timestamp.
            if lifecycle() == Lifecycle::Active {
                core.borrow_mut().set_lock_policy(LockPolicy::default());
            } else {
                bk_restore_on_active.set(true);
            }
        })
    };
    #[cfg(windows)]
    if browser_ipc_enabled {
        match ipc::start() {
            Ok(requests) => {
                let requests = RefCell::new(requests);
                let state = Rc::clone(&state);
                let clear_secrets = Rc::clone(&clear_secrets);
                let refresh = Rc::clone(&refresh);
                let browser_pending = Rc::clone(&browser_pending);
                set_interval(Duration::from_millis(50), move || {
                    let now = now_secs();
                    if state.core.borrow_mut().tick(now) {
                        clear_secrets();
                        refresh();
                    }
                    // A parked request auto-denies on its deadline, on lock,
                    // on revocation, or when the browser hangs up. The
                    // deadline is a few seconds under the pipe/host timeout
                    // so the browser sees a decision, not a timeout.
                    let expired = browser_pending.borrow().as_ref().is_some_and(|p| {
                        now >= p.deadline_secs
                            || p.reply.is_closed()
                            || state.core.borrow().snapshot().is_locked
                            || !browser_enabled.get()
                    });
                    if expired {
                        if let Some(p) = browser_pending.borrow_mut().take() {
                            let _ = p.reply.send(ipc_dispatch::deny(p.request));
                        }
                        browser_request.set(None);
                    }
                    let command = requests.borrow_mut().try_recv();
                    if let Ok(command) = command
                        && !command.reply.is_closed()
                    {
                        match ipc_dispatch::dispatch(
                            &state.core.borrow(),
                            browser_enabled.get(),
                            command.request,
                        ) {
                            ipc_dispatch::Dispatch::Reply(response) => {
                                let _ = command.reply.send(response);
                            }
                            ipc_dispatch::Dispatch::Approval(request) => {
                                if browser_pending.borrow().is_some() {
                                    // One decision at a time: a second request
                                    // while one is parked is denied outright.
                                    let _ = command.reply.send(ipc_dispatch::deny(request));
                                } else {
                                    let view = browser_request_view(&state.core.borrow(), &request);
                                    *browser_pending.borrow_mut() = Some(ipc::Pending {
                                        request,
                                        reply: command.reply,
                                        deadline_secs: now
                                            + pandex_native_protocol::APPROVAL_TIMEOUT.as_secs()
                                            - 5,
                                    });
                                    browser_request.set(view);
                                }
                            }
                        }
                    }
                });
            }
            Err(error) => eprintln!("Could not start Pandex browser IPC: {error}"),
        }
    }
    #[cfg(windows)]
    let (browser_allow, browser_deny, browser_toggle): BrowserControls = {
        let allow = {
            let state = Rc::clone(&state);
            let browser_pending = Rc::clone(&browser_pending);
            let refresh = Rc::clone(&refresh);
            let touch = Rc::clone(&touch);
            Rc::new(move || {
                touch();
                if let Some(p) = browser_pending.borrow_mut().take() {
                    let response = ipc_dispatch::approve(&mut state.core.borrow_mut(), p.request);
                    let _ = p.reply.send(response);
                    browser_request.set(None);
                    refresh();
                }
            })
        };
        let deny = {
            let browser_pending = Rc::clone(&browser_pending);
            let touch = Rc::clone(&touch);
            Rc::new(move || {
                touch();
                if let Some(p) = browser_pending.borrow_mut().take() {
                    let _ = p.reply.send(ipc_dispatch::deny(p.request));
                }
                browser_request.set(None);
            })
        };
        let toggle = {
            let browser_pending = Rc::clone(&browser_pending);
            let touch = Rc::clone(&touch);
            Rc::new(move || {
                touch();
                let enabled = !browser_enabled.get();
                browser_enabled.set(enabled);
                if !enabled {
                    if let Some(p) = browser_pending.borrow_mut().take() {
                        let _ = p.reply.send(ipc_dispatch::deny(p.request));
                    }
                    browser_request.set(None);
                }
            })
        };
        (allow, deny, toggle)
    };
    #[cfg(not(windows))]
    let (browser_allow, browser_deny, browser_toggle): BrowserControls = {
        let noop: Rc<dyn Fn()> = Rc::new(|| {});
        (Rc::clone(&noop), Rc::clone(&noop), noop)
    };
    {
        let state = Rc::clone(&state);
        let clear_secrets = Rc::clone(&clear_secrets);
        let refresh = Rc::clone(&refresh);
        set_interval(Duration::from_secs(1), move || {
            if state.core.borrow_mut().tick(now_secs()) {
                clear_secrets();
                refresh();
            }
        });
    }
    // P12 sync: the HTTP worker runs on a background thread (the P8
    // pattern); this poll feeds its results back into the core's
    // action/result loop and drives sync_tick. The core stays network-free
    // and single-threaded; only this module touches the network.
    let transport = Rc::new(sync_transport::Transport::start());
    {
        let state = Rc::clone(&state);
        let refresh = Rc::clone(&refresh);
        let transport = Rc::clone(&transport);
        set_interval(Duration::from_millis(200), move || {
            let now = now_secs();
            let mut changed = false;
            while let Ok(outcome) = transport.outcomes.try_recv() {
                let next = {
                    let mut core = state.core.borrow_mut();
                    match outcome {
                        sync_transport::SyncOutcome::Fetched(r) => core.sync_fetched(now, r),
                        sync_transport::SyncOutcome::Pushed(r) => core.sync_pushed(now, r),
                        sync_transport::SyncOutcome::Rotated(r) => {
                            core.sync_rotated(now, r);
                            None
                        }
                    }
                };
                if let Some(action) = next {
                    transport.send(action);
                }
                changed = true;
            }
            let action = state.core.borrow_mut().sync_tick(now);
            if let Some(action) = action {
                transport.send(action);
                changed = true;
            }
            if changed {
                refresh();
            }
        });
    }
    effect({
        let state = Rc::clone(&state);
        let clear_secrets = Rc::clone(&clear_secrets);
        let refresh = Rc::clone(&refresh);
        move || {
            let lifecycle = lifecycle();
            let now = now_secs();
            let mut core = state.core.borrow_mut();
            let was_locked = core.snapshot().is_locked;
            match lifecycle {
                Lifecycle::Background => core.on_background(now),
                Lifecycle::Active => {
                    core.on_foreground(now);
                    if bk_restore_on_active.get_untracked() {
                        bk_restore_on_active.set(false);
                        core.set_lock_policy(LockPolicy::default());
                    }
                }
                Lifecycle::Inactive => {}
            }
            let locked = core.snapshot().is_locked;
            drop(core);
            if locked && !was_locked {
                clear_secrets();
                refresh();
            }
        }
    });

    // P8 host channel (Android): `pandex://host/...` URLs go to the Kotlin
    // host (its OpenUrlHandler), `pandex://app/...` URLs come back through
    // next_url_scheme_open. Every host message carries a per-launch token
    // (established by `hello`) so a URL injected from outside the process
    // (an ACTION_VIEW intent) cannot drive the unlock path. Windows has no
    // URL hook and uses the in-process biometric module below instead.
    #[cfg(not(windows))]
    {
        let state = Rc::clone(&state);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        let bk_dialog_end = Rc::clone(&bk_dialog_end);
        spawn(async move {
            drop(open_url("pandex://host/hello"));
            drop(open_url("pandex://host/autofill/hello"));
            loop {
                let url = next_url_scheme_open().await;
                let Some((cmd, params)) = app_message(&url) else {
                    continue;
                };
                let token = param(&params, "token").unwrap_or_default();
                if cmd == "hello" {
                    bio_token.set(token);
                } else if cmd == "autofill/hello" {
                    af_token.set(token);
                } else if token.is_empty() {
                    continue;
                } else if cmd.starts_with("autofill/") {
                    if token != af_token.get() {
                        continue;
                    }
                } else if token != bio_token.get() {
                    continue;
                }
                match cmd.as_str() {
                    "autofill/hello" | "autofill/status" => {
                        af_enabled.set(param(&params, "enabled").as_deref() == Some("1"));
                    }
                    "hello" | "biometric/status" => {
                        let available = param(&params, "available").as_deref() == Some("1");
                        let enrolled = param(&params, "enrolled").as_deref() == Some("1");
                        let boot_locked = param(&params, "bootlocked").as_deref() == Some("1");
                        bio_available.set(available);
                        bio_enrolled.set(enrolled);
                        bio_boot_locked.set(boot_locked);
                        state
                            .core
                            .borrow_mut()
                            .set_platform_unlock_available(available && enrolled && !boot_locked);
                        refresh();
                    }
                    "biometric/enabled" => {
                        bio_enrolled.set(true);
                        bio_boot_locked.set(false);
                        state
                            .core
                            .borrow_mut()
                            .set_platform_unlock_available(bio_available.get());
                        refresh();
                    }
                    "biometric/disabled" => {
                        bio_enrolled.set(false);
                        state.core.borrow_mut().set_platform_unlock_available(false);
                        refresh();
                    }
                    "biometric/unlocked" => {
                        let Some(mut vek) = param(&params, "vek").and_then(|s| hex_decode(&s))
                        else {
                            error.set(biometric_error_message("badkey"));
                            continue;
                        };
                        let result = state.core.borrow_mut().unlock_with_platform_key(&vek);
                        vek.zeroize();
                        match result {
                            Ok(()) => {
                                error.set(String::new());
                                touch();
                                refresh();
                            }
                            Err(_) => error.set(biometric_error_message("failed")),
                        }
                    }
                    "biometric/error" => {
                        let reason = param(&params, "reason").unwrap_or_default();
                        if reason != "canceled" {
                            error.set(biometric_error_message(&reason));
                        }
                    }
                    "export-result" => {
                        // The host copied the export bytes through SAF (or
                        // failed): zeroize and remove the temp file either
                        // way, and end the dialog grace.
                        bk_dialog_end();
                        let mut pending = bk_pending.get();
                        cleanup_export(&mut pending);
                        bk_pending.set(None);
                        if param(&params, "ok").as_deref() == Some("1") {
                            error.set(String::new());
                            bk_result.set("Backup saved.".to_owned());
                        } else if param(&params, "code").as_deref() != Some("canceled") {
                            error.set("Could not save the backup file.".to_owned());
                        }
                    }
                    "sync/pairing" => {
                        // QR scan result (docs/qr-pairing.md): the host
                        // hex-encodes the raw pairing string. Fill the
                        // restore fields; the user confirms with Restore.
                        let raw = param(&params, "data")
                            .and_then(|s| hex_decode(&s))
                            .and_then(|b| String::from_utf8(b).ok());
                        match raw.as_deref().and_then(parse_pairing) {
                            Some((url, vid, tok)) => {
                                sync_url.set(url);
                                sync_vid.set(vid);
                                sync_tok.set(tok);
                                error.set(String::new());
                                touch();
                            }
                            None => {
                                let code = param(&params, "code").unwrap_or_default();
                                if code == "permission" {
                                    error.set(
                                        "Camera permission is needed to scan the pairing QR."
                                            .to_owned(),
                                    );
                                } else if code != "canceled" {
                                    error.set(
                                        "The scanned code is not a Pandex pairing string."
                                            .to_owned(),
                                    );
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }
    // P8 Windows Hello: poll the in-process host's events; each arm mirrors
    // the matching Android URL reply above.
    #[cfg(windows)]
    if let Some(host) = biometric_host.as_ref() {
        let host = Rc::clone(host);
        let state = Rc::clone(&state);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        set_interval(Duration::from_millis(50), move || {
            while let Some(event) = host.poll() {
                match event {
                    biometric::Event::Status {
                        available,
                        enrolled,
                        boot_locked,
                    } => {
                        bio_available.set(available);
                        bio_enrolled.set(enrolled);
                        bio_boot_locked.set(boot_locked);
                        state
                            .core
                            .borrow_mut()
                            .set_platform_unlock_available(available && enrolled && !boot_locked);
                        refresh();
                    }
                    biometric::Event::Enabled => {
                        bio_enrolled.set(true);
                        bio_boot_locked.set(false);
                        state
                            .core
                            .borrow_mut()
                            .set_platform_unlock_available(bio_available.get());
                        refresh();
                    }
                    biometric::Event::Disabled => {
                        bio_enrolled.set(false);
                        state.core.borrow_mut().set_platform_unlock_available(false);
                        refresh();
                    }
                    biometric::Event::Unlocked(vek) => {
                        let result = state.core.borrow_mut().unlock_with_platform_key(&*vek);
                        match result {
                            Ok(()) => {
                                error.set(String::new());
                                touch();
                                refresh();
                            }
                            Err(_) => error.set(biometric_error_message("failed")),
                        }
                    }
                    biometric::Event::Error(reason) => {
                        if reason != "canceled" {
                            error.set(biometric_error_message(reason));
                        }
                    }
                }
            }
        });
    }
    #[cfg(not(windows))]
    let bio_unlock: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            drop(open_url("pandex://host/biometric/unlock"));
        })
    };
    #[cfg(not(windows))]
    let bio_enable: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        Rc::new(move || {
            let mut vek = match core.borrow().export_vek() {
                Ok(v) => v,
                Err(e) => {
                    error.set(error_message(e));
                    return;
                }
            };
            let hex = hex_encode(&vek);
            vek.zeroize();
            drop(open_url(format!(
                "pandex://host/biometric/enable?vek={hex}"
            )));
        })
    };
    #[cfg(not(windows))]
    let bio_disable: Rc<dyn Fn()> = Rc::new(move || {
        drop(open_url("pandex://host/biometric/disable"));
    });
    // P8 Windows Hello: the same actions, straight into the in-process host.
    #[cfg(windows)]
    let bio_unlock: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        let host = biometric_host.clone();
        Rc::new(move || {
            touch();
            if let Some(host) = host.as_ref() {
                host.unlock();
            }
        })
    };
    #[cfg(windows)]
    let bio_enable: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let host = biometric_host.clone();
        Rc::new(move || {
            let Some(host) = host.as_ref() else {
                return;
            };
            let mut vek = match core.borrow().export_vek() {
                Ok(v) => v,
                Err(e) => {
                    error.set(error_message(e));
                    return;
                }
            };
            let key: [u8; biometric::VEK_LEN] = vek
                .as_slice()
                .try_into()
                .expect("core exports a 32-byte VEK");
            vek.zeroize();
            host.enable(Zeroizing::new(key));
        })
    };
    #[cfg(windows)]
    let bio_disable: Rc<dyn Fn()> = {
        let host = biometric_host.clone();
        Rc::new(move || {
            if let Some(host) = host.as_ref() {
                host.disable();
            }
        })
    };
    // P10: flip the host's autofill authorization gate (the provider reads
    // it). Android-only: Windows has no autofill service and no URL host.
    #[cfg(not(windows))]
    let af_toggle: Rc<dyn Fn()> = Rc::new(move || {
        if af_enabled.get() {
            drop(open_url("pandex://host/autofill/disable"));
        } else {
            drop(open_url("pandex://host/autofill/enable"));
        }
    });
    #[cfg(windows)]
    let af_toggle: Rc<dyn Fn()> = Rc::new(|| {});

    let create: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            let pw = password.get();
            if pw.is_empty() {
                error.set("Enter a master password.".to_owned());
                return;
            }
            if pw != confirm.get() {
                error.set("Passwords do not match.".to_owned());
                return;
            }
            let result = core.borrow_mut().create_vault(&pw);
            match result {
                Ok(()) => {
                    password.set(String::new());
                    confirm.set(String::new());
                    error.set(String::new());
                    touch();
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let unlock: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        #[cfg(windows)]
        let biometric_host = biometric_host.clone();
        Rc::new(move || {
            let result = core.borrow_mut().unlock(&password.get());
            match result {
                Ok(()) => {
                    password.set(String::new());
                    error.set(String::new());
                    bk_result.set(String::new());
                    // A master-password unlock re-arms the platform path
                    // after a reboot (the host clears its boot lock).
                    #[cfg(not(windows))]
                    if bio_enrolled.get() {
                        drop(open_url("pandex://host/biometric/rearm"));
                    }
                    #[cfg(windows)]
                    if bio_enrolled.get()
                        && let Some(host) = biometric_host.as_ref()
                    {
                        host.rearm();
                    }
                    touch();
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let lock: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let clear_secrets = Rc::clone(&clear_secrets);
        Rc::new(move || {
            core.borrow_mut().lock();
            clear_secrets();
            refresh();
        })
    };
    let open_add: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            editing_id.set(String::new());
            f_title.set(String::new());
            f_username.set(String::new());
            f_password.set(String::new());
            f_reveal.set(false);
            f_url.set(String::new());
            error.set(String::new());
            form_open.set(true);
        })
    };
    let open_edit: Rc<dyn Fn(String)> = {
        let core = Rc::clone(&state.core);
        let touch = Rc::clone(&touch);
        Rc::new(move |id: String| {
            touch();
            let result = core.borrow().entry(&id);
            match result {
                Ok(e) => {
                    editing_id.set(e.id);
                    f_title.set(e.title);
                    f_username.set(e.username);
                    f_password.set(e.password);
                    f_reveal.set(false);
                    f_url.set(e.urls.first().cloned().unwrap_or_default());
                    error.set(String::new());
                    form_open.set(true);
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let save_form: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let title = f_title.get();
            if title.is_empty() {
                error.set("Enter a title.".to_owned());
                return;
            }
            let username = f_username.get();
            let pw = f_password.get();
            let url = f_url.get().trim().to_owned();
            let urls = if url.is_empty() {
                Vec::new()
            } else {
                vec![url]
            };
            let id = editing_id.get();
            let result = if id.is_empty() {
                core.borrow_mut()
                    .add_entry(EntryDraft {
                        title,
                        username,
                        password: pw,
                        urls,
                        notes: String::new(),
                    })
                    .map(|_| ())
            } else {
                let existing = core.borrow().entry(&id);
                match existing {
                    Ok(mut e) => {
                        e.title = title;
                        e.username = username;
                        e.password = pw;
                        e.urls = urls;
                        core.borrow_mut().update_entry(e)
                    }
                    Err(e) => Err(e),
                }
            };
            match result {
                Ok(()) => {
                    form_open.set(false);
                    editing_id.set(String::new());
                    f_title.set(String::new());
                    f_username.set(String::new());
                    f_password.set(String::new());
                    f_reveal.set(false);
                    f_url.set(String::new());
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let cancel_form: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            form_open.set(false);
            editing_id.set(String::new());
            f_title.set(String::new());
            f_username.set(String::new());
            f_password.set(String::new());
            f_reveal.set(false);
            f_url.set(String::new());
            error.set(String::new());
        })
    };
    let delete: Rc<dyn Fn(String)> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move |id: String| {
            touch();
            let result = core.borrow_mut().delete_entry(&id);
            match result {
                Ok(()) => {
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };

    // P12 sync commands. The shell only forwards events and renders; the
    // core owns every decision (pairing generation, merge, CAS, rollback).
    let sync_enable: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let url = sync_url.get().trim().to_owned();
            if url.is_empty() {
                error.set("Enter the server URL.".to_owned());
                return;
            }
            let result = core.borrow_mut().enable_sync(&url);
            match result {
                Ok(pairing) => {
                    sync_pairing.set(format!(
                        "{}\n{}\n{}",
                        pairing.server_url, pairing.vault_id, pairing.token
                    ));
                    sync_url.set(String::new());
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let sync_disable: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let result = core.borrow_mut().disable_sync();
            match result {
                Ok(()) => {
                    sync_pairing.set(String::new());
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let sync_now: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            core.borrow_mut().sync_now();
        })
    };
    let sync_rotate: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let result = core.borrow_mut().rotate_token();
            match result {
                Ok(pairing) => {
                    sync_pairing.set(format!(
                        "{}\n{}\n{}",
                        pairing.server_url, pairing.vault_id, pairing.token
                    ));
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let sync_copy: Rc<dyn Fn()> = Rc::new(move || {
        let pairing = sync_pairing.get();
        if !pairing.is_empty() {
            drop(set_clipboard_text(pairing));
        }
    });
    // QR pairing (docs/qr-pairing.md): paste the three-line pairing string
    // (or a scanner result) to fill the restore fields; the user still
    // confirms with the restore button.
    let sync_fill_paste: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            match parse_pairing(&sync_paste.get()) {
                Some((url, vid, tok)) => {
                    sync_url.set(url);
                    sync_vid.set(vid);
                    sync_tok.set(tok);
                    sync_paste.set(String::new());
                    error.set(String::new());
                }
                None => error
                    .set("Paste the three-line pairing string (URL, vault ID, token).".to_owned()),
            }
        })
    };
    // QR pairing (docs/qr-pairing.md): the restore form's scanner entry is
    // Android-only (the host owns the camera); other platforms keep paste.
    let sync_scan: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            if os() == Os::Android {
                drop(open_url("pandex://host/scan-pairing"));
            }
        })
    };
    let sync_pair: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let url = sync_url.get().trim().to_owned();
            let vid = sync_vid.get().trim().to_owned();
            let tok = sync_tok.get().trim().to_owned();
            if url.is_empty() || vid.is_empty() || tok.is_empty() {
                error.set("Enter the server URL, vault ID and token.".to_owned());
                return;
            }
            let result = core.borrow_mut().pair_sync(&url, &vid, &tok);
            match result {
                Ok(()) => {
                    sync_url.set(String::new());
                    sync_vid.set(String::new());
                    sync_tok.set(String::new());
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };

    // P12 acceptance: master-password change. The core verifies the current
    // password and re-wraps the same VEK; sync propagates the new wrap.
    let pw_open: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            pw_current.set(String::new());
            pw_new.set(String::new());
            pw_confirm.set(String::new());
            error.set(String::new());
            pw_form_open.set(true);
        })
    };
    let pw_cancel: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            pw_current.set(String::new());
            pw_new.set(String::new());
            pw_confirm.set(String::new());
            error.set(String::new());
            pw_form_open.set(false);
        })
    };
    let pw_submit: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let current = pw_current.get();
            let new_password = pw_new.get();
            let confirm_new = pw_confirm.get();
            if current.is_empty() || new_password.is_empty() {
                error.set("Enter the current and new master passwords.".to_owned());
                return;
            }
            if new_password != confirm_new {
                error.set("New passwords do not match.".to_owned());
                return;
            }
            let result = core
                .borrow_mut()
                .change_master_password(&current, &new_password);
            match result {
                Ok(()) => {
                    pw_current.set(String::new());
                    pw_new.set(String::new());
                    pw_confirm.set(String::new());
                    pw_form_open.set(false);
                    error.set(String::new());
                    refresh();
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };

    // Backup & restore commands (docs/backup.md). The core owns every
    // decision (isolated backup unlock, replace/merge semantics); the shell
    // drives the flow cards and the platform export channel.
    let bk_export_encrypted: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let touch = Rc::clone(&touch);
        let bk_dialog_begin = Rc::clone(&bk_dialog_begin);
        let bk_dialog_end = Rc::clone(&bk_dialog_end);
        Rc::new(move || {
            touch();
            bk_result.set(String::new());
            let exported = core.borrow().export_backup();
            match exported {
                Ok(bytes) => {
                    bk_dialog_begin();
                    save_export(
                        Zeroizing::new(bytes),
                        backup_filename(now_secs()),
                        "pandex",
                        bk_result,
                        error,
                        bk_pending,
                        Rc::clone(&bk_dialog_end),
                    );
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let bk_open_plain: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            bk_result.set(String::new());
            error.set(String::new());
            bk_stage.set("plain-format".to_owned());
        })
    };
    let bk_pick_csv: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            bk_format.set("csv".to_owned());
            bk_stage.set("plain-risk".to_owned());
        })
    };
    let bk_pick_json: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            bk_format.set("json".to_owned());
            bk_stage.set("plain-risk".to_owned());
        })
    };
    let bk_plain_confirm: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let touch = Rc::clone(&touch);
        let bk_dialog_begin = Rc::clone(&bk_dialog_begin);
        let bk_dialog_end = Rc::clone(&bk_dialog_end);
        Rc::new(move || {
            touch();
            let json = bk_format.get() == "json";
            let format = if json {
                PlaintextFormat::Json
            } else {
                PlaintextFormat::Csv
            };
            let ext = if json { "json" } else { "csv" };
            let exported = core.borrow().export_plaintext(format);
            match exported {
                Ok(bytes) => {
                    bk_stage.set(String::new());
                    bk_dialog_begin();
                    save_export(
                        bytes,
                        format!("pandex-plaintext-{}.{ext}", now_secs()),
                        ext,
                        bk_result,
                        error,
                        bk_pending,
                        Rc::clone(&bk_dialog_end),
                    );
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let bk_cancel: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            bk_stage.set(String::new());
            bk_format.set(String::new());
            bk_bytes.set(None);
            bk_password.set(String::new());
            error.set(String::new());
        })
    };
    let bk_import: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        let bk_dialog_begin = Rc::clone(&bk_dialog_begin);
        let bk_dialog_end = Rc::clone(&bk_dialog_end);
        Rc::new(move || {
            touch();
            bk_result.set(String::new());
            error.set(String::new());
            bk_dialog_begin();
            let bk_dialog_end = Rc::clone(&bk_dialog_end);
            spawn(async move {
                // The picker hands back the bytes directly (Android: SAF
                // ACTION_OPEN_DOCUMENT; desktops: the open dialog), so no
                // import temp file ever exists.
                let request = FilePickRequest::new(false, 1)
                    .filter(FileFilter::new("Pandex backup", ["pandex"]))
                    .max_size(16 * 1024 * 1024);
                let picked = pick_files(request).await;
                bk_dialog_end();
                let Some(file) = picked.into_iter().next() else {
                    return; // cancelled
                };
                if file.status == PickedStatus::TooLarge {
                    error.set("The backup file is too large.".to_owned());
                    return;
                }
                bk_bytes.set(Some(file.data.to_vec()));
                bk_password.set(String::new());
                bk_stage.set("import-password".to_owned());
            });
        })
    };
    let bk_password_submit: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            if bk_password.get().is_empty() {
                error.set("Enter the backup's master password.".to_owned());
                return;
            }
            error.set(String::new());
            bk_stage.set("import-choose".to_owned());
        })
    };
    let bk_merge: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let Some(bytes) = bk_bytes.get() else {
                return;
            };
            let result = core.borrow_mut().import_merge(&bytes, &bk_password.get());
            match result {
                Ok(conflicts) => {
                    let mut msg = "Backup merged.".to_owned();
                    if !conflicts.is_empty() {
                        msg.push_str(&format!(" {} conflict(s) auto-resolved.", conflicts.len()));
                    }
                    bk_result.set(msg);
                    bk_stage.set(String::new());
                    bk_bytes.set(None);
                    bk_password.set(String::new());
                    error.set(String::new());
                    refresh();
                }
                Err(Error::InvalidPassword) => {
                    error.set("Wrong backup password.".to_owned());
                    bk_stage.set("import-password".to_owned());
                }
                Err(Error::Corrupt) => {
                    error.set("That file is not a valid Pandex backup.".to_owned())
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let bk_replace_open: Rc<dyn Fn()> = {
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            error.set(String::new());
            bk_stage.set("import-replace".to_owned());
        })
    };
    let bk_replace_confirm: Rc<dyn Fn()> = {
        let core = Rc::clone(&state.core);
        let refresh = Rc::clone(&refresh);
        let clear_secrets = Rc::clone(&clear_secrets);
        let bio_disable = Rc::clone(&bio_disable);
        let touch = Rc::clone(&touch);
        Rc::new(move || {
            touch();
            let Some(bytes) = bk_bytes.get() else {
                return;
            };
            let result = core.borrow_mut().import_replace(&bytes, &bk_password.get());
            match result {
                Ok(()) => {
                    // The restored vault has a different VEK: the host's
                    // platform-key wrap of the old one must go.
                    bio_disable();
                    clear_secrets();
                    bk_result.set(
                        "Backup restored. Unlock with the backup's master password.".to_owned(),
                    );
                    refresh();
                }
                Err(Error::InvalidPassword) => {
                    error.set("Wrong backup password.".to_owned());
                    bk_stage.set("import-password".to_owned());
                }
                Err(Error::Corrupt) => {
                    error.set("That file is not a valid Pandex backup.".to_owned())
                }
                Err(e) => error.set(error_message(e)),
            }
        })
    };
    let backup_controls = BackupControls {
        export_encrypted: bk_export_encrypted,
        open_plain: bk_open_plain,
        pick_csv: bk_pick_csv,
        pick_json: bk_pick_json,
        plain_confirm: bk_plain_confirm,
        cancel: bk_cancel,
        import: bk_import,
        password_submit: bk_password_submit,
        merge: bk_merge,
        replace_open: bk_replace_open,
        replace_confirm: bk_replace_confirm,
    };

    let body = move || {
        let state_cond = Rc::clone(&state);
        view()
        .flex_1()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        // Safe-area padding lives on its own layer so the content padding
        // below cannot override it (a fixed `py` would replace the env inset).
        .child(
            view().flex_1().p_safe_area().child(
                view().flex_1().px_6().py_8().child(
                    when(move || state_cond.snapshot.get().has_vault, {
                        let state = Rc::clone(&state);
                        let unlock = Rc::clone(&unlock);
                        let lock = Rc::clone(&lock);
                        let open_add = Rc::clone(&open_add);
                        let open_edit = Rc::clone(&open_edit);
                        let save_form = Rc::clone(&save_form);
                        let cancel_form = Rc::clone(&cancel_form);
                        let delete = Rc::clone(&delete);
                        let touch = Rc::clone(&touch);
                        let bio_unlock = Rc::clone(&bio_unlock);
                        let bio_enable = Rc::clone(&bio_enable);
                        let bio_disable = Rc::clone(&bio_disable);
                        let af_toggle = Rc::clone(&af_toggle);
                        let browser_allow = Rc::clone(&browser_allow);
                        let browser_deny = Rc::clone(&browser_deny);
                        let browser_toggle = Rc::clone(&browser_toggle);
                        let sync_enable = Rc::clone(&sync_enable);
                        let sync_disable = Rc::clone(&sync_disable);
                        let sync_now = Rc::clone(&sync_now);
                        let sync_rotate = Rc::clone(&sync_rotate);
                        let sync_copy = Rc::clone(&sync_copy);
                        let pw_open = Rc::clone(&pw_open);
                        let pw_cancel = Rc::clone(&pw_cancel);
                        let pw_submit = Rc::clone(&pw_submit);
                        let backup_controls = backup_controls.clone();
                        move || {
                            let state_unlock = Rc::clone(&state);
                            let unlock_screen = {
                                let unlock = Rc::clone(&unlock);
                                let touch = Rc::clone(&touch);
                                let bio_unlock = Rc::clone(&bio_unlock);
                                let state_bio = Rc::clone(&state);
                                move || {
                                    let bio_unlock = Rc::clone(&bio_unlock);
                                    let state_bio = Rc::clone(&state_bio);
                                    view()
                                        .flex_1()
                                        .justify_center()
                                        .gap_6()
                                        .child(
                                            view()
                                                .items_center()
                                                .gap_3()
                                                .child(brand_badge(64.0))
                                                .child(
                                                    text("Pandex")
                                                        .text_size(px(28.0))
                                                        .font_weight(FontWeight::BOLD),
                                                )
                                                .child(
                                                    text("Unlock your vault")
                                                        .text_size(px(14.0))
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                ),
                                        )
                                        .child(field(
                                            "master-password",
                                            "Master password",
                                            password,
                                            true,
                                            Rc::clone(&unlock),
                                            Rc::clone(&touch),
                                        ))
                                        .child(error_banner(error))
                                        .child(when(
                                            move || !bk_result.get().is_empty(),
                                            move || {
                                                text(move || bk_result.get())
                                                    .text_size(px(14.0))
                                                    .text_color(move || {
                                                        theme().muted_foreground
                                                    })
                                            },
                                        ))
                                        .child(button("Unlock", true, true, Rc::clone(&unlock)))
                                        .child(when(
                                            move || {
                                                state_bio
                                                    .snapshot
                                                    .get()
                                                    .platform_unlock_available
                                            },
                                            move || {
                                                button(
                                                    "Unlock with biometrics",
                                                    false,
                                                    true,
                                                    Rc::clone(&bio_unlock),
                                                )
                                            },
                                        ))
                                }
                            };
                            let vault_screen = {
                                let state = Rc::clone(&state);
                                let lock = Rc::clone(&lock);
                                let open_add = Rc::clone(&open_add);
                                let open_edit = Rc::clone(&open_edit);
                                let save_form = Rc::clone(&save_form);
                                let cancel_form = Rc::clone(&cancel_form);
                                let delete = Rc::clone(&delete);
                                let touch = Rc::clone(&touch);
                                let bio_enable = Rc::clone(&bio_enable);
                                let bio_disable = Rc::clone(&bio_disable);
                                let af_toggle = Rc::clone(&af_toggle);
                                let browser_allow = Rc::clone(&browser_allow);
                                let browser_deny = Rc::clone(&browser_deny);
                                let browser_toggle = Rc::clone(&browser_toggle);
                                let sync_enable = Rc::clone(&sync_enable);
                                let sync_disable = Rc::clone(&sync_disable);
                                let sync_now = Rc::clone(&sync_now);
                                let sync_rotate = Rc::clone(&sync_rotate);
                                let sync_copy = Rc::clone(&sync_copy);
                                let pw_open = Rc::clone(&pw_open);
                                let pw_cancel = Rc::clone(&pw_cancel);
                                let pw_submit = Rc::clone(&pw_submit);
                                let backup_controls = backup_controls.clone();
                                move || {
                                    let entries = state.entries;
                                    let open_edit = Rc::clone(&open_edit);
                                    let delete = Rc::clone(&delete);
                                    let bio_enable = Rc::clone(&bio_enable);
                                    let bio_disable = Rc::clone(&bio_disable);
                                    let af_toggle = Rc::clone(&af_toggle);
                                    let list = move || {
                                        let open_edit = Rc::clone(&open_edit);
                                        let delete = Rc::clone(&delete);
                                        view().gap_3().child(each(
                                            move || entries.get(),
                                            |item| item.id.clone(),
                                            move |item, _| {
                                                let id = item.get().id;
                                                let edit_id = id.clone();
                                                let delete_id = id.clone();
                                                let delete_tid = format!("delete-{id}");
                                                let open_edit = Rc::clone(&open_edit);
                                                let delete = Rc::clone(&delete);
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_3()
                                                    .bg(move || theme().card)
                                                    .rounded(px(14.0))
                                                    .px_4()
                                                    .py_3()
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .items_center()
                                                            .gap_3()
                                                            .flex_1()
                                                            .active(|s| s.opacity(0.6))
                                                            .on_press(move || {
                                                                open_edit(edit_id.clone())
                                                            })
                                                            .child(letter_avatar(move || {
                                                                item.get().title.clone()
                                                            }))
                                                            .child(
                                                                view()
                                                                    .flex_1()
                                                                    .gap_1()
                                                                    .child(
                                                                        text(move || {
                                                                            item.get().title
                                                                        })
                                                                        .text_size(px(16.0))
                                                                        .font_weight(
                                                                            FontWeight::SEMIBOLD,
                                                                        ),
                                                                    )
                                                                    .child(
                                                                        text(move || {
                                                                            item.get().username
                                                                        })
                                                                        .text_size(px(13.0))
                                                                        .text_color(move || {
                                                                            theme()
                                                                                .muted_foreground
                                                                        }),
                                                                    ),
                                                            ),
                                                    )
                                                    .child(
                                                        view()
                                                            .px_4()
                                                            .py_2()
                                                            .rounded(px(10.0))
                                                            .bg(move || theme().secondary)
                                                            .active(|s| s.opacity(0.6))
                                                            .test_id(&delete_tid)
                                                            .on_press(move || {
                                                                delete(delete_id.clone())
                                                            })
                                                            .child(
                                                                text("Delete")
                                                                    .text_size(px(13.0))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(move || {
                                                                        theme()
                                                                            .secondary_foreground
                                                                    }),
                                                            ),
                                                    )
                                            },
                                        ))
                                    };
                                    let form = {
                                        let save_form = Rc::clone(&save_form);
                                        let cancel_form = Rc::clone(&cancel_form);
                                        let touch = Rc::clone(&touch);
                                        move || {
                                            view()
                                                .gap_5()
                                                .child(
                                                    text(move || {
                                                        if editing_id.get().is_empty() {
                                                            "Add entry"
                                                        } else {
                                                            "Edit entry"
                                                        }
                                                    })
                                                    .text_size(px(22.0))
                                                    .font_weight(FontWeight::BOLD),
                                                )
                                                .child(
                                                    view()
                                                        .gap_3()
                                                        .child(field(
                                                            "entry-title",
                                                            "Title",
                                                            f_title,
                                                            false,
                                                            Rc::clone(&save_form),
                                                            Rc::clone(&touch),
                                                        ))
                                                        .child(field(
                                                            "entry-username",
                                                            "Username",
                                                            f_username,
                                                            false,
                                                            Rc::clone(&save_form),
                                                            Rc::clone(&touch),
                                                        ))
                                                        .child(
                                                            view()
                                                                .flex_row()
                                                                .items_center()
                                                                .gap_2()
                                                                .child(
                                                                    view().flex_1().child(field(
                                                                        "entry-password",
                                                                        "Password",
                                                                        f_password,
                                                                        move || !f_reveal.get(),
                                                                        Rc::clone(&save_form),
                                                                        Rc::clone(&touch),
                                                                    )),
                                                                )
                                                                .child(
                                                                    view()
                                                                        .px_4()
                                                                        .py_3()
                                                                        .rounded(px(12.0))
                                                                        .bg(move || {
                                                                            theme().secondary
                                                                        })
                                                                        .active(|s| {
                                                                            s.opacity(0.6)
                                                                        })
                                                                        .test_id(
                                                                            "entry-password-toggle",
                                                                        )
                                                                        .on_press({
                                                                            let touch =
                                                                                Rc::clone(&touch);
                                                                            move || {
                                                                                touch();
                                                                                f_reveal.set(
                                                                                    !f_reveal.get(),
                                                                                );
                                                                            }
                                                                        })
                                                                        .child(
                                                                            text(move || {
                                                                                if f_reveal.get() {
                                                                                    "Hide"
                                                                                } else {
                                                                                    "Show"
                                                                                }
                                                                            })
                                                                            .text_size(px(14.0))
                                                                            .font_weight(
                                                                                FontWeight::SEMIBOLD,
                                                                            )
                                                                            .text_color(move || {
                                                                                theme()
                                                                                    .secondary_foreground
                                                                            }),
                                                                        ),
                                                                ),
                                                        )
                                                        .child(field(
                                                            "entry-url",
                                                            "Website or app package",
                                                            f_url,
                                                            false,
                                                            Rc::clone(&save_form),
                                                            Rc::clone(&touch),
                                                        )),
                                                )
                                                .child(error_banner(error))
                                                .child(button(
                                                    "Save",
                                                    true,
                                                    true,
                                                    Rc::clone(&save_form),
                                                ))
                                                .child(view().items_center().child(button(
                                                    "Cancel",
                                                    false,
                                                    false,
                                                    Rc::clone(&cancel_form),
                                                )))
                                        }
                                    };
                                    view()
                                        .flex_1()
                                        .gap_5()
                                        .child(
                                            view()
                                                .flex_row()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    view()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_3()
                                                        .child(brand_badge(36.0))
                                                        .child(
                                                            text("Vault")
                                                                .text_size(px(24.0))
                                                                .font_weight(FontWeight::BOLD),
                                                        ),
                                                )
                                                .child(
                                                    view()
                                                        .flex_row()
                                                        .gap_2()
                                                        .child(button(
                                                            "Add",
                                                            true,
                                                            false,
                                                            Rc::clone(&open_add),
                                                        ))
                                                        .child(button(
                                                            "Lock",
                                                            false,
                                                            false,
                                                            Rc::clone(&lock),
                                                        )),
                                                ),
                                        )
                                        .child(browser_approval_card(
                                            browser_request,
                                            Rc::clone(&browser_allow),
                                            Rc::clone(&browser_deny),
                                        ))
                                        // Everything below the header scrolls:
                                        // the settings sections grew past one
                                        // screen and used to overlap the list.
                                        .child(
                                            scroll().flex_1().child(
                                                view()
                                                    .gap_5()
                                                    .child(when(move || form_open.get(), form).otherwise(list))
                                        .child(when(
                                            move || !form_open.get() && !pw_form_open.get(),
                                            move || error_banner(error),
                                        ))
                                        .child(when(
                                            move || !form_open.get() && bio_available.get(),
                                            move || {
                                                when(
                                                    move || bio_enrolled.get(),
                                                    {
                                                        let bio_disable = Rc::clone(&bio_disable);
                                                        move || {
                                                            button(
                                                                "Disable biometric unlock",
                                                                false,
                                                                true,
                                                                Rc::clone(&bio_disable),
                                                            )
                                                        }
                                                    },
                                                )
                                                .otherwise({
                                                    let bio_enable = Rc::clone(&bio_enable);
                                                    move || {
                                                        button(
                                                            "Enable biometric unlock",
                                                            false,
                                                            true,
                                                            Rc::clone(&bio_enable),
                                                        )
                                                    }
                                                })
                                            },
                                        ))
                                        .child(when(move || !form_open.get(), {
                                            let af_toggle = Rc::clone(&af_toggle);
                                            move || {
                                                autofill_toggle_row(
                                                    af_enabled,
                                                    Rc::clone(&af_toggle),
                                                )
                                            }
                                        }))
                                        .child(when(move || !form_open.get(), {
                                            let browser_toggle = Rc::clone(&browser_toggle);
                                            move || {
                                                browser_toggle_row(
                                                    browser_enabled,
                                                    Rc::clone(&browser_toggle),
                                                )
                                            }
                                        }))
                                        .child(when(move || !form_open.get(), {
                                            let snapshot = state.snapshot;
                                            let sync_server = state.sync_server;
                                            let sync_enable = Rc::clone(&sync_enable);
                                            let sync_disable = Rc::clone(&sync_disable);
                                            let sync_now = Rc::clone(&sync_now);
                                            let sync_rotate = Rc::clone(&sync_rotate);
                                            let sync_copy = Rc::clone(&sync_copy);
                                            let touch = Rc::clone(&touch);
                                            move || {
                                                sync_section(
                                                    snapshot,
                                                    sync_server,
                                                    sync_url,
                                                    sync_pairing,
                                                    SyncControls {
                                                        enable: Rc::clone(&sync_enable),
                                                        disable: Rc::clone(&sync_disable),
                                                        now: Rc::clone(&sync_now),
                                                        rotate: Rc::clone(&sync_rotate),
                                                        copy: Rc::clone(&sync_copy),
                                                    },
                                                    Rc::clone(&touch),
                                                )
                                            }
                                        }))
                                        .child(when(move || !form_open.get(), {
                                            let pw_open = Rc::clone(&pw_open);
                                            let pw_cancel = Rc::clone(&pw_cancel);
                                            let pw_submit = Rc::clone(&pw_submit);
                                            let touch = Rc::clone(&touch);
                                            move || {
                                                password_section(
                                                    pw_form_open,
                                                    pw_current,
                                                    pw_new,
                                                    pw_confirm,
                                                    error,
                                                    PasswordControls {
                                                        open: Rc::clone(&pw_open),
                                                        cancel: Rc::clone(&pw_cancel),
                                                        submit: Rc::clone(&pw_submit),
                                                    },
                                                    Rc::clone(&touch),
                                                )
                                            }
                                        }))
                                                    .child(when(move || !form_open.get(), {
                                                        let controls = backup_controls.clone();
                                                        let touch = Rc::clone(&touch);
                                                        move || {
                                                            backup_section(
                                                                bk_stage,
                                                                bk_password,
                                                                bk_result,
                                                                error,
                                                                controls.clone(),
                                                                Rc::clone(&touch),
                                                            )
                                                        }
                                                    })),
                                            ),
                                        )
                                }
                            };
                            when(move || state_unlock.snapshot.get().is_locked, unlock_screen)
                                .otherwise(vault_screen)
                        }
                    })
                    .otherwise({
                        let create = Rc::clone(&create);
                        let touch = Rc::clone(&touch);
                        let sync_pair = Rc::clone(&sync_pair);
                        let sync_fill_paste = Rc::clone(&sync_fill_paste);
                        let sync_scan = Rc::clone(&sync_scan);
                        let restore_state = Rc::clone(&state);
                        move || {
                            // The restore section can exceed a phone viewport:
                            // scroll, like the vault list screen.
                            scroll().flex_1().child(
                                view()
                                    .gap_6()
                                    .py_6()
                                .child(
                                    view()
                                        .items_center()
                                        .gap_3()
                                        .child(brand_badge(64.0))
                                        .child(
                                            text("Create your vault")
                                                .text_size(px(26.0))
                                                .font_weight(FontWeight::BOLD),
                                        )
                                        .child(
                                            text(
                                                "Set a master password. It never leaves this device.",
                                            )
                                            .text_size(px(14.0))
                                            .text_color(move || theme().muted_foreground),
                                        ),
                                )
                                .child(
                                    view()
                                        .gap_3()
                                        .child(field(
                                            "create-password",
                                            "Master password",
                                            password,
                                            true,
                                            Rc::clone(&create),
                                            Rc::clone(&touch),
                                        ))
                                        .child(field(
                                            "create-confirm",
                                            "Confirm password",
                                            confirm,
                                            true,
                                            Rc::clone(&create),
                                            Rc::clone(&touch),
                                        )),
                                )
                                .child(error_banner(error))
                                .child(button("Create vault", true, true, Rc::clone(&create)))
                                // P12 restore: pair with another device's vault.
                                // The fetch runs while locked (ciphertext only);
                                // once restored, the unlock screen takes over.
                                .child(
                                    text("Or restore from another device")
                                        .text_size(px(14.0))
                                        .text_color(move || theme().muted_foreground),
                                )
                                .child(field(
                                    "restore-paste",
                                    "Paste the pairing string (3 lines)",
                                    sync_paste,
                                    false,
                                    Rc::clone(&sync_fill_paste),
                                    Rc::clone(&touch),
                                ))
                                .child(button(
                                    "Fill from pairing string",
                                    false,
                                    true,
                                    Rc::clone(&sync_fill_paste),
                                ))
                                .child(when(
                                    || os() == Os::Android,
                                    {
                                        let scan = Rc::clone(&sync_scan);
                                        move || {
                                            button("Scan QR code", false, true, Rc::clone(&scan))
                                        }
                                    },
                                ))
                                .child(field(
                                    "restore-url",
                                    "Server URL",
                                    sync_url,
                                    false,
                                    Rc::clone(&sync_pair),
                                    Rc::clone(&touch),
                                ))
                                .child(field(
                                    "restore-vid",
                                    "Vault ID",
                                    sync_vid,
                                    false,
                                    Rc::clone(&sync_pair),
                                    Rc::clone(&touch),
                                ))
                                .child(field(
                                    "restore-tok",
                                    "Sync token",
                                    sync_tok,
                                    false,
                                    Rc::clone(&sync_pair),
                                    Rc::clone(&touch),
                                ))
                                .child(button(
                                    "Restore vault",
                                    false,
                                    true,
                                    Rc::clone(&sync_pair),
                                ))
                                .child(when(
                                    {
                                        let restore_snapshot = restore_state.snapshot;
                                        move || restore_snapshot.get().sync.configured
                                    },
                                    {
                                        let snapshot = restore_state.snapshot;
                                        move || {
                                            text(move || sync_status_text(&snapshot.get().sync))
                                                .text_size(px(14.0))
                                                .text_color(move || theme().muted_foreground)
                                        }
                                    },
                                ))
                            )
                        }
                    }),
                ),
            ),
        )
    };
    // NSH 0.9 window model v2: the desktop host never shows itself, so the
    // app declares its window. Off the desktops the plain root renders in
    // the one surface (Android's embedded NshView).
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    return nsh_core::element::desktop::window()
        .id("main")
        .content(body);
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    body()
}

/// Caller-injected time for the core's auto-lock state machine: unix seconds
/// on the engine's clock (the manual one under `nsh test`). The core reads no
/// clock of its own for security decisions.
fn now_secs() -> u64 {
    (nsh_core::time::unix_ms() / 1000.0) as u64
}

/// Parse the pairing string shared by the paste box and the Android scanner
/// result: three whitespace-separated tokens (URL, vault ID, token). The
/// copied material is three lines, but a single-line input turns pasted
/// newlines into spaces — both shapes parse. Formatting only; the core's
/// `pair_sync` still validates the material and the empty-vault gate.
fn parse_pairing(raw: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 3 {
        return None;
    }
    Some((
        parts[0].to_owned(),
        parts[1].to_owned(),
        parts[2].to_owned(),
    ))
}

/// The pairing QR as SVG markup (docs/qr-pairing.md). Fixed black-on-white
/// for scannability regardless of theme; an empty string renders nothing.
fn pairing_qr_svg(pairing: &str) -> String {
    use qrcode::render::svg;
    if pairing.is_empty() {
        return String::new();
    }
    match qrcode::QrCode::new(pairing.as_bytes()) {
        Ok(code) => code
            .render::<svg::Color>()
            .min_dimensions(260, 260)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#FFFFFF"))
            .build(),
        Err(_) => String::new(),
    }
}

/// Allow / deny / revoke controls for the parked browser request.
type BrowserControls = (Rc<dyn Fn()>, Rc<dyn Fn()>, Rc<dyn Fn()>);

/// The render-ready projection of a parked browser request. Never carries a
/// password: the fill card shows only what the list already shows.
#[derive(Clone, PartialEq)]
struct BrowserRequest {
    /// "fill" (get) or "save".
    kind: &'static str,
    title: String,
    username: String,
    origin: String,
}

#[cfg(windows)]
fn browser_request_view(
    core: &Core,
    request: &pandex_native_protocol::Request,
) -> Option<BrowserRequest> {
    use pandex_native_protocol::Request;
    match request {
        Request::Get { id } => core
            .entries()
            .into_iter()
            .find(|entry| &entry.id == id)
            .map(|entry| BrowserRequest {
                kind: "fill",
                title: entry.title,
                username: entry.username,
                origin: String::new(),
            }),
        Request::Save { origin, fields } => Some(BrowserRequest {
            kind: "save",
            title: String::new(),
            username: fields.first().cloned().unwrap_or_default(),
            origin: origin.clone(),
        }),
        _ => None,
    }
}

/// The get/save confirmation card. Only the Windows app parks requests, so
/// other platforms render nothing (the signals never leave `None`).
#[cfg(windows)]
fn browser_approval_card(
    request: Signal<Option<BrowserRequest>>,
    allow: Rc<dyn Fn()>,
    deny: Rc<dyn Fn()>,
) -> impl IntoElement {
    when(
        move || request.get().is_some(),
        move || {
            view()
                .gap_3()
                .bg(move || theme().card)
                .rounded(px(14.0))
                .border(px(1.0))
                .border_color(move || theme().primary)
                .px_4()
                .py_3()
                .child(
                    text("Browser request")
                        .text_size(px(16.0))
                        .font_weight(FontWeight::BOLD),
                )
                .child(
                    text(move || match request.get() {
                        Some(r) if r.kind == "save" => {
                            format!("Save login for {} ({})?", r.origin, r.username)
                        }
                        Some(r) => {
                            format!("Fill \"{}\" ({}) in the browser?", r.title, r.username)
                        }
                        None => String::new(),
                    })
                    .text_size(px(14.0))
                    .text_color(move || theme().muted_foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .gap_2()
                        .child(button("Allow", true, false, Rc::clone(&allow)))
                        .child(button("Deny", false, false, Rc::clone(&deny))),
                )
        },
    )
}

#[cfg(not(windows))]
fn browser_approval_card(
    _request: Signal<Option<BrowserRequest>>,
    _allow: Rc<dyn Fn()>,
    _deny: Rc<dyn Fn()>,
) -> impl IntoElement {
    view()
}

/// The revocable autofill-authorization gate (P10). Android-only: Windows
/// has no autofill service, so the row renders nothing there.
#[cfg(not(windows))]
fn autofill_toggle_row(enabled: Signal<bool>, toggle: Rc<dyn Fn()>) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_center()
        .px_5()
        .py_3()
        .rounded(px(12.0))
        .bg(move || theme().secondary)
        .active(|s| s.opacity(0.6))
        .on_press(move || toggle())
        .child(
            text(move || {
                if enabled.get() {
                    "Autofill: On"
                } else {
                    "Autofill: Off"
                }
            })
            .text_size(px(16.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || theme().secondary_foreground),
        )
}

#[cfg(windows)]
fn autofill_toggle_row(_enabled: Signal<bool>, _toggle: Rc<dyn Fn()>) -> impl IntoElement {
    view()
}

/// The revocable browser-access gate (P11, aligned with the P10 autofill
/// toggle). Windows-only; other platforms render nothing.
#[cfg(windows)]
fn browser_toggle_row(enabled: Signal<bool>, toggle: Rc<dyn Fn()>) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_center()
        .px_5()
        .py_3()
        .rounded(px(12.0))
        .bg(move || theme().secondary)
        .active(|s| s.opacity(0.6))
        .on_press(move || toggle())
        .child(
            text(move || {
                if enabled.get() {
                    "Browser filling: On"
                } else {
                    "Browser filling: Off"
                }
            })
            .text_size(px(16.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || theme().secondary_foreground),
        )
}

#[cfg(not(windows))]
fn browser_toggle_row(_enabled: Signal<bool>, _toggle: Rc<dyn Fn()>) -> impl IntoElement {
    view()
}

/// The P12 sync status line (the shell renders; the core decides).
fn sync_status_text(s: &SyncSnapshot) -> String {
    if !s.configured {
        return "Sync: Off".to_owned();
    }
    let mut line = match s.state {
        SyncState::Idle => "Sync: Idle".to_owned(),
        SyncState::Syncing => match s.phase {
            Some(SyncPhase::Pull) => "Sync: Pulling…".to_owned(),
            Some(SyncPhase::Push) => "Sync: Pushing…".to_owned(),
            Some(SyncPhase::Rotate) => "Sync: Rotating token…".to_owned(),
            None => "Sync: Syncing…".to_owned(),
        },
        SyncState::Error => format!("Sync: Error — {}", sync_error_text(s.last_error)),
    };
    if s.pending {
        line.push_str(" · changes pending");
    }
    if s.conflicts > 0 {
        line.push_str(&format!(" · {} conflict(s) auto-resolved", s.conflicts));
    }
    line
}

fn sync_error_text(kind: Option<SyncErrorKind>) -> &'static str {
    match kind {
        Some(SyncErrorKind::Network) => "network (offline?)",
        Some(SyncErrorKind::Auth) => "token rejected; re-pair or rotate",
        Some(SyncErrorKind::Server) => "server error",
        Some(SyncErrorKind::Rollback) => "rollback rejected",
        Some(SyncErrorKind::RemoteInvalid) => "remote vault rejected",
        Some(SyncErrorKind::Conflict) => "conflict retries exhausted",
        Some(SyncErrorKind::NotFound) => "no vault on the server",
        Some(SyncErrorKind::Storage) => "local storage error",
        None => "unknown",
    }
}

/// The sync management actions, grouped to keep the render helper's
/// signature small (the BrowserControls pattern).
struct SyncControls {
    enable: Rc<dyn Fn()>,
    disable: Rc<dyn Fn()>,
    now: Rc<dyn Fn()>,
    rotate: Rc<dyn Fn()>,
    copy: Rc<dyn Fn()>,
}

/// The sync settings block: status line, plain-HTTP warning, enable form or
/// management buttons, and the pairing display with copy.
fn sync_section(
    snapshot: Signal<Snapshot>,
    server: Signal<String>,
    url: Signal<String>,
    pairing: Signal<String>,
    controls: SyncControls,
    touch: Rc<dyn Fn()>,
) -> impl IntoElement {
    view()
        .gap_3()
        .child(
            text(move || sync_status_text(&snapshot.get().sync))
                .text_size(px(16.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().secondary_foreground),
        )
        .child(when(
            move || snapshot.get().sync.configured && server.get().starts_with("http://"),
            move || {
                text("Transport not encrypted (LAN only) — content stays end-to-end encrypted.")
                    .text_size(px(13.0))
                    .text_color(move || theme().destructive)
            },
        ))
        .child(
            when(move || !snapshot.get().sync.configured, {
                let enable = Rc::clone(&controls.enable);
                let touch = Rc::clone(&touch);
                move || {
                    view()
                        .gap_3()
                        .child(field(
                            "sync-url",
                            "Server URL (https://…)",
                            url,
                            false,
                            Rc::clone(&enable),
                            Rc::clone(&touch),
                        ))
                        .child(button("Enable sync", true, true, Rc::clone(&enable)))
                }
            })
            .otherwise({
                let disable = Rc::clone(&controls.disable);
                let sync_now = Rc::clone(&controls.now);
                let rotate = Rc::clone(&controls.rotate);
                let copy = Rc::clone(&controls.copy);
                move || {
                    view()
                        .gap_3()
                        .child(when(move || !pairing.get().is_empty(), {
                            let copy = Rc::clone(&copy);
                            move || {
                                view()
                                    .gap_2()
                                    .child(
                                        text(move || pairing.get())
                                            .text_size(px(13.0))
                                            .text_color(move || theme().muted_foreground),
                                    )
                                    .child(button("Copy pairing", false, true, Rc::clone(&copy)))
                                    .child(
                                        view().items_center().child(
                                            svg(move || {
                                                ImageSrc::svg_markup(&pairing_qr_svg(
                                                    &pairing.get(),
                                                ))
                                            })
                                            .test_id("sync-pairing-qr")
                                            .size(px(260.0)),
                                        ),
                                    )
                            }
                        }))
                        .child(
                            view()
                                .flex_row()
                                .gap_2()
                                .child(button("Sync now", false, false, Rc::clone(&sync_now)))
                                .child(button("Rotate token", false, false, Rc::clone(&rotate)))
                                .child(button("Disable sync", false, false, Rc::clone(&disable))),
                        )
                }
            }),
        )
}

/// The master-password change actions (the SyncControls pattern).
struct PasswordControls {
    open: Rc<dyn Fn()>,
    cancel: Rc<dyn Fn()>,
    submit: Rc<dyn Fn()>,
}

/// The master-password change block: a toggle button opening a
/// current/new/confirm form. The core re-wraps the same VEK, so biometric
/// unlock stays valid and synced devices adopt the new wrap on merge.
fn password_section(
    form_open: Signal<bool>,
    current: Signal<String>,
    new_password: Signal<String>,
    confirm: Signal<String>,
    error: Signal<String>,
    controls: PasswordControls,
    touch: Rc<dyn Fn()>,
) -> impl IntoElement {
    when(move || form_open.get(), {
        let submit = Rc::clone(&controls.submit);
        let cancel = Rc::clone(&controls.cancel);
        let touch = Rc::clone(&touch);
        move || {
            view()
                .gap_3()
                .child(
                    text("Change master password")
                        .text_size(px(16.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().secondary_foreground),
                )
                .child(field(
                    "pw-current",
                    "Current password",
                    current,
                    true,
                    Rc::clone(&submit),
                    Rc::clone(&touch),
                ))
                .child(field(
                    "pw-new",
                    "New password",
                    new_password,
                    true,
                    Rc::clone(&submit),
                    Rc::clone(&touch),
                ))
                .child(field(
                    "pw-confirm",
                    "Confirm new password",
                    confirm,
                    true,
                    Rc::clone(&submit),
                    Rc::clone(&touch),
                ))
                .child(error_banner(error))
                .child(button("Change password", true, true, Rc::clone(&submit)))
                .child(view().items_center().child(button(
                    "Cancel",
                    false,
                    false,
                    Rc::clone(&cancel),
                )))
        }
    })
    .otherwise({
        let open = Rc::clone(&controls.open);
        move || {
            view().child(button(
                "Change master password",
                false,
                true,
                Rc::clone(&open),
            ))
        }
    })
}

/// The backup flow actions (the SyncControls pattern).
#[derive(Clone)]
struct BackupControls {
    export_encrypted: Rc<dyn Fn()>,
    open_plain: Rc<dyn Fn()>,
    pick_csv: Rc<dyn Fn()>,
    pick_json: Rc<dyn Fn()>,
    plain_confirm: Rc<dyn Fn()>,
    cancel: Rc<dyn Fn()>,
    import: Rc<dyn Fn()>,
    password_submit: Rc<dyn Fn()>,
    merge: Rc<dyn Fn()>,
    replace_open: Rc<dyn Fn()>,
    replace_confirm: Rc<dyn Fn()>,
}

/// The backup & restore block: three entry actions on the list screen and
/// the flow cards they open (plaintext format choice, risk warning, backup
/// password, replace/merge choice, destructive replace confirmation). The
/// core decides every security-relevant step; the shell only renders.
fn backup_section(
    stage: Signal<String>,
    password: Signal<String>,
    result: Signal<String>,
    error: Signal<String>,
    controls: BackupControls,
    touch: Rc<dyn Fn()>,
) -> impl IntoElement {
    view()
        .gap_3()
        .child(
            text("Backup & restore")
                .text_size(px(16.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().secondary_foreground),
        )
        .child(when(move || stage.get().is_empty(), {
            let controls = controls.clone();
            move || {
                view()
                    .gap_3()
                    .child(when(
                        move || !result.get().is_empty(),
                        move || {
                            text(move || result.get())
                                .text_size(px(14.0))
                                .text_color(move || theme().muted_foreground)
                        },
                    ))
                    .child(button(
                        "Export encrypted backup",
                        false,
                        true,
                        Rc::clone(&controls.export_encrypted),
                    ))
                    .child(button(
                        "Export plaintext…",
                        false,
                        true,
                        Rc::clone(&controls.open_plain),
                    ))
                    .child(button(
                        "Import backup",
                        false,
                        true,
                        Rc::clone(&controls.import),
                    ))
            }
        }))
        .child(when(move || stage.get() == "plain-format", {
            let controls = controls.clone();
            move || {
                view()
                    .gap_3()
                    .child(
                        text("Choose the plaintext format")
                            .text_size(px(14.0))
                            .text_color(move || theme().muted_foreground),
                    )
                    .child(
                        view()
                            .flex_row()
                            .gap_2()
                            .child(button("CSV", false, false, Rc::clone(&controls.pick_csv)))
                            .child(button("JSON", false, false, Rc::clone(&controls.pick_json))),
                    )
                    .child(view().items_center().child(button(
                        "Cancel",
                        false,
                        false,
                        Rc::clone(&controls.cancel),
                    )))
            }
        }))
        .child(when(move || stage.get() == "plain-risk", {
            let controls = controls.clone();
            move || {
                view()
                    .gap_3()
                    .bg(move || theme().card)
                    .rounded(px(14.0))
                    .border(px(1.0))
                    .border_color(move || theme().destructive)
                    .px_4()
                    .py_3()
                    .child(
                        text("Plaintext export is risky")
                            .text_size(px(16.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(move || theme().destructive),
                    )
                    .child(
                        text(
                            "Anyone who gets this file can read every password in it. \
                             Delete the file after importing it into the other manager.",
                        )
                        .text_size(px(14.0))
                        .text_color(move || theme().muted_foreground),
                    )
                    .child(error_banner(error))
                    .child(button(
                        "Export plaintext",
                        true,
                        true,
                        Rc::clone(&controls.plain_confirm),
                    ))
                    .child(view().items_center().child(button(
                        "Cancel",
                        false,
                        false,
                        Rc::clone(&controls.cancel),
                    )))
            }
        }))
        .child(when(move || stage.get() == "import-password", {
            let controls = controls.clone();
            let touch = Rc::clone(&touch);
            move || {
                view()
                    .gap_3()
                    .child(
                        text("Enter the master password of the backup")
                            .text_size(px(14.0))
                            .text_color(move || theme().muted_foreground),
                    )
                    .child(field(
                        "backup-password",
                        "Backup's master password",
                        password,
                        true,
                        Rc::clone(&controls.password_submit),
                        Rc::clone(&touch),
                    ))
                    .child(error_banner(error))
                    .child(button(
                        "Continue",
                        true,
                        true,
                        Rc::clone(&controls.password_submit),
                    ))
                    .child(view().items_center().child(button(
                        "Cancel",
                        false,
                        false,
                        Rc::clone(&controls.cancel),
                    )))
            }
        }))
        .child(when(move || stage.get() == "import-choose", {
            let controls = controls.clone();
            move || {
                view()
                    .gap_3()
                    .child(
                        text(
                            "Merge keeps this vault and adds the backup's entries \
                             (the newest change wins). Replace overwrites this vault \
                             with the backup.",
                        )
                        .text_size(px(14.0))
                        .text_color(move || theme().muted_foreground),
                    )
                    .child(error_banner(error))
                    .child(button(
                        "Merge into this vault",
                        true,
                        true,
                        Rc::clone(&controls.merge),
                    ))
                    .child(button(
                        "Replace this vault",
                        false,
                        true,
                        Rc::clone(&controls.replace_open),
                    ))
                    .child(view().items_center().child(button(
                        "Cancel",
                        false,
                        false,
                        Rc::clone(&controls.cancel),
                    )))
            }
        }))
        .child(when(move || stage.get() == "import-replace", {
            let controls = controls.clone();
            move || {
                view()
                    .gap_3()
                    .bg(move || theme().card)
                    .rounded(px(14.0))
                    .border(px(1.0))
                    .border_color(move || theme().destructive)
                    .px_4()
                    .py_3()
                    .child(
                        text("Replace this vault?")
                            .text_size(px(16.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(move || theme().destructive),
                    )
                    .child(
                        text(
                            "This deletes the current vault on this device and clears \
                             its sync pairing. Unlock afterwards with the backup's \
                             master password.",
                        )
                        .text_size(px(14.0))
                        .text_color(move || theme().muted_foreground),
                    )
                    .child(error_banner(error))
                    .child(button(
                        "Replace vault",
                        true,
                        true,
                        Rc::clone(&controls.replace_confirm),
                    ))
                    .child(view().items_center().child(button(
                        "Cancel",
                        false,
                        false,
                        Rc::clone(&controls.cancel),
                    )))
            }
        }))
}

/// Write the export bytes to the user-chosen destination. Android has no
/// save dialog (NSH 0.9.0): the bytes land in a private 0600 cache file and
/// the Kotlin host reads them at request time, writes them through SAF
/// (`pandex://host/export-file` → `export-result`); the temp file is zeroized
/// and removed on the result or on lock. Desktops write straight to the
/// picked path. `dialog_end` restores the default lock policy once the
/// dialog resolves (the caller began a bounded grace before it).
fn save_export(
    bytes: Zeroizing<Vec<u8>>,
    filename: String,
    extension: &'static str,
    result: Signal<String>,
    error: Signal<String>,
    pending: Signal<Option<(PathBuf, usize)>>,
    dialog_end: Rc<dyn Fn()>,
) {
    if os() == Os::Android {
        let mut old = pending.get();
        cleanup_export(&mut old);
        pending.set(None);
        // Headless tests have no app cache directory; the temp dir stands in.
        let dir = cache_dir().unwrap_or_else(std::env::temp_dir);
        if std::fs::create_dir_all(&dir).is_err() {
            error.set("Could not write the backup file.".to_owned());
            dialog_end();
            return;
        }
        let path = dir.join(format!(
            "pandex-export-{}.tmp",
            nsh_core::time::unix_ms() as u64
        ));
        if write_private(&path, &bytes).is_err() {
            error.set("Could not write the backup file.".to_owned());
            dialog_end();
            return;
        }
        pending.set(Some((path.clone(), bytes.len())));
        // The dialog grace ends when the host's export-result arrives.
        drop(open_url(format!(
            "pandex://host/export-file?path={}&name={}",
            path.display(),
            filename
        )));
    } else {
        spawn(async move {
            let dialog = SaveDialog::new()
                .file_name(filename)
                .filter(FileFilter::new("Pandex backup", [extension]))
                .button_label("Export");
            let picked = pick_save_path(dialog).await;
            dialog_end();
            match picked {
                Ok(Some(path)) => match std::fs::write(&path, &bytes) {
                    Ok(()) => {
                        error.set(String::new());
                        result.set("Backup saved.".to_owned());
                    }
                    Err(_) => error.set("Could not write the backup file.".to_owned()),
                },
                Ok(None) => {} // cancelled
                Err(_) => error.set("Could not open the save dialog.".to_owned()),
            }
        });
    }
}

/// Create the export temp file owner-only (0600) before any bytes land.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)
}

/// Zeroize and remove a pending export temp file (the host result arrived,
/// the core locked, or a new export supersedes it).
fn cleanup_export(pending: &mut Option<(PathBuf, usize)>) {
    if let Some((path, len)) = pending.take() {
        let _ = std::fs::write(&path, vec![0u8; len]);
        let _ = std::fs::remove_file(&path);
    }
}

/// Apply the Proton theme from `nsh.json` at runtime so every entry point —
/// the packaged Android/Windows runners, the headless test runner and the
/// hand-written desktop dev runner — renders the same palette, regardless of
/// how each builds its root. `nsh.json` is the single source of the theme.
fn apply_app_theme() {
    let theme = serde_json::from_str::<serde_json::Value>(include_str!("../nsh.json"))
        .ok()
        .and_then(|v| v.get("theme").map(|t| t.to_string()))
        .and_then(|json| nsh_base::Theme::from_json(&json).ok());
    if let Some(theme) = theme {
        set_tokens(theme);
    }
}

/// The Proton-style brand mark: a purple rounded square with a white "P".
fn brand_badge(size: f32) -> impl IntoElement {
    view()
        .size(px(size))
        .rounded(px(size * 0.28))
        .bg(move || theme().primary)
        .items_center()
        .justify_center()
        .child(
            text("P")
                .text_size(px(size * 0.5))
                .font_weight(FontWeight::BOLD)
                .text_color(move || theme().primary_foreground),
        )
}

/// A circular purple avatar showing the title's first letter (reactive).
fn letter_avatar(title: impl Fn() -> String + 'static) -> impl IntoElement {
    view()
        .size(px(40.0))
        .rounded_full()
        .bg(move || theme().primary)
        .items_center()
        .justify_center()
        .child(
            text(move || {
                title()
                    .chars()
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_else(|| "?".to_owned())
            })
            .text_size(px(18.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(move || theme().primary_foreground),
        )
}

/// A rounded, card-filled text input bound to a signal; `submit` fires on the
/// return key. Typing counts as user activity for the auto-lock idle timer.
fn field(
    tid: &'static str,
    placeholder: &'static str,
    value: Signal<String>,
    masked: impl IntoReactive<bool>,
    submit: Rc<dyn Fn()>,
    touch: Rc<dyn Fn()>,
) -> impl IntoElement {
    input()
        .test_id(tid)
        .w_full()
        .px_4()
        .py_3()
        .text_size(px(16.0))
        .bg(move || theme().card)
        .text_color(move || theme().foreground)
        .rounded(px(12.0))
        .border(px(1.0))
        .border_color(move || theme().input)
        .value(move || value.get())
        .on_change(move |text: &str| {
            value.set(text.to_owned());
            touch();
        })
        .placeholder(placeholder)
        .masked(masked)
        .auto_capitalize(AutoCapitalize::None)
        .auto_correct(false)
        .auto_fill(AutoFill::Off)
        .return_key_type(ReturnKeyType::Go)
        .on_submit(move |_: &str| submit())
}

/// A pressable action button; `full` stretches it to the container width.
fn button(
    label: &'static str,
    primary: bool,
    full: bool,
    on_press: Rc<dyn Fn()>,
) -> impl IntoElement {
    let v = view()
        .flex_row()
        .items_center()
        .justify_center()
        .px_5()
        .py_3()
        .rounded(px(12.0))
        .bg(move || {
            if primary {
                theme().primary
            } else {
                theme().secondary
            }
        })
        .active(|s| s.opacity(0.6))
        .on_press(move || on_press())
        .child(
            text(label)
                .text_size(px(16.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || {
                    if primary {
                        theme().primary_foreground
                    } else {
                        theme().secondary_foreground
                    }
                }),
        );
    if full { v.w_full() } else { v }
}

/// The error line, shown only when an error is set.
fn error_banner(error: Signal<String>) -> impl IntoElement {
    when(
        move || !error.get().is_empty(),
        move || {
            text(move || error.get())
                .text_size(px(14.0))
                .text_color(move || theme().destructive)
        },
    )
}

/// Map a core error to a user-facing message (the thin shell renders, the core
/// decides).
fn error_message(e: Error) -> String {
    match e {
        Error::EmptyPassword => "Enter a master password.".to_owned(),
        Error::InvalidPassword => "Wrong password.".to_owned(),
        Error::VaultExists => "A vault already exists.".to_owned(),
        Error::Corrupt => "The vault file is damaged.".to_owned(),
        Error::Storage => "Could not read or write the vault file.".to_owned(),
        Error::NoVault => "No vault yet.".to_owned(),
        Error::Locked => "The vault is locked.".to_owned(),
        Error::NotFound => "Entry not found.".to_owned(),
        Error::Crypto => "A cryptographic operation failed.".to_owned(),
        Error::InvalidPlatformKey => {
            "Biometric unlock failed. Use your master password.".to_owned()
        }
    }
}

/// The host's biometric failure report (P8): `canceled` is silent, the rest
/// fall back to the master password.
fn biometric_error_message(reason: &str) -> String {
    match reason {
        "invalidated" => {
            "Biometrics changed on this device. Unlock with your master password to re-enable."
                .to_owned()
        }
        _ => "Biometric unlock failed. Use your master password.".to_owned(),
    }
}

/// Parse a `pandex://app/<cmd>?k=v&...` message from the host. Values are
/// hex/flags only, so no percent-decoding is needed. Android URL channel
/// only; Windows uses the in-process biometric module.
#[cfg(not(windows))]
fn app_message(url: &str) -> Option<(String, Vec<(String, String)>)> {
    let rest = url.strip_prefix("pandex://app/")?;
    let (cmd, query) = rest.split_once('?').unwrap_or((rest, ""));
    let params = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((k.to_owned(), v.to_owned()))
        })
        .collect();
    Some((cmd.to_owned(), params))
}

#[cfg(not(windows))]
fn param(params: &[(String, String)], key: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
}

#[cfg(not(windows))]
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(not(windows))]
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{cleanup_export, pairing_qr_svg, parse_pairing, write_private};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pandex-backup-{tag}-{nanos}"))
    }

    #[test]
    fn export_temp_file_is_private_and_cleanup_removes_it() {
        let dir = temp_dir("cleanup");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("export.tmp");
        write_private(&path, b"secret bytes").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut pending = Some((path.clone(), b"secret bytes".len()));
        cleanup_export(&mut pending);
        assert!(pending.is_none());
        assert!(!path.exists(), "the export temp file must be removed");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cleanup_of_a_missing_temp_file_is_a_noop() {
        let dir = temp_dir("missing");
        let mut pending = Some((dir.join("gone.tmp"), 4));
        cleanup_export(&mut pending);
        assert!(pending.is_none());
    }

    #[test]
    fn pairing_parse_accepts_three_lines_and_trims() {
        let raw = " https://x.example \n vid32 \n tok64 \n";
        assert_eq!(
            parse_pairing(raw),
            Some((
                "https://x.example".to_owned(),
                "vid32".to_owned(),
                "tok64".to_owned()
            ))
        );
    }

    #[test]
    fn pairing_parse_rejects_wrong_shapes() {
        assert_eq!(parse_pairing(""), None);
        assert_eq!(parse_pairing("only-one-line"), None);
        assert_eq!(parse_pairing("a\nb"), None);
        assert_eq!(parse_pairing("a\nb\nc\nd"), None);
        assert_eq!(parse_pairing("a\n\nc"), None);
    }

    #[test]
    fn pairing_parse_accepts_space_separated_single_line_paste() {
        assert_eq!(
            parse_pairing("https://x.example vid32 tok64"),
            Some((
                "https://x.example".to_owned(),
                "vid32".to_owned(),
                "tok64".to_owned()
            ))
        );
    }

    #[test]
    fn pairing_qr_renders_svg_and_empty_input_renders_nothing() {
        let svg = pairing_qr_svg("https://x.example\nvid\ntok");
        assert!(svg.starts_with("<svg") || svg.contains("<svg"));
        assert!(svg.contains("path") || svg.contains("rect"));
        assert_eq!(pairing_qr_svg(""), "");
    }
}
