//! P8 Windows Hello: the in-process host half of the biometric path.
//!
//! On Android the host is a separate Kotlin layer reached over the
//! `pandex://host/...` URL channel. NSH's Windows backend has no URL
//! interception hook (`open_url` goes straight to `ShellExecuteW`), and host
//! and shell share one process here, so the shell calls this module directly.
//! The core still owns the VEK and every security decision: this module only
//! wraps a VEK copy under DPAPI after a successful Windows Hello verification
//! and hands it back (docs/threat-model.md, P8).
//!
//! Security posture: DPAPI (user scope) protects the wrap at rest against
//! other users and offline theft; the Hello prompt is an application-layer
//! gate, not a per-operation hardware binding — the same trade-off as the
//! Honor-compatible Android path. Unlike Android Keystore, DPAPI does not
//! invalidate on biometric re-enrollment; a removed Hello enrollment simply
//! reports unavailable.
//!
//! Reboot policy mirrors Android's BOOT_COUNT: the wrap records a boot id
//! (unix now minus `GetTickCount64`), and a mismatch hides biometrics until a
//! master-password unlock re-arms it. The tolerance absorbs tick drift; DPAPI
//! itself survives reboots, so this is a policy gate, not a hardware one.
//!
//! Hello verification and DPAPI run on background threads (the WinRT
//! `IAsyncOperation` blocks); results reach the shell through a channel it
//! polls, so the UI thread and the P7 auto-lock tick never stall.
//!
//! The wrap format, boot-id policy and file handling are pure logic, unit
//! tested on every platform; only the WinRT/DPAPI calls are Windows-gated.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

pub(crate) const VEK_LEN: usize = 32;
const WRAP_FILE: &str = "biometric-vek.wrap";
/// A boot id is `now - uptime`, so it drifts by a second or two around clock
/// adjustments; treat ids within this window as the same boot.
const BOOT_TOLERANCE_SECS: u64 = 5;

// --- wrap format and boot policy (pure, tested everywhere) -----------------

/// `boot_id(u64 LE) || blob_len(u32 LE) || DPAPI blob`.
fn encode_wrap(boot_id: u64, blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + blob.len());
    out.extend_from_slice(&boot_id.to_le_bytes());
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    out.extend_from_slice(blob);
    out
}

/// Strict decode: a truncated, empty or trailing-garbage wrap is rejected so
/// a damaged file falls back to the master password instead of feeding junk
/// to DPAPI.
fn decode_wrap(bytes: &[u8]) -> Option<(u64, Vec<u8>)> {
    if bytes.len() < 12 {
        return None;
    }
    let boot_id = u64::from_le_bytes(bytes[..8].try_into().ok()?);
    let len = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    if len == 0 || bytes.len() != 12 + len {
        return None;
    }
    Some((boot_id, bytes[12..].to_vec()))
}

fn boot_id(now_secs: u64, tick_ms: u64) -> u64 {
    now_secs.saturating_sub(tick_ms / 1000)
}

fn boot_locked(stored: u64, now_secs: u64, tick_ms: u64) -> bool {
    boot_id(now_secs, tick_ms).abs_diff(stored) > BOOT_TOLERANCE_SECS
}

/// The decrypted DPAPI payload must be exactly one VEK; anything else is a
/// damaged wrap, reported as a failed unlock (master password still works).
fn vek_from_plain(plain: &[u8]) -> Option<Zeroizing<[u8; VEK_LEN]>> {
    let arr: [u8; VEK_LEN] = plain.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

// --- wrap file (pure std, tested everywhere) -------------------------------

fn wrap_path(data_dir: &Path) -> PathBuf {
    data_dir.join(WRAP_FILE)
}

/// Atomic write (temporary file + rename), mirroring `FileStore::save`.
fn write_wrap(path: &Path, boot_id: u64, blob: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!("{WRAP_FILE}.tmp"));
    std::fs::write(&tmp, encode_wrap(boot_id, blob))?;
    std::fs::rename(&tmp, path)
}

fn read_wrap(path: &Path) -> Option<(u64, Vec<u8>)> {
    decode_wrap(&std::fs::read(path).ok()?)
}

fn remove_wrap(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// `(enrolled, boot_locked)` from the wrap alone; availability is the host's
/// Hello report, tracked separately.
fn wrap_status(path: &Path, now_secs: u64, tick_ms: u64) -> (bool, bool) {
    match read_wrap(path) {
        Some((stored, _)) => (true, boot_locked(stored, now_secs, tick_ms)),
        None => (false, false),
    }
}

// --- Windows machinery ------------------------------------------------------

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::{Arc, mpsc};
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
#[cfg(windows)]
use windows::Win32::Foundation::{HLOCAL, LocalFree};
#[cfg(windows)]
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
#[cfg(windows)]
use windows::Win32::System::SystemInformation::GetTickCount64;
#[cfg(windows)]
use windows::core::{HSTRING, PCWSTR};

/// What the shell polls, mirroring the Android host's `pandex://app/...`
/// replies. No `Debug`: `Unlocked` carries key material.
#[cfg(windows)]
pub(crate) enum Event {
    Status {
        available: bool,
        enrolled: bool,
        boot_locked: bool,
    },
    Enabled,
    Disabled,
    Unlocked(Zeroizing<[u8; VEK_LEN]>),
    /// Reason codes shared with `biometric_error_message`: `canceled` is
    /// silent, the rest fall back to the master password.
    Error(&'static str),
}

#[cfg(windows)]
pub(crate) struct Biometric {
    events: mpsc::Receiver<Event>,
    sender: mpsc::Sender<Event>,
    wrap_path: PathBuf,
    /// Last Hello availability report; enable/unlock re-check it, and
    /// disable/rearm reuse it (their status replies stay synchronous).
    available: Arc<AtomicBool>,
    /// One prompt at a time, like the Kotlin host's `promptRunning`.
    busy: Arc<AtomicBool>,
}

#[cfg(windows)]
impl Biometric {
    /// Starts the initial status probe (Hello availability + wrap state).
    pub(crate) fn start(data_dir: &Path) -> Self {
        let (sender, events) = mpsc::channel();
        let bio = Self {
            events,
            sender: sender.clone(),
            wrap_path: wrap_path(data_dir),
            available: Arc::new(AtomicBool::new(false)),
            busy: Arc::new(AtomicBool::new(false)),
        };
        let path = bio.wrap_path.clone();
        let available = Arc::clone(&bio.available);
        let spawned = std::thread::Builder::new()
            .name("pandex-biometric".into())
            .spawn(move || {
                let ok = hello_available();
                available.store(ok, Ordering::Relaxed);
                send_status(&sender, &path, &available);
            });
        if spawned.is_err() {
            bio.send(bio.status_event());
        }
        bio
    }

    pub(crate) fn poll(&self) -> Option<Event> {
        self.events.try_recv().ok()
    }

    /// Wraps the VEK after a Hello verification (the shell exports it from
    /// the unlocked core). Re-enrollment replaces any previous wrap.
    pub(crate) fn enable(&self, vek: Zeroizing<[u8; VEK_LEN]>) {
        if self.busy.swap(true, Ordering::Relaxed) {
            return;
        }
        let sender = self.sender.clone();
        let path = self.wrap_path.clone();
        let available = Arc::clone(&self.available);
        let busy = Arc::clone(&self.busy);
        let spawned = std::thread::Builder::new()
            .name("pandex-biometric".into())
            .spawn(move || {
                enable_flow(&sender, &path, &*vek, &available);
                busy.store(false, Ordering::Relaxed);
            });
        if spawned.is_err() {
            self.busy.store(false, Ordering::Relaxed);
            self.send(Event::Error("failed"));
        }
    }

    /// Verifies with Hello, then unwraps the VEK for the shell to inject into
    /// `Core::unlock_with_platform_key`.
    pub(crate) fn unlock(&self) {
        if self.busy.swap(true, Ordering::Relaxed) {
            return;
        }
        let sender = self.sender.clone();
        let path = self.wrap_path.clone();
        let available = Arc::clone(&self.available);
        let busy = Arc::clone(&self.busy);
        let spawned = std::thread::Builder::new()
            .name("pandex-biometric".into())
            .spawn(move || {
                unlock_flow(&sender, &path, &available);
                busy.store(false, Ordering::Relaxed);
            });
        if spawned.is_err() {
            self.busy.store(false, Ordering::Relaxed);
            self.send(Event::Error("failed"));
        }
    }

    /// Revocation needs no prompt: the wrap is gone for good (the master
    /// password re-enrolls). Fast file work stays on the calling thread.
    pub(crate) fn disable(&self) {
        remove_wrap(&self.wrap_path);
        self.send(Event::Disabled);
        self.send(self.status_event());
    }

    /// A master-password unlock clears the reboot lock (P8 policy).
    pub(crate) fn rearm(&self) {
        if let Some((_, blob)) = read_wrap(&self.wrap_path) {
            let _ = write_wrap(&self.wrap_path, boot_id(now_secs(), tick_ms()), &blob);
        }
        self.send(self.status_event());
    }

    fn send(&self, event: Event) {
        let _ = self.sender.send(event);
    }

    fn status_event(&self) -> Event {
        let (enrolled, boot_locked) = wrap_status(&self.wrap_path, now_secs(), tick_ms());
        Event::Status {
            available: self.available.load(Ordering::Relaxed),
            enrolled,
            boot_locked,
        }
    }
}

#[cfg(windows)]
fn send_status(sender: &mpsc::Sender<Event>, path: &Path, available: &AtomicBool) {
    let (enrolled, boot_locked) = wrap_status(path, now_secs(), tick_ms());
    let _ = sender.send(Event::Status {
        available: available.load(Ordering::Relaxed),
        enrolled,
        boot_locked,
    });
}

#[cfg(windows)]
fn enable_flow(sender: &mpsc::Sender<Event>, path: &Path, vek: &[u8], available: &AtomicBool) {
    if !hello_available() {
        available.store(false, Ordering::Relaxed);
        let _ = sender.send(Event::Error("unavailable"));
        return;
    }
    available.store(true, Ordering::Relaxed);
    if let Err(reason) = verify("Enable biometric unlock") {
        let _ = sender.send(Event::Error(reason));
        return;
    }
    let blob = match protect(vek) {
        Ok(blob) => blob,
        Err(_) => {
            let _ = sender.send(Event::Error("storage"));
            return;
        }
    };
    match write_wrap(path, boot_id(now_secs(), tick_ms()), &blob) {
        Ok(()) => {
            let _ = sender.send(Event::Enabled);
            send_status(sender, path, available);
        }
        Err(_) => {
            let _ = sender.send(Event::Error("storage"));
        }
    }
}

#[cfg(windows)]
fn unlock_flow(sender: &mpsc::Sender<Event>, path: &Path, available: &AtomicBool) {
    let Some((stored, blob)) = read_wrap(path) else {
        let _ = sender.send(Event::Error("unavailable"));
        return;
    };
    if boot_locked(stored, now_secs(), tick_ms()) {
        let _ = sender.send(Event::Error("bootlocked"));
        return;
    }
    if !hello_available() {
        available.store(false, Ordering::Relaxed);
        let _ = sender.send(Event::Error("unavailable"));
        return;
    }
    available.store(true, Ordering::Relaxed);
    if let Err(reason) = verify("Unlock Pandex") {
        let _ = sender.send(Event::Error(reason));
        return;
    }
    let plain = match unprotect(&blob) {
        Ok(plain) => plain,
        Err(_) => {
            let _ = sender.send(Event::Error("failed"));
            return;
        }
    };
    match vek_from_plain(&plain) {
        Some(vek) => {
            let _ = sender.send(Event::Unlocked(vek));
        }
        None => {
            let _ = sender.send(Event::Error("failed"));
        }
    }
}

#[cfg(windows)]
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(windows)]
fn tick_ms() -> u64 {
    // SAFETY: plain call, no arguments.
    unsafe { GetTickCount64() }
}

#[cfg(windows)]
fn hello_available() -> bool {
    UserConsentVerifier::CheckAvailabilityAsync()
        .ok()
        .and_then(|op| pollster::block_on(op).ok())
        .is_some_and(|a| a == UserConsentVerifierAvailability::Available)
}

/// The system Hello prompt. `Verified` is the application-layer gate; the
/// reason codes match the Android host's error vocabulary.
#[cfg(windows)]
fn verify(message: &str) -> Result<(), &'static str> {
    let op = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(message))
        .map_err(|_| "unavailable")?;
    let result = pollster::block_on(op).map_err(|_| "unavailable")?;
    match result {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => Err("canceled"),
        UserConsentVerificationResult::RetriesExhausted => Err("lockout"),
        UserConsentVerificationResult::DeviceNotPresent
        | UserConsentVerificationResult::NotConfiguredForUser
        | UserConsentVerificationResult::DisabledByPolicy
        | UserConsentVerificationResult::DeviceBusy => Err("unavailable"),
        _ => Err("failed"),
    }
}

/// DPAPI, user scope (the default): the wrap decrypts only under this Windows
/// account. `CRYPTPROTECT_UI_FORBIDDEN` keeps DPAPI from showing its own UI.
#[cfg(windows)]
fn protect(plain: &[u8]) -> windows::core::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input points at a live slice for the call's duration; on
    // success out holds a LocalAlloc'd blob of out.cbData bytes.
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )?;
        let blob = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        Ok(blob)
    }
}

#[cfg(windows)]
fn unprotect(blob: &[u8]) -> windows::core::Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as in protect; the output buffer holds the plaintext VEK, so
    // wipe it before freeing and keep the copy in Zeroizing.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )?;
        let plain =
            Zeroizing::new(std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec());
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(Some(HLOCAL(out.pbData as *mut _)));
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "pandex-biometric-{tag}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn wrap_roundtrip() {
        let blob = vec![0xABu8; 240];
        let bytes = encode_wrap(1_700_000_000, &blob);
        assert_eq!(bytes.len(), 12 + blob.len());
        let (boot, decoded) = decode_wrap(&bytes).unwrap();
        assert_eq!(boot, 1_700_000_000);
        assert_eq!(decoded, blob);
    }

    #[test]
    fn decode_rejects_malformed_wraps() {
        assert!(decode_wrap(&[]).is_none());
        assert!(decode_wrap(&[0u8; 11]).is_none());
        // Zero-length blob.
        assert!(decode_wrap(&encode_wrap(1, &[])).is_none());
        let good = encode_wrap(1, &[7u8; 8]);
        // Truncated blob.
        assert!(decode_wrap(&good[..good.len() - 1]).is_none());
        // Trailing garbage.
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(decode_wrap(&trailing).is_none());
        // Length header larger than the actual payload.
        let mut lying = encode_wrap(1, &[7u8; 8]);
        lying[8] = 0xFF;
        assert!(decode_wrap(&lying).is_none());
    }

    #[test]
    fn boot_id_saturates_when_clock_is_behind_uptime() {
        assert_eq!(boot_id(1_000, 500_000), 500);
        assert_eq!(boot_id(10, 60_000), 0);
    }

    #[test]
    fn boot_lock_uses_tolerance_both_ways() {
        // now=2000, uptime=1000s -> current boot id 1000.
        assert!(!boot_locked(1000, 2000, 1_000_000));
        assert!(!boot_locked(1005, 2000, 1_000_000));
        assert!(!boot_locked(995, 2000, 1_000_000));
        assert!(boot_locked(1006, 2000, 1_000_000));
        assert!(boot_locked(994, 2000, 1_000_000));
        // A reboot (uptime reset) moves the id far away.
        assert!(boot_locked(1000, 2000, 10_000));
    }

    #[test]
    fn vek_from_plain_requires_exact_length() {
        assert!(vek_from_plain(&[0u8; 31]).is_none());
        assert!(vek_from_plain(&[0u8; 33]).is_none());
        let vek = vek_from_plain(&[0x42u8; 32]).unwrap();
        assert_eq!(*vek, [0x42u8; 32]);
    }

    #[test]
    fn wrap_file_roundtrip_is_atomic_and_removable() {
        let dir = temp_dir("file");
        let path = wrap_path(&dir);
        assert!(read_wrap(&path).is_none());

        write_wrap(&path, 42, &[1, 2, 3]).unwrap();
        assert_eq!(read_wrap(&path), Some((42, vec![1, 2, 3])));
        // The temporary file was renamed away, leaving only the wrap.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // Re-enrollment replaces the wrap.
        write_wrap(&path, 43, &[9u8; 60]).unwrap();
        assert_eq!(read_wrap(&path), Some((43, vec![9u8; 60])));

        remove_wrap(&path);
        assert!(read_wrap(&path).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_wrap_file_reads_as_missing() {
        let dir = temp_dir("corrupt");
        let path = wrap_path(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, b"not a wrap").unwrap();
        assert!(read_wrap(&path).is_none());
        assert_eq!(wrap_status(&path, 2000, 1_000_000), (false, false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wrap_status_reports_enrollment_and_boot_lock() {
        let dir = temp_dir("status");
        let path = wrap_path(&dir);
        assert_eq!(wrap_status(&path, 2000, 1_000_000), (false, false));

        // Wrapped this boot: enrolled, not boot-locked.
        write_wrap(&path, boot_id(2000, 1_000_000), &[5u8; 60]).unwrap();
        assert_eq!(wrap_status(&path, 2000, 1_000_000), (true, false));

        // After a reboot (uptime reset) the same wrap is boot-locked.
        assert_eq!(wrap_status(&path, 2000, 10_000), (true, true));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
