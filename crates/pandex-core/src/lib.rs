//! Pandex core: domain model and all security logic (key derivation, encryption,
//! lock/unlock state machine, sensitive-memory zeroization, encrypted vault
//! persistence). The NSH app is a thin shell that renders snapshots and forwards
//! user events as commands.
//!
//! Public API is shaped to be FFI-describable: plain structs, owned data, no
//! lifetime leakage. Storage is injected by the caller ([`storage::VaultStore`]);
//! the core names no platform path and depends on no platform SDK.

#![forbid(unsafe_code)]

mod backup;
mod crypto;
mod format;
mod model;
pub mod storage;
mod sync;

pub use backup::{PlaintextFormat, backup_filename};
pub use model::{Entry, EntryDraft, EntrySummary, Tombstone, VaultContent};
pub use storage::{FileStore, MemoryStore, VaultStore};
pub use sync::{
    ConflictKind, ConflictNote, MergeResult, Side, SyncAction, SyncConfigView, SyncErrorKind,
    SyncFetchResult, SyncPairing, SyncPhase, SyncPushResult, SyncRotateResult, SyncSnapshot,
    SyncState, merge,
};

use zeroize::{Zeroize, Zeroizing};

use crypto::{NONCE_LEN, SALT_LEN, VEK_LEN};
use format::{TAG_LEN, VERSION, VaultImage};
use sync::SyncEngine;

/// Argon2id parameters, stored alongside the wrapped VEK so they can be tuned
/// later without breaking existing vaults.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Degree of parallelism.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// OWASP low-memory profile: friendly to mid-range Android cold starts.
    fn default() -> Self {
        Self {
            m_cost: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

/// The VEK wrapped under the password-derived KEK. This is the only key
/// material persisted; the master password and KEK are never stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WrappedVek {
    pub kdf: KdfParams,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// The auto-lock policy. All times are unix seconds injected by the caller
/// ([`Core::tick`], [`Core::record_activity`], [`Core::on_background`],
/// [`Core::on_foreground`]); the core reads no clock of its own for security
/// decisions, so the API stays FFI-describable and headless-testable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockPolicy {
    /// Lock after this many seconds without activity in the foreground.
    /// 0 disables the idle timeout.
    pub idle_timeout_secs: u64,
    /// Grace period after going to background before locking. 0 locks
    /// immediately on the background event itself.
    pub background_grace_secs: u64,
}

impl Default for LockPolicy {
    /// Five idle minutes; locking as soon as the app leaves the foreground
    /// (docs/threat-model.md, P7).
    fn default() -> Self {
        Self {
            idle_timeout_secs: 300,
            background_grace_secs: 0,
        }
    }
}

/// Everything a core command can fail with. Plain enum, FFI-describable.
#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    /// A password argument was empty.
    EmptyPassword,
    /// Wrong password, or an AEAD tag failure (tampering).
    InvalidPassword,
    /// An internal cryptographic operation failed (e.g. OS randomness).
    Crypto,
    /// The injected storage failed to read or write.
    Storage,
    /// The persisted image is structurally invalid (magic/version/lengths).
    Corrupt,
    /// [`Core::create_vault`] called when a vault already exists.
    VaultExists,
    /// An operation needs an existing vault but none is loaded.
    NoVault,
    /// An entry operation was attempted while locked.
    Locked,
    /// No entry matches the given id.
    NotFound,
    /// The platform-key argument is not a 32-byte VEK.
    InvalidPlatformKey,
}

/// The render-ready state of the core. `has_vault` drives the first-run
/// (create) versus unlock branch; nothing sensitive is exposed while locked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub has_vault: bool,
    pub is_locked: bool,
    pub summary: Option<String>,
    pub item_count: usize,
    /// The host reports a usable platform-key unlock path (device biometrics
    /// enrolled, a wrapped VEK stored, no reboot since the last master-password
    /// unlock). The core never probes hardware itself; the host injects this
    /// via [`Core::set_platform_unlock_available`].
    pub platform_unlock_available: bool,
    /// The sync projection (P12): configuration, progress, errors and the
    /// last merge's conflict count. The shell only renders it.
    pub sync: SyncSnapshot,
}

struct Unlocked {
    vek: Zeroizing<[u8; VEK_LEN]>,
    entries: Vec<Entry>,
    /// Deletion records (P12 sync): persisted with the entries so a merge
    /// never resurrects a deleted entry against an older edit.
    tombstones: Vec<Tombstone>,
}

pub struct Core {
    store: Box<dyn VaultStore>,
    /// The persisted (encrypted) image bytes, if a vault exists. Never holds
    /// decrypted content; the plaintext entries live only in `unlocked`.
    raw: Option<Vec<u8>>,
    unlocked: Option<Unlocked>,
    policy: LockPolicy,
    /// Caller-injected unix seconds of the last user activity. `None` until
    /// the first activity or tick after unlocking seeds it.
    last_activity: Option<u64>,
    /// Caller-injected unix seconds of the background event, while the app
    /// is in the background.
    backgrounded_at: Option<u64>,
    /// Host-reported platform-key unlock availability (P8); see
    /// [`Snapshot::platform_unlock_available`].
    platform_unlock_available: bool,
    /// The sync state machine (P12); see [`Core::sync_tick`].
    sync: SyncEngine,
}

impl Core {
    /// A locked core backed by `store`. Loads the persisted image if present
    /// (without decrypting it); a missing image means first run.
    pub fn new(store: Box<dyn VaultStore>) -> Result<Self, Error> {
        let raw = store.load().map_err(|_| Error::Storage)?;
        Ok(Self {
            store,
            raw,
            unlocked: None,
            policy: LockPolicy::default(),
            last_activity: None,
            backgrounded_at: None,
            platform_unlock_available: false,
            sync: SyncEngine::default(),
        })
    }

    /// A locked core whose encrypted image is injected directly instead of
    /// being read from `store` (P10): the autofill process receives the image
    /// through the main process ContentProvider — the authorization gate —
    /// and never reads the vault file on its own. `store` still backs later
    /// writes (the save flow). The image is structure-validated up front.
    pub fn from_image(store: Box<dyn VaultStore>, bytes: Vec<u8>) -> Result<Self, Error> {
        VaultImage::parse(&bytes)?;
        Ok(Self {
            store,
            raw: Some(bytes),
            unlocked: None,
            policy: LockPolicy::default(),
            last_activity: None,
            backgrounded_at: None,
            platform_unlock_available: false,
            sync: SyncEngine::default(),
        })
    }

    /// Replace the auto-lock policy; the next [`Core::tick`] enforces it.
    pub fn set_lock_policy(&mut self, policy: LockPolicy) {
        self.policy = policy;
    }

    /// The host's report of whether its platform-key unlock path is usable
    /// (P8). Surfaced in [`Snapshot::platform_unlock_available`]; the core
    /// makes no hardware probe of its own.
    pub fn set_platform_unlock_available(&mut self, available: bool) {
        self.platform_unlock_available = available;
    }

    /// Record user activity at caller-injected unix seconds, resetting the
    /// idle timeout.
    pub fn record_activity(&mut self, now: u64) {
        self.last_activity = Some(now);
    }

    /// Enforce the auto-lock policy at caller-injected unix seconds. Returns
    /// whether this call locked the core (the VEK and entries are zeroized
    /// exactly as in [`Core::lock`]). While locked it does nothing.
    pub fn tick(&mut self, now: u64) -> bool {
        if self.unlocked.is_none() {
            return false;
        }
        let last = *self.last_activity.get_or_insert(now);
        let expired = match self.backgrounded_at {
            Some(bg) => now.saturating_sub(bg) >= self.policy.background_grace_secs,
            None => {
                self.policy.idle_timeout_secs > 0
                    && now.saturating_sub(last) >= self.policy.idle_timeout_secs
            }
        };
        if expired {
            self.lock();
            true
        } else {
            false
        }
    }

    /// The app went to background (Android `onStop`, Windows session lock /
    /// minimize / display off). With the default zero grace this locks at
    /// once; a longer grace is enforced by [`Core::tick`] and re-checked on
    /// [`Core::on_foreground`], since timers may not run while suspended.
    pub fn on_background(&mut self, now: u64) {
        if self.unlocked.is_none() {
            return;
        }
        self.backgrounded_at = Some(now);
        self.tick(now);
    }

    /// The app returned to the foreground. Locks if the background grace
    /// expired meanwhile; otherwise the return counts as activity.
    pub fn on_foreground(&mut self, now: u64) {
        self.tick(now);
        if self.unlocked.is_some() {
            self.backgrounded_at = None;
            self.last_activity = Some(now);
        }
    }

    /// Whether a vault image is loaded (created or reopened).
    pub fn has_vault(&self) -> bool {
        self.raw.is_some()
    }

    /// First run: generate a random VEK, wrap it under a KEK derived from
    /// `password`, and persist an empty encrypted vault. Leaves the core
    /// unlocked (the VEK is already in hand). Fails if a vault exists.
    pub fn create_vault(&mut self, password: &str) -> Result<(), Error> {
        if password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        if self.raw.is_some() {
            return Err(Error::VaultExists);
        }

        let kdf = KdfParams::default();
        let mut salt = [0u8; SALT_LEN];
        crypto::random_bytes(&mut salt)?;
        let mut vek = Zeroizing::new([0u8; VEK_LEN]);
        crypto::random_bytes(vek.as_mut())?;
        let mut wrap_nonce = [0u8; NONCE_LEN];
        crypto::random_bytes(&mut wrap_nonce)?;

        let kek = crypto::derive_kek(password, &salt, &kdf)?;
        let ciphertext = crypto::wrap_vek(&kek, &vek, &wrap_nonce)?;
        let wrapped = WrappedVek {
            kdf,
            salt: salt.to_vec(),
            nonce: wrap_nonce.to_vec(),
            ciphertext,
        };

        let image = seal(&wrapped, &vek, &[], &[])?;
        let bytes = image.to_bytes();
        self.store.save(&bytes).map_err(|_| Error::Storage)?;
        self.raw = Some(bytes);
        self.enter_unlocked(Unlocked {
            vek,
            entries: Vec::new(),
            tombstones: Vec::new(),
        });
        Ok(())
    }

    /// Derive the KEK from `password`, unwrap the VEK, then decrypt and parse
    /// the content. A tag failure at either layer (wrong password or tampering)
    /// yields [`Error::InvalidPassword`].
    pub fn unlock(&mut self, password: &str) -> Result<(), Error> {
        if password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        self.refresh_image()?;
        let bytes = self.raw.as_ref().ok_or(Error::NoVault)?;
        let image = VaultImage::parse(bytes)?;
        let wrapped = &image.wrapped;

        let kek = crypto::derive_kek(password, &wrapped.salt, &wrapped.kdf)?;
        let vek = crypto::unwrap_vek(&kek, &wrapped.nonce, &wrapped.ciphertext)?;

        let plaintext = crypto::decrypt_content(
            &vek,
            &image.content_nonce,
            &image.content_ciphertext,
            &image.content_aad(),
        )?;
        let content = parse_content(image.version, &plaintext)?;

        self.enter_unlocked(Unlocked {
            vek,
            entries: content.entries,
            tombstones: content.tombstones,
        });
        Ok(())
    }

    /// Change the master password: verify `current` against the stored wrap
    /// (the AEAD tag gates it), then re-wrap the **same VEK** under a fresh
    /// KEK/salt/nonce and persist. The VEK never changes, so platform-key
    /// (biometric) wraps stay valid and synced devices keep decrypting; the
    /// new wrap propagates on the next sync push and other devices adopt it
    /// on merge. Requires unlocked; stays unlocked. Concurrent changes from
    /// two devices resolve by blob-version LWW (docs/p12-sync.md).
    pub fn change_master_password(
        &mut self,
        current: &str,
        new_password: &str,
    ) -> Result<(), Error> {
        if current.is_empty() || new_password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        let unlocked = self.unlocked.as_ref().ok_or(Error::Locked)?;
        let bytes = self.raw.as_ref().ok_or(Error::NoVault)?;
        let wrapped = VaultImage::parse(bytes)?.wrapped;

        let old_kek = crypto::derive_kek(current, &wrapped.salt, &wrapped.kdf)?;
        crypto::unwrap_vek(&old_kek, &wrapped.nonce, &wrapped.ciphertext)?;

        let kdf = KdfParams::default();
        let mut salt = [0u8; SALT_LEN];
        crypto::random_bytes(&mut salt)?;
        let mut wrap_nonce = [0u8; NONCE_LEN];
        crypto::random_bytes(&mut wrap_nonce)?;
        let new_kek = crypto::derive_kek(new_password, &salt, &kdf)?;
        let ciphertext = crypto::wrap_vek(&new_kek, &unlocked.vek, &wrap_nonce)?;
        let new_wrapped = WrappedVek {
            kdf,
            salt: salt.to_vec(),
            nonce: wrap_nonce.to_vec(),
            ciphertext,
        };

        let image = seal(
            &new_wrapped,
            &unlocked.vek,
            &unlocked.entries,
            &unlocked.tombstones,
        )?;
        let new_bytes = image.to_bytes();
        self.store.save(&new_bytes).map_err(|_| Error::Storage)?;
        self.raw = Some(new_bytes);
        Ok(())
    }

    /// Export the VEK so the host can wrap a copy under a platform hardware
    /// key (Android Keystore, P8). Same-process host only: the VEK must never
    /// cross a process boundary. Requires the core to be unlocked; the caller
    /// zeroizes the returned bytes once the platform wrap is made.
    pub fn export_vek(&self) -> Result<Vec<u8>, Error> {
        let unlocked = self.unlocked.as_ref().ok_or(Error::Locked)?;
        Ok(unlocked.vek.to_vec())
    }

    /// Unlock with a VEK the host unwrapped from its platform-key wrap after
    /// a successful biometric (P8). The content AEAD tag still gates the
    /// unlock: a wrong or tampered VEK yields [`Error::InvalidPassword`], a
    /// malformed argument [`Error::InvalidPlatformKey`]. The master password
    /// remains the recovery path; this is only a convenience unlock.
    pub fn unlock_with_platform_key(&mut self, vek: &[u8]) -> Result<(), Error> {
        self.refresh_image()?;
        let bytes = self.raw.as_ref().ok_or(Error::NoVault)?;
        if vek.len() != VEK_LEN {
            return Err(Error::InvalidPlatformKey);
        }
        let image = VaultImage::parse(bytes)?;

        let mut key = Zeroizing::new([0u8; VEK_LEN]);
        key.copy_from_slice(vek);
        let plaintext = crypto::decrypt_content(
            &key,
            &image.content_nonce,
            &image.content_ciphertext,
            &image.content_aad(),
        )?;
        let content = parse_content(image.version, &plaintext)?;

        self.enter_unlocked(Unlocked {
            vek: key,
            entries: content.entries,
            tombstones: content.tombstones,
        });
        Ok(())
    }

    /// Lock the core, zeroizing the VEK and every decrypted entry.
    pub fn lock(&mut self) {
        if let Some(mut unlocked) = self.unlocked.take() {
            unlocked.vek.zeroize();
            for entry in &mut unlocked.entries {
                entry.zeroize();
            }
            unlocked.entries.clear();
            unlocked.tombstones.clear();
        }
        self.last_activity = None;
        self.backgrounded_at = None;
        // A sync round cannot continue while locked; late results are ignored.
        self.sync.abort_round();
    }

    /// Enter the unlocked state with a fresh activity timeline: the first
    /// activity or tick seeds it, so a long-idle clock cannot lock a vault
    /// that was just unlocked.
    fn enter_unlocked(&mut self, unlocked: Unlocked) {
        self.unlocked = Some(unlocked);
        self.last_activity = None;
        self.backgrounded_at = None;
        // Sync soon after unlocking (P12 trigger).
        self.sync.next_sync_at = 0;
    }

    pub fn snapshot(&self) -> Snapshot {
        match &self.unlocked {
            None => Snapshot {
                has_vault: self.raw.is_some(),
                is_locked: true,
                summary: None,
                item_count: 0,
                platform_unlock_available: self.platform_unlock_available,
                sync: self.sync_snapshot(),
            },
            Some(unlocked) => Snapshot {
                has_vault: true,
                is_locked: false,
                summary: Some("Vault".to_owned()),
                item_count: unlocked.entries.len(),
                platform_unlock_available: self.platform_unlock_available,
                sync: self.sync_snapshot(),
            },
        }
    }

    /// The list projection: titles and usernames only, never passwords.
    pub fn entries(&self) -> Vec<EntrySummary> {
        match &self.unlocked {
            None => Vec::new(),
            Some(unlocked) => unlocked.entries.iter().map(Entry::summary).collect(),
        }
    }

    /// The domain-filtered list projection for the autofill/extension trust
    /// boundary (P9/P10), for **web domains**: summaries of entries with at
    /// least one URL whose host matches `domain` — case-insensitive exact host
    /// match, or the same registrable domain (eTLD+1) under the full Public
    /// Suffix List. An empty domain matches nothing; while locked the result
    /// is empty, exactly as [`Core::entries`]. Never carries passwords.
    pub fn entries_for_domain(&self, domain: &str) -> Vec<EntrySummary> {
        self.entries_matching(domain, host_matches)
    }

    /// Exact-host query for **native app package names** (P10). eTLD+1 merging
    /// is deliberately NOT applied: package names are not web domains, and
    /// merging them would let a lookalike package (`com.evil.bank.app`) share
    /// a registrable domain with the real one (`com.bank.app`) and phish its
    /// credentials. Only a case-insensitive exact host match counts.
    pub fn entries_for_host(&self, host: &str) -> Vec<EntrySummary> {
        self.entries_matching(host, |entry_host, query| {
            entry_host.eq_ignore_ascii_case(query)
        })
    }

    fn entries_matching(&self, query: &str, matcher: fn(&str, &str) -> bool) -> Vec<EntrySummary> {
        if query.is_empty() {
            return Vec::new();
        }
        let query = query.to_ascii_lowercase();
        match &self.unlocked {
            None => Vec::new(),
            Some(unlocked) => unlocked
                .entries
                .iter()
                .filter(|e| {
                    e.urls
                        .iter()
                        .filter_map(|u| url_host(u))
                        .any(|h| matcher(h, &query))
                })
                .map(Entry::summary)
                .collect(),
        }
    }

    /// On-demand disclosure of a single full entry (including its password).
    /// Requires the core to be unlocked; the list API never reveals this.
    pub fn entry(&self, id: &str) -> Result<Entry, Error> {
        let unlocked = self.unlocked.as_ref().ok_or(Error::Locked)?;
        unlocked
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    /// Add an entry from caller-supplied fields; the core generates the id and
    /// timestamps, then re-encrypts and atomically persists the vault. Returns
    /// the new id.
    pub fn add_entry(&mut self, draft: EntryDraft) -> Result<String, Error> {
        let id = random_id()?;
        let now = unix_secs();
        {
            let unlocked = self.unlocked.as_mut().ok_or(Error::Locked)?;
            unlocked.entries.push(Entry {
                id: id.clone(),
                title: draft.title,
                username: draft.username,
                password: draft.password,
                urls: draft.urls,
                notes: draft.notes,
                created_at: now,
                updated_at: now,
            });
        }
        self.persist()?;
        Ok(id)
    }

    /// Replace an existing entry's editable fields (id and `created_at` are
    /// preserved, `updated_at` refreshed), then re-encrypt and persist.
    pub fn update_entry(&mut self, entry: Entry) -> Result<(), Error> {
        {
            let unlocked = self.unlocked.as_mut().ok_or(Error::Locked)?;
            let existing = unlocked
                .entries
                .iter_mut()
                .find(|e| e.id == entry.id)
                .ok_or(Error::NotFound)?;
            existing.password.zeroize();
            existing.notes.zeroize();
            existing.title = entry.title;
            existing.username = entry.username;
            existing.password = entry.password;
            existing.urls = entry.urls;
            existing.notes = entry.notes;
            existing.updated_at = unix_secs();
        }
        self.persist()
    }

    /// Remove an entry by id (zeroizing it) and record a tombstone so a
    /// future sync merge never resurrects it against an older edit (P12),
    /// then re-encrypt and persist.
    pub fn delete_entry(&mut self, id: &str) -> Result<(), Error> {
        let now = unix_secs();
        {
            let unlocked = self.unlocked.as_mut().ok_or(Error::Locked)?;
            let pos = unlocked
                .entries
                .iter()
                .position(|e| e.id == id)
                .ok_or(Error::NotFound)?;
            let mut removed = unlocked.entries.remove(pos);
            removed.zeroize();
            match unlocked.tombstones.iter_mut().find(|t| t.id == id) {
                Some(t) => t.deleted_at = now,
                None => unlocked.tombstones.push(Tombstone {
                    id: id.to_owned(),
                    deleted_at: now,
                }),
            }
        }
        self.persist()
    }

    /// The wrapped VEK header (for inspection in tests).
    pub fn wrapped_vek(&self) -> Option<WrappedVek> {
        self.raw
            .as_ref()
            .and_then(|b| VaultImage::parse(b).ok())
            .map(|image| image.wrapped)
    }

    /// Re-read the encrypted image from the store while locked (P10): the
    /// autofill process may have persisted new entries straight to the vault
    /// file while this process was locked, so every unlock path starts from
    /// the latest ciphertext instead of the image cached at construction.
    /// Reads ciphertext only; a missing image keeps the cached one.
    fn refresh_image(&mut self) -> Result<(), Error> {
        if self.unlocked.is_some() {
            return Ok(());
        }
        if let Some(bytes) = self.store.load().map_err(|_| Error::Storage)? {
            self.raw = Some(bytes);
        }
        Ok(())
    }

    /// Re-encrypt the current entries and tombstones under the stored wrapped
    /// VEK and write the image atomically, always in the current format
    /// version (the first persist upgrades a legacy v1 image to v2). The
    /// wrapped VEK (and thus the KEK/password binding) is unchanged; only the
    /// content ciphertext and its nonce are refreshed.
    fn persist(&mut self) -> Result<(), Error> {
        let unlocked = self.unlocked.as_ref().ok_or(Error::Locked)?;
        let bytes = self.raw.as_ref().ok_or(Error::NoVault)?;
        let wrapped = VaultImage::parse(bytes)?.wrapped;
        let image = seal(
            &wrapped,
            &unlocked.vek,
            &unlocked.entries,
            &unlocked.tombstones,
        )?;
        let new_bytes = image.to_bytes();
        self.store.save(&new_bytes).map_err(|_| Error::Storage)?;
        self.raw = Some(new_bytes);
        Ok(())
    }

    #[cfg(test)]
    fn vek_bytes(&self) -> Option<[u8; VEK_LEN]> {
        self.unlocked.as_ref().map(|u| *u.vek)
    }

    #[cfg(test)]
    fn tombstones(&self) -> Vec<Tombstone> {
        self.unlocked
            .as_ref()
            .map(|u| u.tombstones.clone())
            .unwrap_or_default()
    }
}

/// Parse the decrypted content plaintext according to the image's format
/// version: v1 is the bare entry list (no tombstones), v2 carries both.
fn parse_content(version: u16, plaintext: &[u8]) -> Result<VaultContent, Error> {
    if version == format::VERSION_V1 {
        let entries: Vec<Entry> = serde_json::from_slice(plaintext).map_err(|_| Error::Corrupt)?;
        Ok(VaultContent {
            entries,
            tombstones: Vec::new(),
        })
    } else {
        serde_json::from_slice(plaintext).map_err(|_| Error::Corrupt)
    }
}

/// The serialized v2 content body: a borrowed view so persisting never clones
/// the sensitive plaintext entries.
#[derive(serde::Serialize)]
struct ContentBody<'a> {
    entries: &'a [Entry],
    tombstones: &'a [Tombstone],
}

/// Encrypt `entries` + `tombstones` under the VEK into a fresh v2 vault image
/// (new content nonce).
fn seal(
    wrapped: &WrappedVek,
    vek: &[u8; VEK_LEN],
    entries: &[Entry],
    tombstones: &[Tombstone],
) -> Result<VaultImage, Error> {
    let body = ContentBody {
        entries,
        tombstones,
    };
    let json = Zeroizing::new(serde_json::to_vec(&body).map_err(|_| Error::Crypto)?);
    let mut content_nonce = [0u8; NONCE_LEN];
    crypto::random_bytes(&mut content_nonce)?;
    let header = format::header_bytes(VERSION, wrapped, &content_nonce, json.len() + TAG_LEN);
    let ciphertext = crypto::encrypt_content(
        vek,
        &content_nonce,
        &json,
        &format::content_aad(VERSION, &header),
    )?;
    Ok(VaultImage {
        version: VERSION,
        wrapped: wrapped.clone(),
        content_nonce: content_nonce.to_vec(),
        content_ciphertext: ciphertext,
    })
}

/// Whether a stored login host serves the queried domain (P10): exact host
/// match, or both hosts share the same registrable domain (eTLD+1) under the
/// full Public Suffix List (`psl`), so `www.example.com` matches an entry for
/// `login.example.com` while `example.com.evil.net` never does. Hosts with no
/// registrable domain (IP literals, single labels, bare public suffixes) only
/// ever match exactly — merging must never widen to a whole public suffix.
fn host_matches(entry_host: &str, query: &str) -> bool {
    if entry_host.eq_ignore_ascii_case(query) {
        return true;
    }
    let entry_host = entry_host.to_ascii_lowercase();
    let query = query.to_ascii_lowercase();
    match (psl::domain_str(&entry_host), psl::domain_str(&query)) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// The host portion of a stored login URL: optional `scheme://`, then the
/// authority up to the first `/`, `?` or `#`, minus any userinfo and port.
/// Accepts bare hosts too. Deliberately minimal (no URL crate): eTLD+1
/// semantics live in [`host_matches`].
fn url_host(url: &str) -> Option<&str> {
    let rest = match url.find("://") {
        Some(pos) => &url[pos + 3..],
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    // Strip the port; IPv6 literals are not expected in login URLs.
    let host = host.split(':').next().unwrap_or_default();
    if host.is_empty() { None } else { Some(host) }
}

/// A random 128-bit hex identifier.
fn random_id() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    crypto::random_bytes(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Unix seconds for entry metadata timestamps (not a security decision; the
/// timeout state machine of P7 takes caller-injected time instead).
fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{
        Core, Entry, EntryDraft, EntrySummary, Error, KdfParams, Snapshot, SyncSnapshot, SyncState,
    };
    use crate::crypto;
    use crate::storage::{FileStore, MemoryStore};
    use zeroize::{Zeroize, Zeroizing};

    const TEST_PASSWORD: &str = "correct horse";

    fn memory_core() -> Core {
        Core::new(Box::new(MemoryStore::new())).unwrap()
    }

    fn unlocked_core() -> Core {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        core
    }

    fn draft(title: &str, username: &str, password: &str) -> EntryDraft {
        EntryDraft {
            title: title.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            urls: vec![format!("https://{title}.example.com")],
            notes: String::new(),
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let mut dir = std::env::temp_dir();
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        dir.push(format!("pandex-core-{tag}-{hex}"));
        dir
    }

    #[test]
    fn starts_locked_without_vault() {
        let core = memory_core();
        assert!(!core.has_vault());
        assert_eq!(
            core.snapshot(),
            Snapshot {
                has_vault: false,
                is_locked: true,
                summary: None,
                item_count: 0,
                platform_unlock_available: false,
                sync: SyncSnapshot {
                    configured: false,
                    state: SyncState::Idle,
                    phase: None,
                    pending: false,
                    last_synced_at: None,
                    last_error: None,
                    conflicts: 0,
                },
            }
        );
        assert!(core.entries().is_empty());
    }

    #[test]
    fn create_vault_unlocks_and_persists() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        assert!(core.has_vault());
        assert!(!core.snapshot().is_locked);
        assert_eq!(core.snapshot().item_count, 0);
        assert!(core.wrapped_vek().is_some());
    }

    #[test]
    fn create_vault_twice_is_rejected() {
        let mut core = unlocked_core();
        assert_eq!(core.create_vault(TEST_PASSWORD), Err(Error::VaultExists));
    }

    #[test]
    fn empty_password_is_rejected() {
        let mut core = memory_core();
        assert_eq!(core.create_vault(""), Err(Error::EmptyPassword));
        assert_eq!(core.unlock(""), Err(Error::EmptyPassword));
    }

    #[test]
    fn unlock_without_vault_is_rejected() {
        let mut core = memory_core();
        assert_eq!(core.unlock(TEST_PASSWORD), Err(Error::NoVault));
    }

    #[test]
    fn wrong_password_keeps_core_locked() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.lock();
        assert_eq!(core.unlock("wrong-password"), Err(Error::InvalidPassword));
        assert!(core.snapshot().is_locked);
        assert!(core.entries().is_empty());
    }

    #[test]
    fn lock_returns_to_locked_and_zeroizes() {
        let mut core = unlocked_core();
        let id = core
            .add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        assert!(core.vek_bytes().is_some());

        core.lock();

        assert!(core.snapshot().is_locked);
        assert!(core.entries().is_empty());
        assert!(core.vek_bytes().is_none());
        assert_eq!(core.entry(&id), Err(Error::Locked));
    }

    #[test]
    fn relock_and_unlock_again_works() {
        let mut core = unlocked_core();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        core.lock();
        core.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(core.snapshot().item_count, 1);
        assert_eq!(core.entries()[0].title, "GitHub");
    }

    #[test]
    fn entry_crud_and_on_demand_disclosure() {
        let mut core = unlocked_core();
        let id = core
            .add_entry(draft("GitHub", "octocat@example.com", "s3cret"))
            .unwrap();

        // The list never carries the password.
        let summaries = core.entries();
        assert_eq!(
            summaries,
            vec![EntrySummary {
                id: id.clone(),
                title: "GitHub".to_owned(),
                username: "octocat@example.com".to_owned(),
            }]
        );

        // Full disclosure is a separate, unlocked-only command.
        let full = core.entry(&id).unwrap();
        assert_eq!(full.password, "s3cret");
        assert!(full.created_at > 0);
        assert_eq!(full.created_at, full.updated_at);

        // Update preserves id/created_at and refreshes updated_at.
        let mut edited = full.clone();
        edited.title = "GitHub Enterprise".to_owned();
        edited.password = "n3w-secret".to_owned();
        core.update_entry(edited).unwrap();
        let after = core.entry(&id).unwrap();
        assert_eq!(after.title, "GitHub Enterprise");
        assert_eq!(after.password, "n3w-secret");
        assert_eq!(after.created_at, full.created_at);

        // Delete removes it.
        core.delete_entry(&id).unwrap();
        assert!(core.entries().is_empty());
        assert_eq!(core.entry(&id), Err(Error::NotFound));
        assert_eq!(core.delete_entry(&id), Err(Error::NotFound));
    }

    #[test]
    fn entry_commands_require_unlock() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.lock();
        assert_eq!(core.add_entry(draft("X", "y", "z")), Err(Error::Locked));
        assert_eq!(core.entry("any"), Err(Error::Locked));
        assert_eq!(core.delete_entry("any"), Err(Error::Locked));
    }

    #[test]
    fn add_entry_generates_unique_ids() {
        let mut core = unlocked_core();
        let a = core.add_entry(draft("A", "a", "pa")).unwrap();
        let b = core.add_entry(draft("B", "b", "pb")).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn file_vault_roundtrip_across_reopen() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("vault.pandex");

        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert!(!core.has_vault());
        core.create_vault(TEST_PASSWORD).unwrap();
        let id = core
            .add_entry(draft("GitHub", "octocat@example.com", "s3cret"))
            .unwrap();
        core.add_entry(draft("Proton Mail", "octocat@proton.me", "mailpw"))
            .unwrap();
        drop(core);

        // Reopen from disk: locked, content intact after unlock.
        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert!(reopened.has_vault());
        assert!(reopened.snapshot().is_locked);
        assert!(reopened.entries().is_empty());
        reopened.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(reopened.snapshot().item_count, 2);
        assert_eq!(reopened.entry(&id).unwrap().password, "s3cret");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mutations_persist_across_reopen() {
        let dir = temp_dir("mutations");
        let path = dir.join("vault.pandex");

        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        let id = core.add_entry(draft("Bank", "octocat", "old")).unwrap();
        let mut e = core.entry(&id).unwrap();
        e.password = "new".to_owned();
        core.update_entry(e).unwrap();
        let removed = core.add_entry(draft("Temp", "t", "t")).unwrap();
        core.delete_entry(&removed).unwrap();
        drop(core);

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        reopened.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(reopened.snapshot().item_count, 1);
        assert_eq!(reopened.entry(&id).unwrap().password, "new");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn disk_holds_only_ciphertext() {
        let dir = temp_dir("ciphertext");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.add_entry(draft("GitHub", "octocat@example.com", "super-secret-pw"))
            .unwrap();
        core.lock();

        let bytes = std::fs::read(&path).unwrap();
        let needle = |s: &str| bytes.windows(s.len()).any(|w| w == s.as_bytes());
        assert!(!needle("GitHub"));
        assert!(!needle("octocat@example.com"));
        assert!(!needle("super-secret-pw"));
        assert!(!needle(TEST_PASSWORD));
        assert_eq!(&bytes[..6], b"PANDEX");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampered_content_byte_fails_unlock() {
        let dir = temp_dir("tamper-content");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        drop(core);

        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01; // flip a bit in the content ciphertext/tag
        std::fs::write(&path, &bytes).unwrap();

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert_eq!(reopened.unlock(TEST_PASSWORD), Err(Error::InvalidPassword));
        assert!(reopened.snapshot().is_locked);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampered_header_fails_unlock() {
        let dir = temp_dir("tamper-header");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        drop(core);

        let mut bytes = std::fs::read(&path).unwrap();
        bytes[20] ^= 0x01; // flip a bit in the salt
        std::fs::write(&path, &bytes).unwrap();

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert!(reopened.unlock(TEST_PASSWORD).is_err());
        assert!(reopened.snapshot().is_locked);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_file_is_rejected() {
        let dir = temp_dir("corrupt");
        let path = dir.join("vault.pandex");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, b"not a pandex vault").unwrap();

        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert!(core.has_vault());
        assert_eq!(core.unlock(TEST_PASSWORD), Err(Error::Corrupt));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn each_vault_gets_a_unique_salt_and_vek() {
        let mut a = memory_core();
        let mut b = memory_core();
        a.create_vault(TEST_PASSWORD).unwrap();
        b.create_vault(TEST_PASSWORD).unwrap();

        let wa = a.wrapped_vek().unwrap();
        let wb = b.wrapped_vek().unwrap();
        assert_ne!(wa.salt, wb.salt);
        assert_ne!(wa.ciphertext, wb.ciphertext);
        assert_eq!(wa.kdf, KdfParams::default());
    }

    #[test]
    fn zeroizing_buffer_is_wiped_on_zeroize() {
        let mut key = Zeroizing::new([7u8; 32]);
        key.zeroize();
        assert_eq!(*key, [0u8; 32]);
    }

    #[test]
    fn entry_zeroize_wipes_sensitive_fields() {
        let mut entry = Entry {
            id: "id".to_owned(),
            title: "GitHub".to_owned(),
            username: "octocat".to_owned(),
            password: "s3cret".to_owned(),
            urls: vec!["https://github.com".to_owned()],
            notes: "private".to_owned(),
            created_at: 1,
            updated_at: 1,
        };
        entry.zeroize();
        assert!(entry.password.is_empty());
        assert!(entry.notes.is_empty());
        assert!(entry.title.is_empty());
    }

    #[test]
    fn tampered_wrap_ciphertext_is_rejected() {
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 24];
        let params = KdfParams::default();
        let kek = crypto::derive_kek(TEST_PASSWORD, &salt, &params).unwrap();
        let vek = Zeroizing::new([0x33u8; 32]);
        let mut ciphertext = crypto::wrap_vek(&kek, &vek, &nonce).unwrap();

        ciphertext[0] ^= 0x01;
        assert_eq!(
            crypto::unwrap_vek(&kek, &nonce, &ciphertext),
            Err(Error::InvalidPassword)
        );
    }

    #[test]
    fn wrong_password_kek_cannot_unwrap() {
        let salt = [0x44u8; 16];
        let nonce = [0x55u8; 24];
        let params = KdfParams::default();
        let kek = crypto::derive_kek(TEST_PASSWORD, &salt, &params).unwrap();
        let vek = Zeroizing::new([0x66u8; 32]);
        let ciphertext = crypto::wrap_vek(&kek, &vek, &nonce).unwrap();

        let wrong_kek = crypto::derive_kek("not the password", &salt, &params).unwrap();
        assert_eq!(
            crypto::unwrap_vek(&wrong_kek, &nonce, &ciphertext),
            Err(Error::InvalidPassword)
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // Known-answer regression vectors pinned from the reference implementations
    // (RustCrypto argon2 0.6.0 / chacha20poly1305 0.11.0). They guard against
    // accidental changes to the KDF/AEAD wiring or parameters.
    #[test]
    fn argon2id_known_answer() {
        let kek = crypto::derive_kek("pandex-kat-password", &[0x01u8; 16], &KdfParams::default())
            .unwrap();
        assert_eq!(
            hex(&*kek),
            "c220eacd155c9aa43708bfb557aa0887b6a5675676d008e33b4d6c3c7c319ea9"
        );
    }

    #[test]
    fn xchacha20poly1305_known_answer() {
        let ct = crypto::wrap_vek(&[0x02u8; 32], &[0x04u8; 32], &[0x03u8; 24]).unwrap();
        assert_eq!(
            hex(&ct),
            "590d255b39573e83843783ca308b7cfd9d75d7368a8af4164aada4076ddc2050\
             e7d95228a0e88a6a89f294c3f84d7290"
        );
    }

    #[test]
    fn wrap_unwrap_roundtrip_recovers_vek() {
        let salt = [0x77u8; 16];
        let nonce = [0x88u8; 24];
        let params = KdfParams::default();
        let kek = crypto::derive_kek(TEST_PASSWORD, &salt, &params).unwrap();
        let vek = Zeroizing::new([0x99u8; 32]);
        let ciphertext = crypto::wrap_vek(&kek, &vek, &nonce).unwrap();

        let recovered = crypto::unwrap_vek(&kek, &nonce, &ciphertext).unwrap();
        assert_eq!(*recovered, *vek);
    }

    #[test]
    fn content_encrypt_decrypt_roundtrip_and_tamper() {
        let vek = [0x05u8; 32];
        let nonce = [0x06u8; 24];
        let aad = b"pandex-vault-content-v1header";
        let plaintext = b"[{\"id\":\"x\"}]";
        let ct = crypto::encrypt_content(&vek, &nonce, plaintext, aad).unwrap();
        let recovered = crypto::decrypt_content(&vek, &nonce, &ct, aad).unwrap();
        assert_eq!(&*recovered, plaintext);

        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            crypto::decrypt_content(&vek, &nonce, &tampered, aad),
            Err(Error::InvalidPassword)
        );
        // A different AAD (header) also fails the tag.
        assert_eq!(
            crypto::decrypt_content(&vek, &nonce, &ct, b"different-header"),
            Err(Error::InvalidPassword)
        );
    }

    // P7 auto-lock state machine: every timestamp is caller-injected.

    #[test]
    fn tick_before_idle_timeout_keeps_unlocked() {
        let mut core = unlocked_core();
        core.record_activity(1_000);
        assert!(!core.tick(1_299));
        assert!(!core.snapshot().is_locked);
    }

    #[test]
    fn idle_timeout_locks_and_zeroizes() {
        let mut core = unlocked_core();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        core.record_activity(1_000);
        assert!(core.tick(1_300));
        assert!(core.snapshot().is_locked);
        assert!(core.entries().is_empty());
        assert!(core.vek_bytes().is_none());
        // Locked ticks do nothing further.
        assert!(!core.tick(9_999));
    }

    #[test]
    fn activity_resets_the_idle_timer() {
        let mut core = unlocked_core();
        core.record_activity(1_000);
        assert!(!core.tick(1_200));
        core.record_activity(1_200);
        assert!(!core.tick(1_400));
        assert!(core.tick(1_500));
    }

    #[test]
    fn first_tick_after_unlock_seeds_activity() {
        let mut core = unlocked_core();
        // No recorded activity: a far-future first tick must not lock.
        assert!(!core.tick(10_000));
        assert!(!core.tick(10_299));
        assert!(core.tick(10_300));

        // Unlocking again restarts the timeline.
        core.unlock(TEST_PASSWORD).unwrap();
        assert!(!core.tick(50_000));
        assert!(core.tick(50_300));
    }

    #[test]
    fn zero_idle_timeout_disables_auto_lock() {
        let mut core = unlocked_core();
        core.set_lock_policy(super::LockPolicy {
            idle_timeout_secs: 0,
            background_grace_secs: 0,
        });
        core.record_activity(1_000);
        assert!(!core.tick(1_000_000));
        assert!(!core.snapshot().is_locked);
    }

    #[test]
    fn idle_timeout_is_configurable() {
        let mut core = unlocked_core();
        core.set_lock_policy(super::LockPolicy {
            idle_timeout_secs: 60,
            background_grace_secs: 0,
        });
        core.record_activity(1_000);
        assert!(!core.tick(1_059));
        assert!(core.tick(1_060));
    }

    #[test]
    fn background_locks_immediately_by_default() {
        let mut core = unlocked_core();
        core.record_activity(1_000);
        core.on_background(1_001);
        assert!(core.snapshot().is_locked);
        assert!(core.vek_bytes().is_none());
    }

    #[test]
    fn background_grace_is_configurable() {
        let mut core = unlocked_core();
        core.set_lock_policy(super::LockPolicy {
            idle_timeout_secs: 300,
            background_grace_secs: 30,
        });
        core.record_activity(1_000);
        core.on_background(1_100);
        assert!(!core.snapshot().is_locked);
        assert!(!core.tick(1_129));
        assert!(core.tick(1_130));
    }

    #[test]
    fn foreground_within_grace_resumes_and_counts_as_activity() {
        let mut core = unlocked_core();
        core.set_lock_policy(super::LockPolicy {
            idle_timeout_secs: 300,
            background_grace_secs: 30,
        });
        core.record_activity(1_000);
        core.on_background(1_100);
        core.on_foreground(1_120);
        assert!(!core.snapshot().is_locked);
        // The idle timer restarted at the foreground return, and the
        // background deadline no longer applies.
        assert!(!core.tick(1_419));
        assert!(core.tick(1_420));
    }

    #[test]
    fn foreground_after_expired_grace_locks() {
        let mut core = unlocked_core();
        core.set_lock_policy(super::LockPolicy {
            idle_timeout_secs: 300,
            background_grace_secs: 30,
        });
        core.record_activity(1_000);
        core.on_background(1_100);
        // Timers did not run while suspended; the return re-checks the grace.
        core.on_foreground(1_131);
        assert!(core.snapshot().is_locked);
        assert!(core.vek_bytes().is_none());
    }

    #[test]
    fn lifecycle_events_while_locked_are_noops() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.lock();
        core.on_background(1_000);
        core.on_foreground(1_001);
        assert!(core.snapshot().is_locked);
        assert!(!core.tick(1_002));
    }

    #[test]
    fn auto_lock_survives_reopen_unlock() {
        let mut core = unlocked_core();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        core.record_activity(1_000);
        assert!(core.tick(1_300));
        core.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(core.snapshot().item_count, 1);
        assert!(!core.tick(2_000));
    }

    // P8 platform-key unlock: the host wraps a VEK copy under a hardware key
    // and injects the unwrapped VEK back; the content tag still gates it.

    #[test]
    fn platform_key_unlock_roundtrip() {
        let mut core = unlocked_core();
        let id = core
            .add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let vek = core.export_vek().unwrap();
        assert_eq!(vek.len(), 32);
        core.lock();

        core.unlock_with_platform_key(&vek).unwrap();
        assert!(!core.snapshot().is_locked);
        assert_eq!(core.snapshot().item_count, 1);
        assert_eq!(core.entry(&id).unwrap().password, "s3cret");
    }

    #[test]
    fn export_vek_requires_unlock() {
        let mut core = unlocked_core();
        core.lock();
        assert_eq!(core.export_vek(), Err(Error::Locked));
    }

    #[test]
    fn wrong_platform_key_keeps_core_locked() {
        let mut core = unlocked_core();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        core.lock();

        assert_eq!(
            core.unlock_with_platform_key(&[0x42u8; 32]),
            Err(Error::InvalidPassword)
        );
        assert!(core.snapshot().is_locked);
        assert!(core.entries().is_empty());
        assert!(core.vek_bytes().is_none());
    }

    #[test]
    fn malformed_platform_key_is_rejected() {
        let mut core = unlocked_core();
        core.lock();
        assert_eq!(
            core.unlock_with_platform_key(&[0u8; 31]),
            Err(Error::InvalidPlatformKey)
        );
        assert_eq!(
            core.unlock_with_platform_key(&[0u8; 33]),
            Err(Error::InvalidPlatformKey)
        );
        assert!(core.snapshot().is_locked);

        let mut empty = memory_core();
        assert_eq!(
            empty.unlock_with_platform_key(&[0u8; 32]),
            Err(Error::NoVault)
        );
    }

    #[test]
    fn platform_unlock_seeds_activity_and_auto_locks() {
        let mut core = unlocked_core();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let vek = core.export_vek().unwrap();
        core.lock();
        core.unlock_with_platform_key(&vek).unwrap();

        // Same fresh timeline as a password unlock: a far-future first tick
        // seeds it instead of locking at once.
        assert!(!core.tick(10_000));
        assert!(core.tick(10_300));
        assert!(core.snapshot().is_locked);
        assert!(core.vek_bytes().is_none());
        assert!(core.entries().is_empty());
    }

    #[test]
    fn platform_unlock_works_across_reopen() {
        let dir = temp_dir("platform-reopen");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        let id = core
            .add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let vek = core.export_vek().unwrap();
        drop(core);

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert!(reopened.snapshot().is_locked);
        reopened.unlock_with_platform_key(&vek).unwrap();
        assert_eq!(reopened.entry(&id).unwrap().password, "s3cret");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampered_content_fails_platform_unlock() {
        let dir = temp_dir("platform-tamper");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let vek = core.export_vek().unwrap();
        drop(core);

        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert_eq!(
            reopened.unlock_with_platform_key(&vek),
            Err(Error::InvalidPassword)
        );
        assert!(reopened.snapshot().is_locked);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn domain_query_filters_summaries_by_host() {
        let mut core = unlocked_core();
        let mut github = draft("GitHub", "octocat", "s3cret");
        github.urls = vec![
            "https://github.com/login".to_owned(),
            "https://gist.github.com".to_owned(),
        ];
        let github_id = core.add_entry(github).unwrap();
        let gitlab_id = core.add_entry(draft("GitLab", "octocat", "other")).unwrap();

        let matches = core.entries_for_domain("github.com");
        assert_eq!(
            matches,
            vec![EntrySummary {
                id: github_id.clone(),
                title: "GitHub".to_owned(),
                username: "octocat".to_owned(),
            }]
        );
        // Case-insensitive; a different host matches its own entry only.
        assert_eq!(core.entries_for_domain("GITHUB.COM"), matches);
        assert_eq!(
            core.entries_for_domain("gitlab.example.com")[0].id,
            gitlab_id
        );
        // eTLD+1 merging (P10): subdomains of the same registrable domain
        // match; a superstring on a different registrable domain never does.
        assert!(core.entries_for_domain("gist.github.com")[0].id == github_id);
        assert!(core.entries_for_domain("www.github.com")[0].id == github_id);
        assert!(
            core.entries_for_domain("github.com.evil.example")
                .is_empty()
        );
        assert!(core.entries_for_domain("github").is_empty());
        assert!(core.entries_for_domain("").is_empty());
    }

    #[test]
    fn domain_query_merges_subdomains_but_not_lookalikes() {
        let mut core = unlocked_core();
        let mut login = draft("Example", "user", "pw");
        login.urls = vec!["https://login.example.com".to_owned()];
        let id = core.add_entry(login).unwrap();

        for query in [
            "example.com",
            "www.example.com",
            "login.example.com",
            "deep.sub.example.com",
            "EXAMPLE.COM",
        ] {
            assert_eq!(core.entries_for_domain(query)[0].id, id, "{query}");
        }
        for query in [
            "evil-example.com",
            "example.com.evil.net",
            "notexample.com",
            "example.net",
        ] {
            assert!(core.entries_for_domain(query).is_empty(), "{query}");
        }
    }

    #[test]
    fn domain_query_respects_multi_label_public_suffixes() {
        let mut core = unlocked_core();
        let mut uk = draft("UK", "user", "pw");
        uk.urls = vec!["https://foo.example.co.uk".to_owned()];
        let uk_id = core.add_entry(uk).unwrap();

        // co.uk is a public suffix: merging stops at example.co.uk, never at
        // the whole co.uk.
        assert_eq!(core.entries_for_domain("bar.example.co.uk")[0].id, uk_id);
        assert_eq!(core.entries_for_domain("example.co.uk")[0].id, uk_id);
        assert!(core.entries_for_domain("other.co.uk").is_empty());
        assert!(core.entries_for_domain("co.uk").is_empty());
        assert!(core.entries_for_domain("example.com").is_empty());
    }

    #[test]
    fn domain_query_exact_only_without_registrable_domain() {
        let mut core = unlocked_core();
        let mut local = draft("Local", "user", "pw");
        local.urls = vec![
            "http://localhost:8080".to_owned(),
            "http://192.168.1.10".to_owned(),
        ];
        let id = core.add_entry(local).unwrap();

        assert_eq!(core.entries_for_domain("localhost")[0].id, id);
        assert_eq!(core.entries_for_domain("192.168.1.10")[0].id, id);
        assert!(core.entries_for_domain("192.168.1.11").is_empty());
        assert!(core.entries_for_domain("sub.localhost").is_empty());
    }

    #[test]
    fn host_query_is_exact_for_native_package_names() {
        let mut core = unlocked_core();
        let mut bank = draft("Bank", "user", "pw");
        bank.urls = vec!["android://com.bank.app".to_owned()];
        let id = core.add_entry(bank).unwrap();

        assert_eq!(core.entries_for_host("com.bank.app")[0].id, id);
        assert_eq!(core.entries_for_host("COM.BANK.APP")[0].id, id);
        // A lookalike package must NOT phish the credentials via eTLD+1.
        assert!(core.entries_for_host("com.evil.bank.app").is_empty());
        assert!(core.entries_for_host("bank.app").is_empty());
        assert!(core.entries_for_host("com.bank.app.other").is_empty());
        assert!(core.entries_for_host("").is_empty());
        // The web-domain query would merge these; the host query must not.
        assert!(!core.entries_for_domain("com.evil.bank.app").is_empty());
    }

    #[test]
    fn domain_query_is_empty_while_locked() {
        let mut core = unlocked_core();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        assert!(!core.entries_for_domain("github.example.com").is_empty());
        core.lock();
        assert!(core.entries_for_domain("github.example.com").is_empty());
    }

    #[test]
    fn from_image_injects_provider_bytes_without_reading_store() {
        // Build a real image, then hand its bytes to a core whose store is a
        // DIFFERENT (empty) file: the injected image must be used, not a read.
        let dir = temp_dir("from-image");
        let src_path = dir.join("src.pandex");
        let mut src = Core::new(Box::new(FileStore::new(src_path.clone()))).unwrap();
        src.create_vault(TEST_PASSWORD).unwrap();
        src.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let bytes = std::fs::read(&src_path).unwrap();
        drop(src);

        let dst_path = dir.join("dst.pandex");
        let mut core = Core::from_image(Box::new(FileStore::new(dst_path.clone())), bytes).unwrap();
        assert!(core.has_vault());
        assert!(core.snapshot().is_locked);
        assert!(
            !dst_path.exists(),
            "from_image must not read or write the file"
        );
        core.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(core.snapshot().item_count, 1);

        // Writes still go to the injected store (the save flow).
        core.add_entry(draft("GitLab", "octocat", "other")).unwrap();
        assert!(dst_path.exists());
        let mut reopened = Core::new(Box::new(FileStore::new(dst_path))).unwrap();
        reopened.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(reopened.snapshot().item_count, 2);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn from_image_rejects_corrupt_bytes() {
        let core = Core::from_image(Box::new(MemoryStore::new()), b"not a vault".to_vec());
        assert_eq!(core.err(), Some(Error::Corrupt));
    }

    #[test]
    fn unlock_rereads_image_written_by_another_process() {
        // Simulates the autofill process saving straight to the vault file
        // while the main process stays locked: the next unlock must see it.
        let dir = temp_dir("cross-process");
        let path = dir.join("vault.pandex");
        let mut main = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        main.create_vault(TEST_PASSWORD).unwrap();
        main.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        main.lock();

        let mut autofill = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        autofill.unlock(TEST_PASSWORD).unwrap();
        autofill
            .add_entry(draft("GitLab", "octocat", "other"))
            .unwrap();
        drop(autofill);

        main.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(main.snapshot().item_count, 2);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn platform_unlock_rereads_image_too() {
        let dir = temp_dir("cross-process-platform");
        let path = dir.join("vault.pandex");
        let mut main = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        main.create_vault(TEST_PASSWORD).unwrap();
        let vek = main.export_vek().unwrap();
        main.lock();

        let mut autofill = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        autofill.unlock_with_platform_key(&vek).unwrap();
        autofill
            .add_entry(draft("GitLab", "octocat", "other"))
            .unwrap();
        drop(autofill);

        main.unlock_with_platform_key(&vek).unwrap();
        assert_eq!(main.snapshot().item_count, 1);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn url_host_extraction() {
        use super::url_host;
        assert_eq!(url_host("https://github.com/login"), Some("github.com"));
        assert_eq!(url_host("https://github.com:443/login"), Some("github.com"));
        assert_eq!(url_host("http://user@github.com"), Some("github.com"));
        assert_eq!(url_host("https://github.com?x=1"), Some("github.com"));
        assert_eq!(url_host("https://github.com#frag"), Some("github.com"));
        assert_eq!(url_host("github.com"), Some("github.com"));
        assert_eq!(url_host("https://"), None);
        assert_eq!(url_host(""), None);
    }

    #[test]
    fn snapshot_carries_host_reported_platform_availability() {
        let mut core = memory_core();
        assert!(!core.snapshot().platform_unlock_available);
        core.set_platform_unlock_available(true);
        assert!(core.snapshot().platform_unlock_available);
        core.create_vault(TEST_PASSWORD).unwrap();
        assert!(core.snapshot().platform_unlock_available);
        core.set_platform_unlock_available(false);
        assert!(!core.snapshot().platform_unlock_available);
    }

    // P12 slice ①: PANDEX v2 (entries + tombstones) with v1 read compatibility.

    /// Seal a legacy v1 image (bare entry list, v1 AAD domain), mirroring the
    /// pre-P12 writer, for migration tests.
    fn seal_v1(password: &str, entries: &[Entry]) -> Vec<u8> {
        use super::WrappedVek;
        use crate::crypto::{NONCE_LEN, SALT_LEN, VEK_LEN};
        use crate::format::{self, TAG_LEN, VaultImage};

        let kdf = KdfParams::default();
        let salt = [0x11u8; SALT_LEN];
        let vek = Zeroizing::new([0x22u8; VEK_LEN]);
        let wrap_nonce = [0x33u8; NONCE_LEN];
        let kek = crypto::derive_kek(password, &salt, &kdf).unwrap();
        let ciphertext = crypto::wrap_vek(&kek, &vek, &wrap_nonce).unwrap();
        let wrapped = WrappedVek {
            kdf,
            salt: salt.to_vec(),
            nonce: wrap_nonce.to_vec(),
            ciphertext,
        };
        let json = serde_json::to_vec(entries).unwrap();
        let content_nonce = [0x44u8; NONCE_LEN];
        let header = format::header_bytes(1, &wrapped, &content_nonce, json.len() + TAG_LEN);
        let content_ciphertext = crypto::encrypt_content(
            &vek,
            &content_nonce,
            &json,
            &format::content_aad(1, &header),
        )
        .unwrap();
        VaultImage {
            version: 1,
            wrapped,
            content_nonce: content_nonce.to_vec(),
            content_ciphertext,
        }
        .to_bytes()
    }

    fn image_version(bytes: &[u8]) -> u16 {
        u16::from_le_bytes([bytes[6], bytes[7]])
    }

    #[test]
    fn new_vaults_are_written_as_v2() {
        let dir = temp_dir("v2-write");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        assert_eq!(image_version(&std::fs::read(&path).unwrap()), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn delete_writes_a_tombstone_that_survives_reopen() {
        let dir = temp_dir("tombstone");
        let path = dir.join("vault.pandex");
        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();
        let id = core
            .add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        core.delete_entry(&id).unwrap();
        assert_eq!(core.tombstones().len(), 1);
        assert_eq!(core.tombstones()[0].id, id);
        assert!(core.tombstones()[0].deleted_at > 0);
        drop(core);

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        reopened.unlock(TEST_PASSWORD).unwrap();
        assert!(reopened.entries().is_empty());
        assert_eq!(reopened.tombstones()[0].id, id);

        // Locking clears the in-memory tombstones with the entries.
        reopened.lock();
        assert!(reopened.tombstones().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn v1_vault_unlocks_and_upgrades_on_first_write() {
        let dir = temp_dir("v1-migrate");
        let path = dir.join("vault.pandex");
        let entries = vec![Entry {
            id: "a".repeat(32),
            title: "GitHub".to_owned(),
            username: "octocat".to_owned(),
            password: "s3cret".to_owned(),
            urls: vec!["https://github.com".to_owned()],
            notes: String::new(),
            created_at: 1,
            updated_at: 1,
        }];
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, seal_v1(TEST_PASSWORD, &entries)).unwrap();

        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(core.snapshot().item_count, 1);
        assert_eq!(core.entry(&"a".repeat(32)).unwrap().password, "s3cret");
        assert!(core.tombstones().is_empty());
        // Reading alone keeps the legacy version on disk.
        assert_eq!(image_version(&std::fs::read(&path).unwrap()), 1);

        // The first write upgrades to v2 (one-way migration).
        core.add_entry(draft("GitLab", "octocat", "other")).unwrap();
        assert_eq!(image_version(&std::fs::read(&path).unwrap()), 2);
        drop(core);

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        reopened.unlock(TEST_PASSWORD).unwrap();
        assert_eq!(reopened.snapshot().item_count, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tampered_v1_content_fails_unlock() {
        let dir = temp_dir("v1-tamper");
        let path = dir.join("vault.pandex");
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes = seal_v1(TEST_PASSWORD, &[]);
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        std::fs::write(&path, &bytes).unwrap();

        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert_eq!(core.unlock(TEST_PASSWORD), Err(Error::InvalidPassword));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // P12 acceptance: master-password change re-wraps the same VEK.

    #[test]
    fn change_password_keeps_vek_and_entries() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let vek = core.vek_bytes().unwrap();

        core.change_master_password(TEST_PASSWORD, "new horse")
            .unwrap();
        assert_eq!(core.vek_bytes().unwrap(), vek);
        assert!(!core.snapshot().is_locked);

        core.lock();
        assert_eq!(core.unlock(TEST_PASSWORD), Err(Error::InvalidPassword));
        core.unlock("new horse").unwrap();
        assert_eq!(core.snapshot().item_count, 1);
        assert_eq!(core.entries()[0].title, "GitHub");
    }

    #[test]
    fn change_password_wrong_current_rejected() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        assert_eq!(
            core.change_master_password("wrong", "new horse"),
            Err(Error::InvalidPassword)
        );
        // The stored image is untouched: the original password still works.
        core.lock();
        core.unlock(TEST_PASSWORD).unwrap();
    }

    #[test]
    fn change_password_guards() {
        let mut core = memory_core();
        core.create_vault(TEST_PASSWORD).unwrap();
        assert_eq!(
            core.change_master_password(TEST_PASSWORD, ""),
            Err(Error::EmptyPassword)
        );
        assert_eq!(
            core.change_master_password("", "new horse"),
            Err(Error::EmptyPassword)
        );
        core.lock();
        assert_eq!(
            core.change_master_password(TEST_PASSWORD, "new horse"),
            Err(Error::Locked)
        );
    }

    #[test]
    fn change_password_upgrades_v1_and_keeps_tombstones() {
        let dir = temp_dir("pwchange-v1");
        let path = dir.join("vault.pandex");
        let entries = vec![Entry {
            id: "a".repeat(32),
            title: "GitHub".to_owned(),
            username: "octocat".to_owned(),
            password: "s3cret".to_owned(),
            urls: vec!["https://github.com".to_owned()],
            notes: String::new(),
            created_at: 1,
            updated_at: 1,
        }];
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, seal_v1(TEST_PASSWORD, &entries)).unwrap();

        let mut core = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        core.unlock(TEST_PASSWORD).unwrap();
        core.delete_entry(&"a".repeat(32)).unwrap();
        core.change_master_password(TEST_PASSWORD, "new horse")
            .unwrap();
        assert_eq!(image_version(&std::fs::read(&path).unwrap()), 2);
        drop(core);

        let mut reopened = Core::new(Box::new(FileStore::new(path.clone()))).unwrap();
        assert_eq!(reopened.unlock(TEST_PASSWORD), Err(Error::InvalidPassword));
        reopened.unlock("new horse").unwrap();
        assert!(reopened.entries().is_empty());
        assert_eq!(reopened.tombstones()[0].id, "a".repeat(32));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
