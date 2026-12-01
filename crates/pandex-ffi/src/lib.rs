//! UniFFI facade over [`pandex_core`] (P9). The core keeps
//! `#![forbid(unsafe_code)]`; all generated scaffolding lives here, in a
//! separate crate compiled to `libpandex_ffi.so` — loaded by the Kotlin
//! `:autofill` module in its own process, never by the NSH UI engine.
//!
//! First-batch API (docs/roadmap.md P9): create/unlock/lock, the capability
//! snapshot, the domain-filtered summary query, and on-demand single-entry
//! disclosure. `add_entry` is included so hosts can create demo data and,
//! later, save new credentials (P10). [`pandex_core::Core::export_vek`] is
//! deliberately NOT exposed: the VEK must never cross a process boundary.
//!
//! All types are plain records / flat enums with owned data; the core sits
//! behind a mutex so the object is safe to share across Kotlin threads.

use std::path::PathBuf;
use std::sync::Mutex;

use pandex_core::{Core, EntryDraft, FileStore};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Every facade failure, mirroring [`pandex_core::Error`] one-to-one.
#[derive(Debug, Eq, PartialEq, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum PandexError {
    #[error("empty password")]
    EmptyPassword,
    #[error("invalid password")]
    InvalidPassword,
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("storage operation failed")]
    Storage,
    #[error("vault image is corrupt")]
    Corrupt,
    #[error("vault already exists")]
    VaultExists,
    #[error("no vault")]
    NoVault,
    #[error("vault is locked")]
    Locked,
    #[error("entry not found")]
    NotFound,
    #[error("invalid platform key")]
    InvalidPlatformKey,
}

impl From<pandex_core::Error> for PandexError {
    fn from(e: pandex_core::Error) -> Self {
        match e {
            pandex_core::Error::EmptyPassword => Self::EmptyPassword,
            pandex_core::Error::InvalidPassword => Self::InvalidPassword,
            pandex_core::Error::Crypto => Self::Crypto,
            pandex_core::Error::Storage => Self::Storage,
            pandex_core::Error::Corrupt => Self::Corrupt,
            pandex_core::Error::VaultExists => Self::VaultExists,
            pandex_core::Error::NoVault => Self::NoVault,
            pandex_core::Error::Locked => Self::Locked,
            pandex_core::Error::NotFound => Self::NotFound,
            pandex_core::Error::InvalidPlatformKey => Self::InvalidPlatformKey,
        }
    }
}

/// Render-ready state, mirroring [`pandex_core::Snapshot`].
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct VaultSnapshot {
    pub has_vault: bool,
    pub is_locked: bool,
    pub summary: Option<String>,
    pub item_count: u64,
    pub platform_unlock_available: bool,
}

/// The list projection: never carries passwords or notes.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct EntrySummaryRecord {
    pub id: String,
    pub title: String,
    pub username: String,
}

/// A fully disclosed entry (on-demand, unlocked-only).
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct EntryRecord {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Caller-supplied fields of a new entry; the core fills id/timestamps.
#[derive(Clone, Debug, Eq, PartialEq, uniffi::Record)]
pub struct EntryDraftRecord {
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
}

/// One vault, backed by a file at a caller-injected path (Android: the
/// host's `filesDir`). The core makes all security decisions; this object
/// only marshals.
#[derive(uniffi::Object)]
pub struct PandexVault {
    core: Mutex<Core>,
}

#[uniffi::export]
impl PandexVault {
    /// A locked vault backed by `vault_path`; a missing file means first run.
    #[uniffi::constructor]
    pub fn new(vault_path: String) -> Result<Self, PandexError> {
        let core = Core::new(Box::new(FileStore::new(PathBuf::from(vault_path))))?;
        Ok(Self {
            core: Mutex::new(core),
        })
    }

    pub fn snapshot(&self) -> VaultSnapshot {
        let snapshot = self.guard().snapshot();
        VaultSnapshot {
            has_vault: snapshot.has_vault,
            is_locked: snapshot.is_locked,
            summary: snapshot.summary,
            item_count: snapshot.item_count as u64,
            platform_unlock_available: snapshot.platform_unlock_available,
        }
    }

    /// First run: create the encrypted vault and leave it unlocked.
    pub fn create_vault(&self, password: String) -> Result<(), PandexError> {
        let password = Zeroizing::new(password);
        self.guard().create_vault(&password)?;
        Ok(())
    }

    pub fn unlock(&self, password: String) -> Result<(), PandexError> {
        let password = Zeroizing::new(password);
        self.guard().unlock(&password)?;
        Ok(())
    }

    /// Lock and zeroize the VEK and every decrypted entry (core path).
    pub fn lock(&self) {
        self.guard().lock();
    }

    /// Summaries of entries matching `domain` (exact host match; eTLD+1
    /// merging is P10). Empty while locked or when nothing matches.
    pub fn entries_for_domain(&self, domain: String) -> Vec<EntrySummaryRecord> {
        self.guard()
            .entries_for_domain(&domain)
            .into_iter()
            .map(|s| EntrySummaryRecord {
                id: s.id,
                title: s.title,
                username: s.username,
            })
            .collect()
    }

    /// On-demand disclosure of one full entry, including its password.
    pub fn entry(&self, id: String) -> Result<EntryRecord, PandexError> {
        let entry = self.guard().entry(&id)?;
        Ok(EntryRecord {
            id: entry.id,
            title: entry.title,
            username: entry.username,
            password: entry.password,
            urls: entry.urls,
            notes: entry.notes,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        })
    }

    /// Add an entry; the core generates the id, persists atomically, and
    /// returns the new id.
    pub fn add_entry(&self, draft: EntryDraftRecord) -> Result<String, PandexError> {
        let id = self.guard().add_entry(EntryDraft {
            title: draft.title,
            username: draft.username,
            password: draft.password,
            urls: draft.urls,
            notes: draft.notes,
        })?;
        Ok(id)
    }
}

impl PandexVault {
    fn guard(&self) -> std::sync::MutexGuard<'_, Core> {
        self.core.lock().expect("pandex vault mutex")
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryDraftRecord, PandexError, PandexVault};
    use pandex_core::{Core, EntryDraft, Error, MemoryStore};

    const TEST_PASSWORD: &str = "correct horse";

    fn temp_vault_path(tag: &str) -> std::path::PathBuf {
        let mut dir = std::env::temp_dir();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("pandex-ffi-{tag}-{}-{nonce}", std::process::id()));
        dir.push("vault.pandex");
        dir
    }

    fn draft(title: &str, username: &str, password: &str) -> EntryDraftRecord {
        EntryDraftRecord {
            title: title.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            urls: vec![format!("https://{title}.example.com")],
            notes: String::new(),
        }
    }

    fn core_draft(title: &str, username: &str, password: &str) -> EntryDraft {
        EntryDraft {
            title: title.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            urls: vec![format!("https://{title}.example.com")],
            notes: String::new(),
        }
    }

    #[test]
    fn error_mapping_is_one_to_one() {
        let pairs = [
            (Error::EmptyPassword, PandexError::EmptyPassword),
            (Error::InvalidPassword, PandexError::InvalidPassword),
            (Error::Crypto, PandexError::Crypto),
            (Error::Storage, PandexError::Storage),
            (Error::Corrupt, PandexError::Corrupt),
            (Error::VaultExists, PandexError::VaultExists),
            (Error::NoVault, PandexError::NoVault),
            (Error::Locked, PandexError::Locked),
            (Error::NotFound, PandexError::NotFound),
            (Error::InvalidPlatformKey, PandexError::InvalidPlatformKey),
        ];
        for (core, ffi) in pairs {
            assert_eq!(PandexError::from(core), ffi);
        }
    }

    #[test]
    fn facade_create_unlock_lock_roundtrip() {
        let path = temp_vault_path("roundtrip");
        let vault = PandexVault::new(path.to_str().unwrap().to_owned()).unwrap();

        let first = vault.snapshot();
        assert!(!first.has_vault);
        assert!(first.is_locked);

        vault.create_vault(TEST_PASSWORD.to_owned()).unwrap();
        assert!(vault.snapshot().has_vault);
        assert!(!vault.snapshot().is_locked);
        assert_eq!(
            vault.create_vault(TEST_PASSWORD.to_owned()),
            Err(PandexError::VaultExists)
        );

        vault.lock();
        assert!(vault.snapshot().is_locked);
        assert_eq!(
            vault.unlock("wrong-password".to_owned()),
            Err(PandexError::InvalidPassword)
        );
        assert_eq!(vault.unlock(String::new()), Err(PandexError::EmptyPassword));
        vault.unlock(TEST_PASSWORD.to_owned()).unwrap();
        assert!(!vault.snapshot().is_locked);

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// The facade must be a pure marshaling layer: run the same script
    /// against the facade and a direct core and compare every observable.
    #[test]
    fn facade_behavior_matches_core() {
        let path = temp_vault_path("consistency");
        let vault = PandexVault::new(path.to_str().unwrap().to_owned()).unwrap();
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();

        vault.create_vault(TEST_PASSWORD.to_owned()).unwrap();
        core.create_vault(TEST_PASSWORD).unwrap();

        let facade_id = vault
            .add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let core_id = core
            .add_entry(core_draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        assert_eq!(facade_id.len(), core_id.len());

        let fs = vault.snapshot();
        let cs = core.snapshot();
        assert_eq!(fs.has_vault, cs.has_vault);
        assert_eq!(fs.is_locked, cs.is_locked);
        assert_eq!(fs.summary, cs.summary);
        assert_eq!(fs.item_count, cs.item_count as u64);
        assert_eq!(fs.platform_unlock_available, cs.platform_unlock_available);

        let facade_matches = vault.entries_for_domain("github.example.com".to_owned());
        let core_matches = core.entries_for_domain("github.example.com");
        assert_eq!(facade_matches.len(), core_matches.len());
        assert_eq!(facade_matches[0].title, core_matches[0].title);
        assert_eq!(facade_matches[0].username, core_matches[0].username);
        assert_eq!(facade_matches[0].id, facade_id);
        assert!(
            vault
                .entries_for_domain("other.example.com".to_owned())
                .is_empty()
        );

        let fe = vault.entry(facade_id.clone()).unwrap();
        let ce = core.entry(&core_id).unwrap();
        assert_eq!(fe.title, ce.title);
        assert_eq!(fe.username, ce.username);
        assert_eq!(fe.password, ce.password);
        assert_eq!(fe.urls, ce.urls);
        assert_eq!(fe.notes, ce.notes);
        assert_eq!(fe.id, facade_id);

        vault.lock();
        core.lock();
        assert!(vault.snapshot().is_locked && core.snapshot().is_locked);
        assert!(
            vault
                .entries_for_domain("github.example.com".to_owned())
                .is_empty()
        );
        assert_eq!(vault.entry(facade_id), Err(PandexError::Locked));
        assert_eq!(core.entry(&core_id), Err(Error::Locked));

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn facade_persists_across_reopen() {
        let path = temp_vault_path("reopen");
        let vault = PandexVault::new(path.to_str().unwrap().to_owned()).unwrap();
        vault.create_vault(TEST_PASSWORD.to_owned()).unwrap();
        let id = vault
            .add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        drop(vault);

        let reopened = PandexVault::new(path.to_str().unwrap().to_owned()).unwrap();
        assert!(reopened.snapshot().has_vault);
        assert!(reopened.snapshot().is_locked);
        reopened.unlock(TEST_PASSWORD.to_owned()).unwrap();
        assert_eq!(reopened.snapshot().item_count, 1);
        assert_eq!(reopened.entry(id).unwrap().password, "s3cret");

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn facade_locked_commands_fail_like_core() {
        let path = temp_vault_path("locked");
        let vault = PandexVault::new(path.to_str().unwrap().to_owned()).unwrap();
        assert_eq!(
            vault.unlock(TEST_PASSWORD.to_owned()),
            Err(PandexError::NoVault)
        );
        vault.create_vault(TEST_PASSWORD.to_owned()).unwrap();
        vault.lock();
        assert_eq!(
            vault.add_entry(draft("X", "y", "z")),
            Err(PandexError::Locked)
        );
        assert_eq!(vault.entry("any".to_owned()), Err(PandexError::Locked));

        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
