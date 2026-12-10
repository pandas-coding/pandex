//! Backup export and import (docs/backup.md, slice ①).
//!
//! Export: an encrypted backup is a byte-for-byte copy of the persisted
//! vault image (same master-password protection, tombstones included, no
//! sync credentials); a plaintext export (CSV/JSON) is an explicit,
//! user-authorized downgrade for migrating to another manager — it carries
//! only live entries (never tombstones) and is returned in a [`Zeroizing`]
//! buffer so it is wiped on drop.
//!
//! Import: the backup is untrusted input. It is structure-validated and
//! unlocked in isolation (its own master password, no session state touched)
//! before anything is written. Replace overwrites the vault atomically,
//! relocks the session and clears the sync pairing (it belonged to the old
//! vault); merge reuses the P12 last-write-wins [`merge`] under the current
//! master password and keeps the sync configuration.

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::model::{Entry, VaultContent};
use crate::sync::{ConflictNote, merge};
use crate::{Core, Error, crypto, format};

/// The plaintext export serialization, chosen by the user after the risk
/// warning (docs/backup.md). Both carry the same fields: title, username,
/// password, urls, notes, created_at — never ids, timestamps of updates or
/// tombstones.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlaintextFormat {
    /// RFC 4180: header row, CRLF records, minimal quoting. Multiple URLs
    /// join with `\n` inside one quoted field.
    Csv,
    /// A UTF-8 JSON array of objects; `urls` is an array of strings.
    Json,
}

impl Core {
    /// The encrypted backup: the latest persisted image bytes, read through
    /// the store so the copy reflects exactly what is on disk. Requires the
    /// core to be unlocked (the export entry lives on the list screen).
    /// The bytes are ciphertext — the same protection level as the vault
    /// file itself; no sync credentials are included.
    pub fn export_backup(&self) -> Result<Vec<u8>, Error> {
        if self.unlocked.is_none() {
            return Err(Error::Locked);
        }
        let bytes = self
            .store
            .load()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::NoVault)?;
        format::VaultImage::parse(&bytes)?;
        Ok(bytes)
    }

    /// Serialize the live entries as plaintext CSV or JSON. Requires the
    /// core to be unlocked. Deleted entries never appear (tombstones are
    /// not serialized). The returned buffer is [`Zeroizing`]: it is wiped
    /// on drop, and the caller must never log it or persist it unencrypted
    /// beyond the user-authorized export flow.
    pub fn export_plaintext(&self, format: PlaintextFormat) -> Result<Zeroizing<Vec<u8>>, Error> {
        let unlocked = self.unlocked.as_ref().ok_or(Error::Locked)?;
        match format {
            PlaintextFormat::Csv => Ok(write_csv(&unlocked.entries)),
            PlaintextFormat::Json => write_json(&unlocked.entries),
        }
    }

    /// Replace the whole vault with an encrypted backup (disaster restore).
    /// The backup's master password is verified in isolation first — a
    /// wrong password or invalid file leaves the current vault untouched.
    /// On success the image bytes are persisted atomically, the session
    /// relocks (unlock again with the **backup's** master password) and the
    /// sync pairing is cleared: it belonged to the old vault context and
    /// must be re-paired to avoid cross-vault sync. Works while locked and
    /// even with no local vault (fresh-device restore). The host must
    /// discard any platform-key wrap of the previous vault: its VEK no
    /// longer matches the restored image.
    pub fn import_replace(&mut self, backup: &[u8], password: &str) -> Result<(), Error> {
        let mut content = open_backup(backup, password)?;
        content.zeroize();
        self.store.save(backup).map_err(|_| Error::Storage)?;
        self.lock();
        self.raw = Some(backup.to_vec());
        // Point of no return: the vault is already replaced. A sync-store
        // write failure here surfaces as Storage but does not undo it.
        self.disable_sync()
    }

    /// Merge an encrypted backup into the current vault (P12 semantics:
    /// last-write-wins per id, tombstones respected, same-second ties broken
    /// by the fixed record order). Requires the current session to be
    /// unlocked; the backup is unlocked in isolation with **its own** master
    /// password first. The merged content persists under the current wrapped
    /// VEK (the current master password stays valid) and the sync
    /// configuration is kept; a sync round is scheduled so the merge
    /// propagates. Returns the auto-resolved conflicts for the result card.
    pub fn import_merge(
        &mut self,
        backup: &[u8],
        password: &str,
    ) -> Result<Vec<ConflictNote>, Error> {
        if self.unlocked.is_none() {
            return Err(Error::Locked);
        }
        let mut remote = open_backup(backup, password)?;
        let mut local = VaultContent {
            entries: self.unlocked.as_ref().unwrap().entries.clone(),
            tombstones: self.unlocked.as_ref().unwrap().tombstones.clone(),
        };
        let merged = merge(&local, &remote);
        local.zeroize();
        remote.zeroize();
        let mut content = merged.content;
        {
            let unlocked = self.unlocked.as_mut().unwrap();
            unlocked.entries = std::mem::take(&mut content.entries);
            unlocked.tombstones = std::mem::take(&mut content.tombstones);
        }
        content.zeroize();
        self.persist()?;
        self.sync.conflicts = merged.conflicts.clone();
        self.sync.next_sync_at = 0;
        Ok(merged.conflicts)
    }
}

/// Validate and unlock a backup image in isolation: parse (v1|v2), derive
/// the KEK from the backup's own master password, unwrap the VEK and
/// decrypt the content. Every failure leaves the caller's state untouched.
/// The returned content is sensitive; the caller zeroizes it after use.
fn open_backup(backup: &[u8], password: &str) -> Result<VaultContent, Error> {
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    let image = format::VaultImage::parse(backup)?;
    let wrapped = &image.wrapped;
    let kek = crypto::derive_kek(password, &wrapped.salt, &wrapped.kdf)?;
    let vek = crypto::unwrap_vek(&kek, &wrapped.nonce, &wrapped.ciphertext)?;
    let plaintext = crypto::decrypt_content(
        &vek,
        &image.content_nonce,
        &image.content_ciphertext,
        &image.content_aad(),
    )?;
    crate::parse_content(image.version, &plaintext)
}

/// The suggested encrypted-backup filename for caller-injected unix seconds
/// (UTC): `pandex-backup-<YYYYMMDD-HHMM>.pandex`. The core reads no clock of
/// its own (the P7 pattern).
pub fn backup_filename(now: u64) -> String {
    let (year, month, day) = civil_from_days((now / 86_400) as i64);
    let secs = now % 86_400;
    format!(
        "pandex-backup-{year:04}{month:02}{day:02}-{:02}{:02}.pandex",
        secs / 3_600,
        (secs % 3_600) / 60
    )
}

/// Civil date from days since the unix epoch (Howard Hinnant's
/// `civil_from_days` algorithm; valid for the whole u64 seconds range).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11] (March = 0)
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// The CSV header: the six exported fields, in order.
const CSV_HEADER: &str = "title,username,password,urls,notes,created_at\r\n";

fn write_csv(entries: &[Entry]) -> Zeroizing<Vec<u8>> {
    let mut csv = Zeroizing::new(String::from(CSV_HEADER));
    for entry in entries {
        let urls = Zeroizing::new(entry.urls.join("\n"));
        csv_field(&mut csv, &entry.title);
        csv.push(',');
        csv_field(&mut csv, &entry.username);
        csv.push(',');
        csv_field(&mut csv, &entry.password);
        csv.push(',');
        csv_field(&mut csv, &urls);
        csv.push(',');
        csv_field(&mut csv, &entry.notes);
        csv.push(',');
        csv.push_str(&entry.created_at.to_string());
        csv.push_str("\r\n");
    }
    Zeroizing::new(csv.as_bytes().to_vec())
}

/// RFC 4180 minimal quoting: wrap in double quotes only when the field
/// contains a quote, comma, CR or LF; embedded quotes double.
fn csv_field(out: &mut String, field: &str) {
    if field.contains(['"', ',', '\r', '\n']) {
        out.push('"');
        for c in field.chars() {
            if c == '"' {
                out.push('"');
            }
            out.push(c);
        }
        out.push('"');
    } else {
        out.push_str(field);
    }
}

/// A borrowed projection so serializing never clones the sensitive fields.
#[derive(Serialize)]
struct PlaintextEntry<'a> {
    title: &'a str,
    username: &'a str,
    password: &'a str,
    urls: &'a [String],
    notes: &'a str,
    created_at: u64,
}

fn write_json(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let views: Vec<PlaintextEntry<'_>> = entries
        .iter()
        .map(|e| PlaintextEntry {
            title: &e.title,
            username: &e.username,
            password: &e.password,
            urls: &e.urls,
            notes: &e.notes,
            created_at: e.created_at,
        })
        .collect();
    let json = serde_json::to_vec(&views).map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(json))
}

#[cfg(test)]
mod tests {
    use super::{PlaintextFormat, backup_filename};
    use crate::storage::MemoryStore;
    use crate::{
        ConflictKind, Core, Entry, EntryDraft, Error, KdfParams, Side, VaultContent, WrappedVek,
        crypto, format,
    };
    use zeroize::{Zeroize, Zeroizing};

    const PW_A: &str = "correct horse";
    const PW_B: &str = "battery staple";

    fn core_with(password: &str) -> Core {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        core.create_vault(password).unwrap();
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

    /// Craft an encrypted image with fixed salt/nonces and caller-chosen
    /// content, so merge timestamp scenarios are deterministic (the real
    /// clock could land edits in the same second).
    fn craft_image(password: &str, content: &VaultContent, version: u16) -> Vec<u8> {
        let kdf = KdfParams::default();
        let salt = [0x11u8; crypto::SALT_LEN];
        let vek = Zeroizing::new([0x42u8; crypto::VEK_LEN]);
        let kek = crypto::derive_kek(password, &salt, &kdf).unwrap();
        let wrap_nonce = [0x22u8; crypto::NONCE_LEN];
        let wrapped = WrappedVek {
            kdf,
            salt: salt.to_vec(),
            nonce: wrap_nonce.to_vec(),
            ciphertext: crypto::wrap_vek(&kek, &vek, &wrap_nonce).unwrap(),
        };
        let json = Zeroizing::new(if version == format::VERSION_V1 {
            serde_json::to_vec(&content.entries).unwrap()
        } else {
            serde_json::to_vec(content).unwrap()
        });
        let content_nonce = [0x33u8; crypto::NONCE_LEN];
        let header = format::header_bytes(
            version,
            &wrapped,
            &content_nonce,
            json.len() + format::TAG_LEN,
        );
        let ciphertext = crypto::encrypt_content(
            &vek,
            &content_nonce,
            &json,
            &format::content_aad(version, &header),
        )
        .unwrap();
        let mut bytes = header;
        bytes.extend_from_slice(&ciphertext);
        bytes
    }

    // ===== Export =====

    #[test]
    fn export_backup_is_the_persisted_image() {
        let mut core = core_with(PW_A);
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let backup = core.export_backup().unwrap();
        assert_eq!(&backup[..6], b"PANDEX");

        // The copy unlocks in a fresh core with the same password.
        let mut restored = Core::from_image(Box::new(MemoryStore::new()), backup.clone()).unwrap();
        restored.unlock(PW_A).unwrap();
        assert_eq!(restored.snapshot().item_count, 1);
        assert_eq!(restored.entries()[0].title, "GitHub");
    }

    #[test]
    fn export_backup_reflects_the_latest_persist() {
        let mut core = core_with(PW_A);
        let first = core.export_backup().unwrap();
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let second = core.export_backup().unwrap();
        assert_ne!(first, second);

        let mut restored = Core::from_image(Box::new(MemoryStore::new()), second).unwrap();
        restored.unlock(PW_A).unwrap();
        assert_eq!(restored.snapshot().item_count, 1);
    }

    #[test]
    fn export_requires_unlock() {
        let mut core = core_with(PW_A);
        core.lock();
        assert_eq!(core.export_backup(), Err(Error::Locked));
        assert_eq!(
            core.export_plaintext(PlaintextFormat::Csv),
            Err(Error::Locked)
        );
        assert_eq!(
            core.export_plaintext(PlaintextFormat::Json),
            Err(Error::Locked)
        );
    }

    #[test]
    fn csv_export_is_rfc4180() {
        let mut core = core_with(PW_A);
        let mut d = draft("Bank", "u", "p");
        d.title = "He said \"hi\", ok".to_owned();
        d.username = "a,b".to_owned();
        d.password = "p\"q".to_owned();
        d.urls = vec![
            "https://a.example.com".to_owned(),
            "https://b.example.com".to_owned(),
        ];
        d.notes = "line1\nline2\r\nend".to_owned();
        let id = core.add_entry(d).unwrap();
        let created = core.entry(&id).unwrap().created_at;

        let out = core.export_plaintext(PlaintextFormat::Csv).unwrap();
        let expected = format!(
            "title,username,password,urls,notes,created_at\r\n\
             \"He said \"\"hi\"\", ok\",\"a,b\",\"p\"\"q\",\
             \"https://a.example.com\nhttps://b.example.com\",\
             \"line1\nline2\r\nend\",{created}\r\n"
        );
        assert_eq!(std::str::from_utf8(&out).unwrap(), expected);
    }

    #[test]
    fn csv_export_empty_vault_is_header_only() {
        let core = core_with(PW_A);
        let out = core.export_plaintext(PlaintextFormat::Csv).unwrap();
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "title,username,password,urls,notes,created_at\r\n"
        );
    }

    #[test]
    fn json_export_roundtrips_the_six_fields() {
        #[derive(serde::Deserialize)]
        struct JsonEntry {
            title: String,
            username: String,
            password: String,
            urls: Vec<String>,
            notes: String,
            created_at: u64,
        }

        let mut core = core_with(PW_A);
        let mut d = draft("GitHub", "octocat@example.com", "s3cret");
        d.urls = vec![
            "https://github.com".to_owned(),
            "https://gist.github.com".to_owned(),
        ];
        d.notes = "private note".to_owned();
        let id = core.add_entry(d).unwrap();
        let full = core.entry(&id).unwrap();

        let out = core.export_plaintext(PlaintextFormat::Json).unwrap();
        let parsed: Vec<JsonEntry> = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].title, full.title);
        assert_eq!(parsed[0].username, full.username);
        assert_eq!(parsed[0].password, full.password);
        assert_eq!(parsed[0].urls, full.urls);
        assert_eq!(parsed[0].notes, full.notes);
        assert_eq!(parsed[0].created_at, full.created_at);

        // Exactly the six exported keys: no id, no updated_at, no tombstones.
        let values: Vec<serde_json::Value> = serde_json::from_slice(&out).unwrap();
        let mut keys: Vec<&str> = values[0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "created_at",
                "notes",
                "password",
                "title",
                "urls",
                "username"
            ]
        );
    }

    #[test]
    fn plaintext_export_omits_deleted_entries() {
        let mut core = core_with(PW_A);
        core.add_entry(draft("Keep", "u", "p")).unwrap();
        let removed = core.add_entry(draft("Gone", "u", "p")).unwrap();
        core.delete_entry(&removed).unwrap();

        for format in [PlaintextFormat::Csv, PlaintextFormat::Json] {
            let out = core.export_plaintext(format).unwrap();
            let text = std::str::from_utf8(&out).unwrap();
            assert!(text.contains("Keep"));
            assert!(!text.contains("Gone"));
            assert!(!text.contains(&removed));
        }
    }

    #[test]
    fn plaintext_buffer_zeroizes() {
        let mut core = core_with(PW_A);
        core.add_entry(draft("GitHub", "octocat", "s3cret"))
            .unwrap();
        let mut out = core.export_plaintext(PlaintextFormat::Csv).unwrap();
        assert!(!out.is_empty());
        out.zeroize();
        assert!(out.iter().all(|&b| b == 0));
    }

    // ===== Import: replace =====

    #[test]
    fn replace_restores_another_vault() {
        let mut a = core_with(PW_A);
        let id = a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let backup = a.export_backup().unwrap();

        let mut b = core_with(PW_B);
        b.add_entry(draft("Other", "u", "p")).unwrap();
        b.import_replace(&backup, PW_A).unwrap();

        // Relocked; the backup's password unlocks, the old one does not.
        assert!(b.snapshot().is_locked);
        assert_eq!(b.unlock(PW_B), Err(Error::InvalidPassword));
        b.unlock(PW_A).unwrap();
        assert_eq!(b.snapshot().item_count, 1);
        assert_eq!(b.entry(&id).unwrap().password, "s3cret");
    }

    #[test]
    fn replace_clears_the_sync_pairing() {
        let a = core_with(PW_A);
        let backup = a.export_backup().unwrap();

        let mut b = core_with(PW_B);
        b.set_sync_store(Box::new(MemoryStore::new()));
        b.enable_sync("https://sync.example.com").unwrap();
        assert!(b.sync_config_view().is_some());

        b.import_replace(&backup, PW_A).unwrap();
        assert!(b.sync_config_view().is_none());
        assert!(!b.snapshot().sync.configured);
    }

    #[test]
    fn replace_wrong_password_leaves_everything_intact() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let backup = a.export_backup().unwrap();

        let mut b = core_with(PW_B);
        let id = b.add_entry(draft("Other", "u", "p")).unwrap();
        b.set_sync_store(Box::new(MemoryStore::new()));
        b.enable_sync("https://sync.example.com").unwrap();

        assert_eq!(
            b.import_replace(&backup, "wrong-password"),
            Err(Error::InvalidPassword)
        );
        assert!(!b.snapshot().is_locked);
        assert_eq!(b.entry(&id).unwrap().title, "Other");
        assert!(b.sync_config_view().is_some());
        b.lock();
        b.unlock(PW_B).unwrap();
    }

    #[test]
    fn replace_rejects_invalid_files_without_touching_the_vault() {
        let a = core_with(PW_A);
        let backup = a.export_backup().unwrap();

        let mut b = core_with(PW_B);
        let id = b.add_entry(draft("Other", "u", "p")).unwrap();

        assert_eq!(b.import_replace(b"not a vault", PW_A), Err(Error::Corrupt));
        assert_eq!(
            b.import_replace(&backup[..backup.len() - 1], PW_A),
            Err(Error::Corrupt)
        );
        let mut tampered = backup.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            b.import_replace(&tampered, PW_A),
            Err(Error::InvalidPassword)
        );
        assert_eq!(b.import_replace(&backup, ""), Err(Error::EmptyPassword));

        assert!(!b.snapshot().is_locked);
        assert_eq!(b.entry(&id).unwrap().title, "Other");
    }

    #[test]
    fn replace_into_a_fresh_device() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let backup = a.export_backup().unwrap();

        // No local vault at all: the disaster-recovery path.
        let mut fresh = Core::new(Box::new(MemoryStore::new())).unwrap();
        assert!(!fresh.has_vault());
        fresh.import_replace(&backup, PW_A).unwrap();
        assert!(fresh.has_vault());
        assert!(fresh.snapshot().is_locked);
        fresh.unlock(PW_A).unwrap();
        assert_eq!(fresh.snapshot().item_count, 1);
    }

    #[test]
    fn replace_works_while_locked() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let backup = a.export_backup().unwrap();

        let mut b = core_with(PW_B);
        b.lock();
        b.import_replace(&backup, PW_A).unwrap();
        b.unlock(PW_A).unwrap();
        assert_eq!(b.snapshot().item_count, 1);
    }

    #[test]
    fn replace_accepts_a_legacy_v1_backup() {
        let entry = Entry {
            id: "aa".to_owned(),
            title: "Legacy".to_owned(),
            username: "u".to_owned(),
            password: "p".to_owned(),
            urls: vec!["https://legacy.example.com".to_owned()],
            notes: String::new(),
            created_at: 100,
            updated_at: 100,
        };
        let content = VaultContent {
            entries: vec![entry],
            tombstones: Vec::new(),
        };
        let backup = craft_image(PW_A, &content, format::VERSION_V1);

        let mut fresh = Core::new(Box::new(MemoryStore::new())).unwrap();
        fresh.import_replace(&backup, PW_A).unwrap();
        fresh.unlock(PW_A).unwrap();
        assert_eq!(fresh.snapshot().item_count, 1);
        assert_eq!(fresh.entry("aa").unwrap().title, "Legacy");
    }

    // ===== Import: merge =====

    #[test]
    fn merge_adds_backup_only_entries() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        a.add_entry(draft("Mail", "u", "p")).unwrap();
        let backup = a.export_backup().unwrap();

        // A second device restores the backup and adds one entry.
        let mut b = core_with(PW_B);
        b.import_replace(&backup, PW_A).unwrap();
        b.unlock(PW_A).unwrap();
        b.add_entry(draft("Bank", "u", "p")).unwrap();
        let richer = b.export_backup().unwrap();

        let conflicts = a.import_merge(&richer, PW_A).unwrap();
        assert!(conflicts.is_empty());
        assert_eq!(a.snapshot().item_count, 3);
        assert!(!a.snapshot().is_locked);
        // The current master password still unlocks the merged vault.
        a.lock();
        a.unlock(PW_A).unwrap();
        assert_eq!(a.snapshot().item_count, 3);
    }

    #[test]
    fn merge_newer_local_edit_and_deletion_win() {
        let mut a = core_with(PW_A);
        let e1 = a.add_entry(draft("GitHub", "octocat", "old")).unwrap();
        let e2 = a.add_entry(draft("Mail", "u", "p")).unwrap();
        let full1 = a.entry(&e1).unwrap();
        let full2 = a.entry(&e2).unwrap();

        // Backup: strictly older edits (created_at - 1), so the current
        // update and the tombstone win deterministically.
        let mut older1 = full1.clone();
        older1.updated_at = full1.created_at - 1;
        let mut older2 = full2.clone();
        older2.updated_at = full2.created_at - 1;
        let backup = craft_image(
            PW_A,
            &VaultContent {
                entries: vec![older1, older2],
                tombstones: Vec::new(),
            },
            format::VERSION,
        );

        let mut edited = full1.clone();
        edited.password = "new".to_owned();
        a.update_entry(edited).unwrap();
        a.delete_entry(&e2).unwrap();

        let conflicts = a.import_merge(&backup, PW_A).unwrap();
        assert_eq!(a.entry(&e1).unwrap().password, "new");
        assert_eq!(a.entry(&e2), Err(Error::NotFound));
        assert_eq!(conflicts.len(), 2);
        assert!(conflicts.iter().any(|c| c.entry_id == e1
            && c.kind == ConflictKind::EditEdit
            && c.winner == Side::Local));
        assert!(conflicts.iter().any(|c| c.entry_id == e2
            && c.kind == ConflictKind::EditDelete
            && c.winner == Side::Local));
        assert_eq!(a.snapshot().sync.conflicts, 2);
    }

    #[test]
    fn merge_newer_backup_edit_wins() {
        let mut a = core_with(PW_A);
        let id = a.add_entry(draft("GitHub", "octocat", "old")).unwrap();
        let full = a.entry(&id).unwrap();

        let mut newer = full.clone();
        newer.password = "remote-new".to_owned();
        newer.updated_at = full.updated_at + 100;
        let backup = craft_image(
            PW_A,
            &VaultContent {
                entries: vec![newer],
                tombstones: Vec::new(),
            },
            format::VERSION,
        );

        let conflicts = a.import_merge(&backup, PW_A).unwrap();
        assert_eq!(a.entry(&id).unwrap().password, "remote-new");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].winner, Side::Remote);

        // Idempotent: the same backup again resolves without conflicts.
        let again = a.import_merge(&backup, PW_A).unwrap();
        assert!(again.is_empty());
        assert_eq!(a.entry(&id).unwrap().password, "remote-new");
    }

    #[test]
    fn merge_keeps_sync_config_and_schedules_a_round() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let backup = a.export_backup().unwrap();
        a.set_sync_store(Box::new(MemoryStore::new()));
        let pairing = a.enable_sync("https://sync.example.com").unwrap();

        let mut b = core_with(PW_A);
        b.import_replace(&backup, PW_A).unwrap();
        b.unlock(PW_A).unwrap();
        b.add_entry(draft("Bank", "u", "p")).unwrap();
        let richer = b.export_backup().unwrap();

        a.import_merge(&richer, PW_A).unwrap();
        let view = a.sync_config_view().unwrap();
        assert_eq!(view.server_url, pairing.server_url);
        assert_eq!(view.vault_id, pairing.vault_id);
        // The merged image differs from the last push: pending, due now.
        assert!(a.sync_pending());
        assert!(a.sync_tick(1_000).is_some());
    }

    #[test]
    fn merge_requires_unlock() {
        let mut a = core_with(PW_A);
        let backup = a.export_backup().unwrap();
        a.lock();
        assert_eq!(a.import_merge(&backup, PW_A), Err(Error::Locked));
    }

    #[test]
    fn merge_wrong_password_leaves_current_intact() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();
        let backup = a.export_backup().unwrap();

        let mut b = core_with(PW_B);
        let other = b.add_entry(draft("Other", "u", "p")).unwrap();
        assert_eq!(
            b.import_merge(&backup, "wrong-password"),
            Err(Error::InvalidPassword)
        );
        assert_eq!(b.import_merge(&backup, ""), Err(Error::EmptyPassword));
        assert_eq!(b.import_merge(b"junk", PW_A), Err(Error::Corrupt));
        assert_eq!(b.snapshot().item_count, 1);
        assert_eq!(b.entry(&other).unwrap().title, "Other");
        assert_eq!(b.snapshot().sync.conflicts, 0);
    }

    #[test]
    fn merge_accepts_a_legacy_v1_backup() {
        let mut a = core_with(PW_A);
        a.add_entry(draft("GitHub", "octocat", "s3cret")).unwrap();

        let legacy = Entry {
            id: "bb".to_owned(),
            title: "Legacy".to_owned(),
            username: "u".to_owned(),
            password: "p".to_owned(),
            urls: Vec::new(),
            notes: String::new(),
            created_at: 100,
            updated_at: 100,
        };
        let backup = craft_image(
            PW_A,
            &VaultContent {
                entries: vec![legacy],
                tombstones: Vec::new(),
            },
            format::VERSION_V1,
        );

        let conflicts = a.import_merge(&backup, PW_A).unwrap();
        assert!(conflicts.is_empty());
        assert_eq!(a.snapshot().item_count, 2);
        assert_eq!(a.entry("bb").unwrap().title, "Legacy");
    }

    // ===== Filename =====

    #[test]
    fn backup_filename_known_vectors() {
        assert_eq!(backup_filename(0), "pandex-backup-19700101-0000.pandex");
        // 2000-02-29T00:00:00Z (leap day).
        assert_eq!(
            backup_filename(951_782_400),
            "pandex-backup-20000229-0000.pandex"
        );
        // 2023-11-14T22:13:20Z.
        assert_eq!(
            backup_filename(1_700_000_000),
            "pandex-backup-20231114-2213.pandex"
        );
    }
}
