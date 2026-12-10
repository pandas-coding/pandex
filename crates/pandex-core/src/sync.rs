//! Entry-level merge for P12 sync (slice ①: pure logic, no transport).
//!
//! Last-write-wins per entry id, with tombstones so a deletion is never
//! resurrected by an older edit. The merge is a symmetric, deterministic
//! function of the two contents: both devices converge on the same result
//! regardless of which side they call "local".
//!
//! Tie rules (equal unix seconds):
//! - entry vs entry: a fixed total order on the record's fields decides
//!   (no writer-identity metadata is needed; the remote blob does not carry
//!   per-record device ids).
//! - entry vs tombstone: the deletion wins.
//!
//! Inputs satisfy the [`VaultContent`] invariant: an id appears at most once
//! across entries and tombstones on each side.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::model::{Entry, Tombstone, VaultContent};
use crate::storage::VaultStore;
use crate::{Core, Error, crypto, format};

/// Which side won an auto-resolved conflict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Local,
    Remote,
}

/// The kind of divergence that was auto-resolved by last-write-wins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictKind {
    /// Both sides carry the entry with different content.
    EditEdit,
    /// One side carries the entry, the side a deletion record.
    EditDelete,
}

/// One auto-resolved conflict, surfaced in the sync state for the UI to
/// render (the core decides; the shell only displays).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConflictNote {
    pub entry_id: String,
    pub kind: ConflictKind,
    pub winner: Side,
    /// The winning timestamp (unix seconds).
    pub at: u64,
}

/// The merged content plus the conflicts that were auto-resolved.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MergeResult {
    pub content: VaultContent,
    pub conflicts: Vec<ConflictNote>,
}

/// Merge two vault contents entry-by-entry (last-write-wins + tombstones).
/// The result keeps only the winning representation per id, sorted by id,
/// so merging is idempotent and the persisted serialization is canonical.
pub fn merge(local: &VaultContent, remote: &VaultContent) -> MergeResult {
    let local_entries = index_entries(&local.entries);
    let remote_entries = index_entries(&remote.entries);
    let local_tombs = index_tombstones(&local.tombstones);
    let remote_tombs = index_tombstones(&remote.tombstones);

    let mut ids: BTreeSet<&str> = BTreeSet::new();
    ids.extend(local_entries.keys().copied());
    ids.extend(remote_entries.keys().copied());
    ids.extend(local_tombs.keys().copied());
    ids.extend(remote_tombs.keys().copied());

    let mut result = MergeResult::default();
    for id in ids {
        let le = local_entries.get(id).copied();
        let re = remote_entries.get(id).copied();
        let lt = local_tombs.get(id).copied();
        let rt = remote_tombs.get(id).copied();

        let best_entry = pick_entry(le, re);
        let best_tomb = pick_tombstone(lt, rt);

        // Entry vs tombstone: the newer timestamp wins; equal seconds the
        // deletion wins (deterministic in both directions).
        let winner = match (best_entry, best_tomb) {
            (Some((e, es)), Some((t, ts))) => {
                if e.updated_at > t.deleted_at {
                    Some((Winner::Entry(e), es, e.updated_at))
                } else {
                    Some((Winner::Tombstone(t), ts, t.deleted_at))
                }
            }
            (Some((e, es)), None) => Some((Winner::Entry(e), es, e.updated_at)),
            (None, Some((t, ts))) => Some((Winner::Tombstone(t), ts, t.deleted_at)),
            (None, None) => None,
        };

        let kind = match (le, re) {
            (Some(l), Some(r)) if l != r => Some(ConflictKind::EditEdit),
            _ if (le.is_some() && rt.is_some()) || (re.is_some() && lt.is_some()) => {
                Some(ConflictKind::EditDelete)
            }
            _ => None,
        };
        if let (Some(kind), Some((_, side, at))) = (kind, &winner) {
            result.conflicts.push(ConflictNote {
                entry_id: id.to_owned(),
                kind,
                winner: *side,
                at: *at,
            });
        }

        match winner {
            Some((Winner::Entry(e), _, _)) => result.content.entries.push(e.clone()),
            Some((Winner::Tombstone(t), _, _)) => result.content.tombstones.push(Tombstone {
                id: id.to_owned(),
                deleted_at: t.deleted_at,
            }),
            None => {}
        }
    }
    result
}

enum Winner<'a> {
    Entry(&'a Entry),
    Tombstone(&'a Tombstone),
}

/// The newer entry wins; equal timestamps fall back to a fixed total order
/// on the record fields so both devices pick the same winner.
fn pick_entry<'a>(
    local: Option<&'a Entry>,
    remote: Option<&'a Entry>,
) -> Option<(&'a Entry, Side)> {
    match (local, remote) {
        (Some(l), Some(r)) => {
            if l.updated_at != r.updated_at {
                if l.updated_at > r.updated_at {
                    Some((l, Side::Local))
                } else {
                    Some((r, Side::Remote))
                }
            } else if entry_order_key(l) >= entry_order_key(r) {
                Some((l, Side::Local))
            } else {
                Some((r, Side::Remote))
            }
        }
        (Some(l), None) => Some((l, Side::Local)),
        (None, Some(r)) => Some((r, Side::Remote)),
        (None, None) => None,
    }
}

/// The newer deletion record wins; equal timestamps are semantically
/// identical, so either side may be kept.
fn pick_tombstone<'a>(
    local: Option<&'a Tombstone>,
    remote: Option<&'a Tombstone>,
) -> Option<(&'a Tombstone, Side)> {
    match (local, remote) {
        (Some(l), Some(r)) => {
            if l.deleted_at >= r.deleted_at {
                Some((l, Side::Local))
            } else {
                Some((r, Side::Remote))
            }
        }
        (Some(l), None) => Some((l, Side::Local)),
        (None, Some(r)) => Some((r, Side::Remote)),
        (None, None) => None,
    }
}

/// A fixed total order on entry content for same-second ties. Comparing
/// fields directly avoids serializing sensitive plaintext into a buffer.
fn entry_order_key(e: &Entry) -> (&str, &str, &str, &[String], &str, u64) {
    (
        &e.title,
        &e.username,
        &e.password,
        &e.urls,
        &e.notes,
        e.created_at,
    )
}

fn index_entries(entries: &[Entry]) -> BTreeMap<&str, &Entry> {
    entries.iter().map(|e| (e.id.as_str(), e)).collect()
}

fn index_tombstones(tombstones: &[Tombstone]) -> BTreeMap<&str, &Tombstone> {
    tombstones.iter().map(|t| (t.id.as_str(), t)).collect()
}

/// Order-independent content equality: the merge canonicalizes by id while
/// a remote blob keeps its insertion order, so plain Vec equality would
/// spuriously differ (defeating the adopt-as-is optimization and making the
/// clean-pull path depend on random id ordering). The length guards keep
/// duplicate ids (invariant violation) from collapsing into equal maps.
fn same_content(a: &VaultContent, b: &VaultContent) -> bool {
    a.entries.len() == b.entries.len()
        && a.tombstones.len() == b.tombstones.len()
        && index_entries(&a.entries) == index_entries(&b.entries)
        && index_tombstones(&a.tombstones) == index_tombstones(&b.tombstones)
}

// ===== P12 slice ②: sync configuration and state machine =====
//
// The core runs no network code: it emits [`SyncAction`]s for the caller's
// transport (app-layer HTTP on a background thread, the P8 biometric pattern)
// and advances when the caller feeds [`SyncFetchResult`]/[`SyncPushResult`]
// back. All times are caller-injected (the P7 pattern), so the whole machine
// is headless-testable and FFI-describable.

/// Periodic sync interval while unlocked (the caller drives the tick).
const SYNC_INTERVAL_SECS: u64 = 60;
/// Exponential retry backoff: 30s doubling, capped at 300s.
const RETRY_BASE_SECS: u64 = 30;
const RETRY_CAP_SECS: u64 = 300;
/// Bounded CAS conflict retries per round before surfacing an error.
const MAX_CAS_ATTEMPTS: u32 = 3;

/// The pairing material shown to the user when enabling sync, to copy to the
/// second device. The token is a capability secret: it only ever exchanges
/// ciphertext with the server (same-process handoff, the P8 hex-VEK precedent).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncPairing {
    pub server_url: String,
    pub vault_id: String,
    pub token: String,
}

/// The sync state surfaced in [`SyncSnapshot`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncState {
    Idle,
    Syncing,
    Error,
}

/// The phase of an in-flight sync round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncPhase {
    Pull,
    Push,
    Rotate,
}

/// Why a sync round failed. `Network`, `Server`, `Conflict` and `Storage`
/// auto-retry with exponential backoff; the rest persist until the user acts
/// (re-pair, manual sync) because retrying cannot fix them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncErrorKind {
    /// The transport failed (offline, timeout, DNS, ...).
    Network,
    /// The server rejected the token: re-pair or rotate.
    Auth,
    /// The server answered 5xx or an unexpected status.
    Server,
    /// The server offered a version below the pinned one (rollback attempt).
    Rollback,
    /// The remote image is structurally invalid or fails the content AEAD
    /// (wrong VEK / tampering). Local data is never touched.
    RemoteInvalid,
    /// CAS conflict retries exhausted.
    Conflict,
    /// Paired, but the server has no vault and the local device has none.
    NotFound,
    /// A local vault/config write failed.
    Storage,
}

/// The render-ready sync projection in [`crate::Snapshot`]. The shell only
/// displays it; every decision lives in the core.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncSnapshot {
    pub configured: bool,
    pub state: SyncState,
    pub phase: Option<SyncPhase>,
    /// Local changes not yet pushed (image hash differs from the last push).
    pub pending: bool,
    pub last_synced_at: Option<u64>,
    pub last_error: Option<SyncErrorKind>,
    /// Conflicts auto-resolved by the most recent merge.
    pub conflicts: usize,
}

/// Work the caller's transport must execute. Self-contained: the action
/// carries everything the HTTP request needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncAction {
    Fetch {
        server_url: String,
        vault_id: String,
        token: String,
    },
    Push {
        server_url: String,
        vault_id: String,
        token: String,
        /// CAS precondition: the server version this push is based on
        /// (0 = create).
        if_match: u64,
        blob: Vec<u8>,
    },
    /// Replace the server's token hash (old-token auth). The new token
    /// itself never goes to the server — only its SHA-256 hash.
    RotateToken {
        server_url: String,
        vault_id: String,
        token: String,
        new_token_hash: String,
    },
}

/// The outcome of a [`SyncAction::RotateToken`], fed back by the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncRotateResult {
    Ok,
    Err(SyncErrorKind),
}

/// The non-secret configuration projection for the UI (never the token).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncConfigView {
    pub server_url: String,
    pub vault_id: String,
}

/// The outcome of a [`SyncAction::Fetch`], fed back by the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncFetchResult {
    Ok {
        version: u64,
        blob: Vec<u8>,
    },
    /// The server has no vault under this id (404).
    NotFound,
    Err(SyncErrorKind),
}

/// The outcome of a [`SyncAction::Push`], fed back by the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncPushResult {
    Ok {
        new_version: u64,
    },
    /// CAS precondition failed (409); the server's current version.
    Conflict {
        current_version: u64,
    },
    Err(SyncErrorKind),
}

/// The persisted sync configuration (sync.json via the injected store).
/// Readable while locked (the UI shows "configured" and the last result);
/// the token is a capability secret stored 0600 alongside the ciphertext
/// vault (docs/p12-sync.md, accepted limitation).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Zeroize)]
struct SyncConfig {
    server_url: String,
    vault_id: String,
    token: String,
    /// Monotonic pin: the highest server version ever accepted. A lower
    /// offer is rejected as a rollback.
    last_synced_version: u64,
    /// SHA-256 of the image bytes the server last accepted; detects local
    /// changes pending push (crash-safe: computed from the actual image).
    last_pushed_hash: String,
}

/// The in-memory sync engine. Only the configuration is persisted; a round
/// interrupted by a crash or lock simply restarts (CAS keeps it safe).
#[derive(Default)]
pub(crate) struct SyncEngine {
    store: Option<Box<dyn VaultStore>>,
    config: Option<SyncConfig>,
    phase: Option<SyncPhase>,
    attempts: u32,
    push_blob: Option<Vec<u8>>,
    /// The new capability token awaiting a confirmed rotation.
    rotate: Option<String>,
    error: Option<SyncErrorKind>,
    retry_at: Option<u64>,
    failures: u32,
    pub(crate) next_sync_at: u64,
    manual: bool,
    last_synced_at: Option<u64>,
    pub(crate) conflicts: Vec<ConflictNote>,
}

impl SyncEngine {
    fn load_config(store: &dyn VaultStore) -> Option<SyncConfig> {
        let bytes = store.load().ok()??;
        if bytes.is_empty() {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }

    fn save_config(&self) -> Result<(), Error> {
        let store = self.store.as_ref().ok_or(Error::Storage)?;
        let bytes = match &self.config {
            Some(config) => serde_json::to_vec(config).map_err(|_| Error::Storage)?,
            None => Vec::new(),
        };
        store.save(&bytes).map_err(|_| Error::Storage)
    }

    pub(crate) fn abort_round(&mut self) {
        self.phase = None;
        self.push_blob = None;
        self.attempts = 0;
        self.rotate = None;
    }

    fn succeed(&mut self, now: u64) {
        self.abort_round();
        self.error = None;
        self.retry_at = None;
        self.failures = 0;
        self.last_synced_at = Some(now);
        self.next_sync_at = now + SYNC_INTERVAL_SECS;
    }

    fn fail(&mut self, kind: SyncErrorKind, now: u64) {
        self.abort_round();
        self.failures += 1;
        self.retry_at = match kind {
            SyncErrorKind::Network
            | SyncErrorKind::Server
            | SyncErrorKind::Conflict
            | SyncErrorKind::Storage => Some(now + backoff_secs(self.failures)),
            _ => None,
        };
        self.error = Some(kind);
        self.next_sync_at = now + SYNC_INTERVAL_SECS;
    }

    fn fetch_action(&self) -> Option<SyncAction> {
        let config = self.config.as_ref()?;
        Some(SyncAction::Fetch {
            server_url: config.server_url.clone(),
            vault_id: config.vault_id.clone(),
            token: config.token.clone(),
        })
    }

    fn push_action(&mut self, if_match: u64, blob: Vec<u8>) -> Option<SyncAction> {
        let config = self.config.as_ref()?;
        self.phase = Some(SyncPhase::Push);
        self.push_blob = Some(blob.clone());
        Some(SyncAction::Push {
            server_url: config.server_url.clone(),
            vault_id: config.vault_id.clone(),
            token: config.token.clone(),
            if_match,
            blob,
        })
    }
}

fn backoff_secs(failures: u32) -> u64 {
    (RETRY_BASE_SECS << failures.saturating_sub(1).min(4)).min(RETRY_CAP_SECS)
}

fn image_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Core {
    /// Inject the sync configuration store (sync.json). The core names no
    /// platform path (the P6 pattern); the app builds it from the data dir.
    /// Loads any persisted configuration immediately.
    pub fn set_sync_store(&mut self, store: Box<dyn VaultStore>) {
        let config = SyncEngine::load_config(store.as_ref());
        self.sync = SyncEngine {
            store: Some(store),
            config,
            ..SyncEngine::default()
        };
    }

    /// First device: generate the capability pair (vault_id + token) for the
    /// existing vault and persist the configuration. The first sync round
    /// uploads the current image (the server answers NotFound → create).
    /// Returns the pairing material for the user to copy to other devices.
    pub fn enable_sync(&mut self, server_url: &str) -> Result<SyncPairing, Error> {
        if !self.has_vault() {
            return Err(Error::NoVault);
        }
        let mut vault_id = [0u8; 16];
        crypto::random_bytes(&mut vault_id)?;
        let mut token = Zeroizing::new([0u8; 32]);
        crypto::random_bytes(token.as_mut())?;
        let pairing = SyncPairing {
            server_url: server_url.to_owned(),
            vault_id: hex(&vault_id),
            token: hex(&*token),
        };
        self.sync.config = Some(SyncConfig {
            server_url: pairing.server_url.clone(),
            vault_id: pairing.vault_id.clone(),
            token: pairing.token.clone(),
            last_synced_version: 0,
            last_pushed_hash: String::new(),
        });
        self.sync.save_config()?;
        self.reset_sync_round();
        Ok(pairing)
    }

    /// Second device (empty local vault): store the pairing copied from the
    /// first device. The next tick fetches the ciphertext blob and restores
    /// it locally (still locked); the master password then unlocks it.
    /// Fails if a local vault already exists — pairing never merges two
    /// independent vaults.
    pub fn pair_sync(
        &mut self,
        server_url: &str,
        vault_id: &str,
        token: &str,
    ) -> Result<(), Error> {
        if self.has_vault() {
            return Err(Error::VaultExists);
        }
        self.sync.config = Some(SyncConfig {
            server_url: server_url.to_owned(),
            vault_id: vault_id.to_owned(),
            token: token.to_owned(),
            last_synced_version: 0,
            last_pushed_hash: String::new(),
        });
        self.sync.save_config()?;
        self.reset_sync_round();
        Ok(())
    }

    /// Turn sync off: zeroize the capability token, clear the persisted
    /// configuration and reset the engine. The vault itself is untouched.
    pub fn disable_sync(&mut self) -> Result<(), Error> {
        if let Some(mut config) = self.sync.config.take() {
            config.zeroize();
        }
        if self.sync.store.is_some() {
            self.sync.save_config()?;
        }
        let store = self.sync.store.take();
        self.sync = SyncEngine {
            store,
            ..SyncEngine::default()
        };
        Ok(())
    }

    /// Request an immediate sync round (the manual "sync now" trigger),
    /// clearing any error/backoff gate.
    pub fn sync_now(&mut self) {
        self.sync.manual = true;
        self.sync.error = None;
        self.sync.retry_at = None;
    }

    /// Drive the sync state machine at caller-injected unix seconds. Returns
    /// the next action for the caller's transport, or `None` when nothing is
    /// due. While locked with a vault no network action is ever emitted; the
    /// one exception is a paired device with no local vault yet, which may
    /// fetch ciphertext to restore (it stays locked).
    pub fn sync_tick(&mut self, now: u64) -> Option<SyncAction> {
        if self.sync.config.is_none() || self.sync.phase.is_some() {
            return None;
        }
        if self.unlocked.is_none() && self.has_vault() {
            return None;
        }
        if self.sync.error.is_some() {
            if !self.sync.manual {
                match self.sync.retry_at {
                    Some(t) if now >= t => {}
                    _ => return None,
                }
            }
        } else if !self.sync.manual && now < self.sync.next_sync_at && !self.sync_pending() {
            return None;
        }
        self.sync.manual = false;
        self.sync.error = None;
        self.sync.retry_at = None;
        self.sync.attempts = 0;
        if let Some(new_token) = self.sync.rotate.as_ref() {
            let config = self.sync.config.as_ref()?;
            self.sync.phase = Some(SyncPhase::Rotate);
            return Some(SyncAction::RotateToken {
                server_url: config.server_url.clone(),
                vault_id: config.vault_id.clone(),
                token: config.token.clone(),
                new_token_hash: image_hash(new_token.as_bytes()),
            });
        }
        self.sync.phase = Some(SyncPhase::Pull);
        self.sync.fetch_action()
    }

    /// Feed a fetch outcome back, advancing the round. Returns the next
    /// action (a push), or `None` when the round ended. Stale results (no
    /// pull in flight) are ignored.
    pub fn sync_fetched(&mut self, now: u64, result: SyncFetchResult) -> Option<SyncAction> {
        if self.sync.phase != Some(SyncPhase::Pull) {
            return None;
        }
        let (version, blob) = match result {
            SyncFetchResult::Err(kind) => {
                self.sync.fail(kind, now);
                return None;
            }
            SyncFetchResult::NotFound => {
                if let Some(blob) = self.raw.clone() {
                    return self.sync.push_action(0, blob);
                }
                self.sync.fail(SyncErrorKind::NotFound, now);
                return None;
            }
            SyncFetchResult::Ok { version, blob } => (version, blob),
        };

        let pinned = self
            .sync
            .config
            .as_ref()
            .map(|c| c.last_synced_version)
            .unwrap_or(0);
        if version < pinned {
            self.sync.fail(SyncErrorKind::Rollback, now);
            return None;
        }

        // Restore path: a paired second device with no local vault yet.
        // Ciphertext only — no VEK involved, the device stays locked.
        if !self.has_vault() {
            if format::VaultImage::parse(&blob).is_err() {
                self.sync.fail(SyncErrorKind::RemoteInvalid, now);
                return None;
            }
            if self.store.save(&blob).is_err() {
                self.sync.fail(SyncErrorKind::Storage, now);
                return None;
            }
            self.raw = Some(blob.clone());
            if self.commit_sync_state(version, Some(&blob)).is_err() {
                self.sync.fail(SyncErrorKind::Storage, now);
                return None;
            }
            self.sync.succeed(now);
            return None;
        }

        if self.unlocked.is_none() {
            // Auto-lock mid-round: abort; the next unlock starts fresh.
            self.sync.abort_round();
            return None;
        }

        let pending = self.sync_pending();
        if version == pinned && !pending {
            self.sync.succeed(now);
            return None;
        }
        if version == pinned {
            let blob = self.raw.clone()?;
            return self.sync.push_action(version, blob);
        }

        // version > pinned: decrypt the remote content with the LOCAL VEK
        // (the content AEAD is under the VEK, independent of the remote
        // wrap) and merge. A tag failure means a different VEK (wrong vault)
        // or tampering: reject without touching local data.
        let image = match format::VaultImage::parse(&blob) {
            Ok(image) => image,
            Err(_) => {
                self.sync.fail(SyncErrorKind::RemoteInvalid, now);
                return None;
            }
        };
        let vek = Zeroizing::new(*self.unlocked.as_ref().unwrap().vek);
        let plaintext = match crypto::decrypt_content(
            &vek,
            &image.content_nonce,
            &image.content_ciphertext,
            &image.content_aad(),
        ) {
            Ok(plaintext) => plaintext,
            Err(_) => {
                self.sync.fail(SyncErrorKind::RemoteInvalid, now);
                return None;
            }
        };
        let mut remote = match crate::parse_content(image.version, &plaintext) {
            Ok(content) => content,
            Err(_) => {
                self.sync.fail(SyncErrorKind::RemoteInvalid, now);
                return None;
            }
        };
        let mut local = VaultContent {
            entries: self.unlocked.as_ref().unwrap().entries.clone(),
            tombstones: self.unlocked.as_ref().unwrap().tombstones.clone(),
        };
        let merged = merge(&local, &remote);
        local.zeroize();
        self.sync.conflicts = merged.conflicts;
        let mut merged_content = merged.content;

        if same_content(&merged_content, &remote) {
            // The server already holds the winning content: adopt its blob
            // byte-for-byte (wrap included) — no re-encryption, no push.
            // Keep the remote's display order.
            merged_content.zeroize();
            let mut content = remote;
            if self.store.save(&blob).is_err() {
                content.zeroize();
                self.sync.fail(SyncErrorKind::Storage, now);
                return None;
            }
            self.raw = Some(blob.clone());
            if self.commit_sync_state(version, Some(&blob)).is_err() {
                content.zeroize();
                self.sync.fail(SyncErrorKind::Storage, now);
                return None;
            }
            let unlocked = self.unlocked.as_mut().unwrap();
            unlocked.entries = content.entries;
            unlocked.tombstones = content.tombstones;
            self.sync.succeed(now);
            return None;
        }

        // Persist the merged content under the REMOTE wrapped VEK (a master
        // password change propagates with the newer blob; the VEK itself is
        // unchanged, so no data is lost), then push with CAS.
        remote.zeroize();
        let bytes = match crate::seal(
            &image.wrapped,
            &vek,
            &merged_content.entries,
            &merged_content.tombstones,
        ) {
            Ok(image) => image.to_bytes(),
            Err(_) => {
                merged_content.zeroize();
                self.sync.fail(SyncErrorKind::Storage, now);
                return None;
            }
        };
        if self.store.save(&bytes).is_err() {
            merged_content.zeroize();
            self.sync.fail(SyncErrorKind::Storage, now);
            return None;
        }
        self.raw = Some(bytes.clone());
        {
            let unlocked = self.unlocked.as_mut().unwrap();
            unlocked.entries = merged_content.entries;
            unlocked.tombstones = merged_content.tombstones;
        }
        // CAS baseline; the pushed hash is only committed on push success.
        if self.commit_sync_state(version, None).is_err() {
            self.sync.fail(SyncErrorKind::Storage, now);
            return None;
        }
        self.sync.push_action(version, bytes)
    }

    /// Feed a push outcome back. A CAS conflict re-pulls and re-merges,
    /// bounded by [`MAX_CAS_ATTEMPTS`]; exhaustion surfaces a retryable
    /// `Conflict` error. Stale results are ignored.
    pub fn sync_pushed(&mut self, now: u64, result: SyncPushResult) -> Option<SyncAction> {
        if self.sync.phase != Some(SyncPhase::Push) {
            return None;
        }
        match result {
            SyncPushResult::Ok { new_version } => {
                let hash = self
                    .sync
                    .push_blob
                    .as_deref()
                    .map(image_hash)
                    .unwrap_or_default();
                if let Some(config) = self.sync.config.as_mut() {
                    config.last_synced_version = new_version;
                    config.last_pushed_hash = hash;
                }
                if self.sync.save_config().is_err() {
                    self.sync.fail(SyncErrorKind::Storage, now);
                    return None;
                }
                self.sync.succeed(now);
                None
            }
            SyncPushResult::Conflict { current_version } => {
                let pinned = self
                    .sync
                    .config
                    .as_ref()
                    .map(|c| c.last_synced_version)
                    .unwrap_or(0);
                if current_version < pinned {
                    self.sync.fail(SyncErrorKind::Rollback, now);
                    return None;
                }
                self.sync.attempts += 1;
                if self.sync.attempts >= MAX_CAS_ATTEMPTS {
                    self.sync.fail(SyncErrorKind::Conflict, now);
                    return None;
                }
                self.sync.phase = Some(SyncPhase::Pull);
                self.sync.push_blob = None;
                self.sync.fetch_action()
            }
            SyncPushResult::Err(kind) => {
                self.sync.fail(kind, now);
                None
            }
        }
    }

    /// Request a token rotation (revocation): generate a new capability
    /// token and queue a rotate round. Returns the new pairing material for
    /// the UI to display/copy; the old token stays valid until the server
    /// confirms the rotation, and other devices must re-pair afterwards.
    /// Requires an unlocked, configured core.
    pub fn rotate_token(&mut self) -> Result<SyncPairing, Error> {
        if self.unlocked.is_none() || self.sync.config.is_none() {
            return Err(Error::Locked);
        }
        let mut token = Zeroizing::new([0u8; 32]);
        crypto::random_bytes(token.as_mut())?;
        let new_token = hex(&*token);
        let config = self.sync.config.as_ref().expect("checked above");
        let pairing = SyncPairing {
            server_url: config.server_url.clone(),
            vault_id: config.vault_id.clone(),
            token: new_token.clone(),
        };
        self.sync.rotate = Some(new_token);
        self.sync.manual = true;
        self.sync.error = None;
        self.sync.retry_at = None;
        Ok(pairing)
    }

    /// Feed a rotate outcome back. On success the new token replaces the
    /// stored one; on failure the old token remains valid and the pending
    /// rotation is canceled. Stale results are ignored.
    pub fn sync_rotated(&mut self, now: u64, result: SyncRotateResult) {
        if self.sync.phase != Some(SyncPhase::Rotate) {
            return;
        }
        match result {
            SyncRotateResult::Ok => {
                let Some(new_token) = self.sync.rotate.take() else {
                    self.sync.fail(SyncErrorKind::Storage, now);
                    return;
                };
                let old_token = self.sync.config.as_ref().map(|c| c.token.clone());
                if let Some(config) = self.sync.config.as_mut() {
                    config.token = new_token;
                }
                if self.sync.save_config().is_err() {
                    // Revert the in-memory token so it matches the persisted
                    // configuration (the old token is still the valid one).
                    if let (Some(config), Some(old)) = (self.sync.config.as_mut(), old_token) {
                        config.token = old;
                    }
                    self.sync.fail(SyncErrorKind::Storage, now);
                    return;
                }
                self.sync.succeed(now);
            }
            SyncRotateResult::Err(kind) => {
                self.sync.fail(kind, now);
            }
        }
    }

    /// The non-secret configuration projection for the UI (never the token).
    pub fn sync_config_view(&self) -> Option<SyncConfigView> {
        self.sync.config.as_ref().map(|config| SyncConfigView {
            server_url: config.server_url.clone(),
            vault_id: config.vault_id.clone(),
        })
    }

    /// Whether local changes are waiting to be pushed: the current image
    /// hash differs from the last one the server accepted (crash-safe —
    /// computed from the actual persisted bytes, not an in-memory flag).
    pub fn sync_pending(&self) -> bool {
        match (&self.sync.config, &self.raw) {
            (Some(config), Some(raw)) => {
                config.last_pushed_hash.is_empty() || image_hash(raw) != config.last_pushed_hash
            }
            _ => false,
        }
    }

    /// The sync projection for [`crate::Snapshot`].
    pub fn sync_snapshot(&self) -> SyncSnapshot {
        SyncSnapshot {
            configured: self.sync.config.is_some(),
            state: if self.sync.error.is_some() {
                SyncState::Error
            } else if self.sync.phase.is_some() {
                SyncState::Syncing
            } else {
                SyncState::Idle
            },
            phase: self.sync.phase,
            pending: self.sync_pending(),
            last_synced_at: self.sync.last_synced_at,
            last_error: self.sync.error,
            conflicts: self.sync.conflicts.len(),
        }
    }

    /// The conflicts auto-resolved by the most recent merge (for the UI's
    /// conflict display). Carries ids and timestamps only, no secrets.
    pub fn sync_conflicts(&self) -> Vec<ConflictNote> {
        self.sync.conflicts.clone()
    }

    fn reset_sync_round(&mut self) {
        self.sync.abort_round();
        self.sync.error = None;
        self.sync.retry_at = None;
        self.sync.failures = 0;
        self.sync.manual = false;
        self.sync.next_sync_at = 0;
        self.sync.last_synced_at = None;
        self.sync.conflicts.clear();
    }

    /// Commit the synced version (and optionally the accepted image hash)
    /// to the persisted configuration.
    fn commit_sync_state(&mut self, version: u64, accepted: Option<&[u8]>) -> Result<(), Error> {
        if let Some(config) = self.sync.config.as_mut() {
            config.last_synced_version = version;
            if let Some(bytes) = accepted {
                config.last_pushed_hash = image_hash(bytes);
            }
        }
        self.sync.save_config()
    }
}

#[cfg(test)]
mod tests {
    use super::{ConflictKind, MergeResult, Side, merge};
    use crate::model::{Entry, Tombstone, VaultContent};

    fn entry(id: &str, updated_at: u64, password: &str) -> Entry {
        Entry {
            id: id.to_owned(),
            title: format!("title-{id}"),
            username: "user".to_owned(),
            password: password.to_owned(),
            urls: vec![],
            notes: String::new(),
            created_at: 1,
            updated_at,
        }
    }

    fn tomb(id: &str, deleted_at: u64) -> Tombstone {
        Tombstone {
            id: id.to_owned(),
            deleted_at,
        }
    }

    fn content(entries: Vec<Entry>, tombstones: Vec<Tombstone>) -> VaultContent {
        VaultContent {
            entries,
            tombstones,
        }
    }

    #[test]
    fn disjoint_ids_are_unioned_without_conflicts() {
        let local = content(vec![entry("a", 10, "pa")], vec![]);
        let remote = content(vec![entry("b", 20, "pb")], vec![tomb("c", 30)]);
        let result = merge(&local, &remote);
        assert_eq!(result.content.entries.len(), 2);
        assert_eq!(result.content.tombstones, vec![tomb("c", 30)]);
        assert!(result.conflicts.is_empty());
        // Canonical order: sorted by id.
        assert_eq!(result.content.entries[0].id, "a");
        assert_eq!(result.content.entries[1].id, "b");
    }

    #[test]
    fn newer_edit_wins_and_reports_the_conflict() {
        let local = content(vec![entry("a", 10, "old")], vec![]);
        let remote = content(vec![entry("a", 20, "new")], vec![]);
        let result = merge(&local, &remote);
        assert_eq!(result.content.entries[0].password, "new");
        assert_eq!(
            result.conflicts,
            vec![super::ConflictNote {
                entry_id: "a".to_owned(),
                kind: ConflictKind::EditEdit,
                winner: Side::Remote,
                at: 20,
            }]
        );
    }

    #[test]
    fn identical_edits_are_no_conflict() {
        let c = content(vec![entry("a", 10, "same")], vec![]);
        let result = merge(&c, &c);
        assert!(result.conflicts.is_empty());
        assert_eq!(result.content, c);
    }

    #[test]
    fn newer_delete_beats_older_edit() {
        let local = content(vec![entry("a", 10, "pw")], vec![]);
        let remote = content(vec![], vec![tomb("a", 20)]);
        let result = merge(&local, &remote);
        assert!(result.content.entries.is_empty());
        assert_eq!(result.content.tombstones, vec![tomb("a", 20)]);
        assert_eq!(result.conflicts[0].kind, ConflictKind::EditDelete);
        assert_eq!(result.conflicts[0].winner, Side::Remote);
        assert_eq!(result.conflicts[0].at, 20);
    }

    #[test]
    fn newer_edit_resurrects_over_older_delete() {
        let local = content(vec![], vec![tomb("a", 10)]);
        let remote = content(vec![entry("a", 20, "pw")], vec![]);
        let result = merge(&local, &remote);
        assert_eq!(result.content.entries, vec![entry("a", 20, "pw")]);
        assert!(result.content.tombstones.is_empty());
        assert_eq!(result.conflicts[0].kind, ConflictKind::EditDelete);
        assert_eq!(result.conflicts[0].winner, Side::Remote);
    }

    #[test]
    fn same_second_edit_tie_is_symmetric_and_deterministic() {
        let a = content(vec![entry("a", 10, "aaa")], vec![]);
        let b = content(vec![entry("a", 10, "bbb")], vec![]);
        let ab = merge(&a, &b);
        let ba = merge(&b, &a);
        // Both directions converge on the same content.
        assert_eq!(ab.content, ba.content);
        // The fixed field order picks "bbb" (password compares after
        // title/username, which are equal here).
        assert_eq!(ab.content.entries[0].password, "bbb");
        assert_eq!(ab.conflicts[0].kind, ConflictKind::EditEdit);
        assert_eq!(ab.conflicts[0].winner, Side::Remote);
        assert_eq!(ba.conflicts[0].winner, Side::Local);
    }

    #[test]
    fn same_second_delete_wins_over_edit() {
        let edit = content(vec![entry("a", 10, "pw")], vec![]);
        let del = content(vec![], vec![tomb("a", 10)]);
        for result in [merge(&edit, &del), merge(&del, &edit)] {
            assert!(result.content.entries.is_empty());
            assert_eq!(result.content.tombstones, vec![tomb("a", 10)]);
            assert_eq!(result.conflicts[0].kind, ConflictKind::EditDelete);
        }
    }

    #[test]
    fn tombstones_merge_to_the_newest_deletion() {
        let local = content(vec![], vec![tomb("a", 10)]);
        let remote = content(vec![], vec![tomb("a", 20)]);
        let result = merge(&local, &remote);
        assert_eq!(result.content.tombstones, vec![tomb("a", 20)]);
        assert!(result.conflicts.is_empty());
    }

    #[test]
    fn one_sided_records_are_kept_without_conflicts() {
        let local = content(vec![entry("a", 10, "pw")], vec![tomb("b", 5)]);
        let remote = content(vec![], vec![]);
        let result = merge(&local, &remote);
        assert_eq!(result.content, local);
        assert!(result.conflicts.is_empty());
    }

    #[test]
    fn merge_is_idempotent() {
        let c = content(
            vec![entry("a", 10, "pa"), entry("b", 20, "pb")],
            vec![tomb("c", 30)],
        );
        let once = merge(&c, &c);
        let twice: MergeResult = merge(&once.content, &c);
        assert_eq!(twice.content, c);
        assert!(once.conflicts.is_empty());
        assert!(twice.conflicts.is_empty());
    }

    #[test]
    fn multiple_conflicts_are_counted_and_sorted() {
        let local = content(
            vec![entry("b", 10, "old-b"), entry("a", 10, "old-a")],
            vec![],
        );
        let remote = content(
            vec![entry("a", 20, "new-a"), entry("b", 20, "new-b")],
            vec![],
        );
        let result = merge(&local, &remote);
        assert_eq!(result.conflicts.len(), 2);
        assert_eq!(result.conflicts[0].entry_id, "a");
        assert_eq!(result.conflicts[1].entry_id, "b");
        assert!(result.conflicts.iter().all(|c| c.winner == Side::Remote));
    }

    #[test]
    fn merged_content_keeps_only_the_winning_representation() {
        // A resurrection drops the losing tombstone; a later merge against
        // the same older tombstone still keeps the entry.
        let local = content(vec![], vec![tomb("a", 10)]);
        let remote = content(vec![entry("a", 20, "pw")], vec![]);
        let merged = merge(&local, &remote).content;
        let again = merge(&merged, &local).content;
        assert_eq!(again, merged);
    }

    // ---- slice ②: state machine (mock transport = direct result injection) ----

    use super::{
        SyncAction, SyncErrorKind, SyncFetchResult, SyncPushResult, SyncRotateResult, SyncState,
    };
    use crate::crypto::{self, NONCE_LEN, SALT_LEN, VEK_LEN};
    use crate::format::{self, TAG_LEN, VaultImage};
    use crate::{Core, EntryDraft, Error, KdfParams, MemoryStore, WrappedVek};
    use zeroize::Zeroizing;

    const PW: &str = "correct horse";

    fn vault_core() -> Core {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        core.create_vault(PW).unwrap();
        core
    }

    fn synced_core() -> Core {
        let mut core = vault_core();
        core.set_sync_store(Box::new(MemoryStore::new()));
        core.enable_sync("http://127.0.0.1:8080").unwrap();
        core
    }

    fn entry_draft(title: &str, password: &str) -> EntryDraft {
        EntryDraft {
            title: title.to_owned(),
            username: "user".to_owned(),
            password: password.to_owned(),
            urls: vec![format!("https://{title}.example.com")],
            notes: String::new(),
        }
    }

    /// Drive one full upload round against an empty server: fetch → NotFound
    /// → push(create) → Ok{1}. Returns the pushed blob.
    fn first_upload(core: &mut Core, now: u64) -> Vec<u8> {
        assert!(matches!(
            core.sync_tick(now),
            Some(SyncAction::Fetch { .. })
        ));
        let action = core
            .sync_fetched(now, SyncFetchResult::NotFound)
            .expect("push");
        let blob = match action {
            SyncAction::Push { if_match, blob, .. } => {
                assert_eq!(if_match, 0);
                blob
            }
            _ => panic!("expected push"),
        };
        assert!(
            core.sync_pushed(now, SyncPushResult::Ok { new_version: 1 })
                .is_none()
        );
        blob
    }

    /// A second core sharing the same vault (restored from the blob), unlocked.
    fn restored_core(blob: &[u8], version: u64, now: u64) -> Core {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        core.set_sync_store(Box::new(MemoryStore::new()));
        core.pair_sync("http://127.0.0.1:8080", "vid", "tok")
            .unwrap();
        assert!(matches!(
            core.sync_tick(now),
            Some(SyncAction::Fetch { .. })
        ));
        assert!(
            core.sync_fetched(
                now,
                SyncFetchResult::Ok {
                    version,
                    blob: blob.to_vec()
                }
            )
            .is_none()
        );
        core.unlock(PW).unwrap();
        core
    }

    /// Re-wrap the same VEK under a new password and reseal the content
    /// (simulates a master-password change on the remote device).
    fn reseal_with_password(blob: &[u8], vek: &[u8], password: &str) -> Vec<u8> {
        let image = VaultImage::parse(blob).unwrap();
        let key = Zeroizing::new(<[u8; VEK_LEN]>::try_from(vek).unwrap());
        let plaintext = crypto::decrypt_content(
            &key,
            &image.content_nonce,
            &image.content_ciphertext,
            &image.content_aad(),
        )
        .unwrap();
        let kdf = KdfParams::default();
        let salt = [0x55u8; SALT_LEN];
        let wrap_nonce = [0x66u8; NONCE_LEN];
        let kek = crypto::derive_kek(password, &salt, &kdf).unwrap();
        let ciphertext = crypto::wrap_vek(&kek, &key, &wrap_nonce).unwrap();
        let wrapped = WrappedVek {
            kdf,
            salt: salt.to_vec(),
            nonce: wrap_nonce.to_vec(),
            ciphertext,
        };
        let content_nonce = [0x77u8; NONCE_LEN];
        let header = format::header_bytes(2, &wrapped, &content_nonce, plaintext.len() + TAG_LEN);
        let content_ciphertext = crypto::encrypt_content(
            &key,
            &content_nonce,
            &plaintext,
            &format::content_aad(2, &header),
        )
        .unwrap();
        VaultImage {
            version: 2,
            wrapped,
            content_nonce: content_nonce.to_vec(),
            content_ciphertext,
        }
        .to_bytes()
    }

    #[test]
    fn enable_generates_pairing_and_first_upload() {
        let mut core = vault_core();
        core.add_entry(entry_draft("GitHub", "s3cret")).unwrap();
        core.set_sync_store(Box::new(MemoryStore::new()));
        let pairing = core.enable_sync("http://127.0.0.1:8080").unwrap();
        assert_eq!(pairing.vault_id.len(), 32);
        assert_eq!(pairing.token.len(), 64);
        assert!(core.snapshot().sync.configured);
        assert!(core.sync_pending());

        match core.sync_tick(1_000).unwrap() {
            SyncAction::Fetch {
                server_url,
                vault_id,
                token,
            } => {
                assert_eq!(server_url, pairing.server_url);
                assert_eq!(vault_id, pairing.vault_id);
                assert_eq!(token, pairing.token);
            }
            _ => panic!("expected fetch"),
        }
        match core.sync_fetched(1_000, SyncFetchResult::NotFound).unwrap() {
            SyncAction::Push { if_match, blob, .. } => {
                assert_eq!(if_match, 0);
                assert_eq!(blob, core.raw.clone().unwrap());
            }
            _ => panic!("expected push"),
        }
        assert!(
            core.sync_pushed(1_000, SyncPushResult::Ok { new_version: 1 })
                .is_none()
        );
        let sync = core.snapshot().sync;
        assert_eq!(sync.state, SyncState::Idle);
        assert!(!core.sync_pending());
        assert_eq!(sync.last_synced_at, Some(1_000));
        // Periodic interval: not due at +59, due at +60.
        assert!(core.sync_tick(1_059).is_none());
        assert!(core.sync_tick(1_060).is_some());
    }

    #[test]
    fn manual_and_pending_triggers_bypass_interval() {
        let mut core = synced_core();
        first_upload(&mut core, 1_000);
        assert!(core.sync_tick(1_001).is_none());
        core.sync_now();
        assert!(core.sync_tick(1_001).is_some());
        let blob = core.raw.clone().unwrap();
        assert!(
            core.sync_fetched(1_001, SyncFetchResult::Ok { version: 1, blob })
                .is_none()
        );
        // A local mutation makes it pending → the next tick syncs unasked.
        core.add_entry(entry_draft("GitLab", "pw")).unwrap();
        assert!(core.snapshot().sync.pending);
        assert!(core.sync_tick(1_002).is_some());
    }

    #[test]
    fn locked_with_vault_issues_no_network() {
        let mut core = synced_core();
        first_upload(&mut core, 1_000);
        core.lock();
        assert!(core.sync_tick(10_000).is_none());
        core.sync_now();
        assert!(core.sync_tick(10_000).is_none());
    }

    #[test]
    fn restore_then_clean_pull_adopts_remote_blob() {
        let mut a = synced_core();
        a.add_entry(entry_draft("GitHub", "s3cret")).unwrap();
        let blob1 = first_upload(&mut a, 1_000);

        // Second device restores from ciphertext while locked.
        let mut b = Core::new(Box::new(MemoryStore::new())).unwrap();
        b.set_sync_store(Box::new(MemoryStore::new()));
        b.pair_sync("http://127.0.0.1:8080", "vid", "tok").unwrap();
        assert!(b.sync_tick(1_500).is_some());
        assert!(
            b.sync_fetched(
                1_500,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone()
                }
            )
            .is_none()
        );
        assert!(b.has_vault());
        assert!(b.snapshot().is_locked);
        assert!(!b.sync_pending());
        b.unlock(PW).unwrap();
        assert_eq!(b.snapshot().item_count, 1);

        // a adds and pushes v2.
        a.add_entry(entry_draft("GitLab", "other")).unwrap();
        assert!(a.sync_tick(2_000).is_some());
        match a
            .sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone(),
                },
            )
            .unwrap()
        {
            SyncAction::Push { if_match, .. } => assert_eq!(if_match, 1),
            _ => panic!("expected push"),
        }
        assert!(
            a.sync_pushed(2_000, SyncPushResult::Ok { new_version: 2 })
                .is_none()
        );
        let blob2 = a.raw.clone().unwrap();

        // b pulls v2 while clean: adopts byte-for-byte, no redundant push.
        assert!(b.sync_tick(2_000).is_some());
        assert!(
            b.sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 2,
                    blob: blob2.clone()
                }
            )
            .is_none()
        );
        assert_eq!(b.raw.clone().unwrap(), blob2);
        assert_eq!(b.snapshot().item_count, 2);
        assert!(!b.sync_pending());
        assert_eq!(b.snapshot().sync.state, SyncState::Idle);
    }

    #[test]
    fn local_pending_merges_and_pushes() {
        let mut a = synced_core();
        a.add_entry(entry_draft("GitHub", "s3cret")).unwrap();
        let blob1 = first_upload(&mut a, 1_000);
        let mut b = restored_core(&blob1, 1, 1_500);

        b.add_entry(entry_draft("Bank", "local-pw")).unwrap();
        a.add_entry(entry_draft("GitLab", "remote-pw")).unwrap();
        assert!(a.sync_tick(2_000).is_some());
        let blob2 = match a
            .sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone(),
                },
            )
            .unwrap()
        {
            SyncAction::Push { blob, .. } => blob,
            _ => panic!("expected push"),
        };
        assert!(
            a.sync_pushed(2_000, SyncPushResult::Ok { new_version: 2 })
                .is_none()
        );

        // b pulls v2: the merge keeps both new entries, then pushes.
        assert!(b.sync_tick(2_000).is_some());
        let push_blob = match b
            .sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 2,
                    blob: blob2,
                },
            )
            .unwrap()
        {
            SyncAction::Push { if_match, blob, .. } => {
                assert_eq!(if_match, 2);
                blob
            }
            _ => panic!("expected push"),
        };
        let mut check = Core::from_image(Box::new(MemoryStore::new()), push_blob).unwrap();
        check.unlock(PW).unwrap();
        assert_eq!(check.snapshot().item_count, 3);
        assert!(
            b.sync_pushed(2_000, SyncPushResult::Ok { new_version: 3 })
                .is_none()
        );
        assert!(!b.sync_pending());
        assert_eq!(b.snapshot().sync.conflicts, 0);
    }

    #[test]
    fn divergent_edits_report_conflict() {
        let mut a = synced_core();
        let id = a.add_entry(entry_draft("GitHub", "original")).unwrap();
        let blob1 = first_upload(&mut a, 1_000);
        let mut b = restored_core(&blob1, 1, 1_500);

        let mut ea = a.entry(&id).unwrap();
        ea.password = "aaa-remote".to_owned();
        a.update_entry(ea).unwrap();
        let mut eb = b.entry(&id).unwrap();
        eb.password = "bbb-local".to_owned();
        b.update_entry(eb).unwrap();

        assert!(a.sync_tick(2_000).is_some());
        let blob2 = match a
            .sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone(),
                },
            )
            .unwrap()
        {
            SyncAction::Push { blob, .. } => blob,
            _ => panic!("expected push"),
        };
        assert!(
            a.sync_pushed(2_000, SyncPushResult::Ok { new_version: 2 })
                .is_none()
        );

        assert!(b.sync_tick(2_000).is_some());
        assert!(matches!(
            b.sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 2,
                    blob: blob2
                }
            ),
            Some(SyncAction::Push { .. })
        ));
        assert_eq!(b.snapshot().sync.conflicts, 1);
        let notes = b.sync_conflicts();
        assert_eq!(notes[0].entry_id, id);
        assert_eq!(notes[0].kind, ConflictKind::EditEdit);
        // The winner is deterministic (newer timestamp, or field order on a
        // same-second tie); either edit is acceptable, never the original.
        let winner = b.entry(&id).unwrap().password;
        assert!(winner == "aaa-remote" || winner == "bbb-local");
    }

    #[test]
    fn cas_conflict_retries_then_succeeds() {
        let mut a = synced_core();
        a.add_entry(entry_draft("GitHub", "pw")).unwrap();
        let blob1 = first_upload(&mut a, 1_000);
        let mut b = restored_core(&blob1, 1, 1_500);
        b.add_entry(entry_draft("Bank", "local")).unwrap();

        assert!(b.sync_tick(2_000).is_some());
        assert!(matches!(
            b.sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone()
                }
            ),
            Some(SyncAction::Push { if_match: 1, .. })
        ));
        // The server moved to 2 meanwhile: re-pull.
        assert!(matches!(
            b.sync_pushed(2_000, SyncPushResult::Conflict { current_version: 2 }),
            Some(SyncAction::Fetch { .. })
        ));
        a.add_entry(entry_draft("GitLab", "remote")).unwrap();
        assert!(a.sync_tick(2_000).is_some());
        let blob2 = match a
            .sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone(),
                },
            )
            .unwrap()
        {
            SyncAction::Push { blob, .. } => blob,
            _ => panic!("expected push"),
        };
        assert!(
            a.sync_pushed(2_000, SyncPushResult::Ok { new_version: 2 })
                .is_none()
        );

        assert!(matches!(
            b.sync_fetched(
                2_001,
                SyncFetchResult::Ok {
                    version: 2,
                    blob: blob2
                }
            ),
            Some(SyncAction::Push { if_match: 2, .. })
        ));
        assert!(
            b.sync_pushed(2_001, SyncPushResult::Ok { new_version: 3 })
                .is_none()
        );
        assert_eq!(b.snapshot().sync.state, SyncState::Idle);
        assert!(!b.sync_pending());
    }

    #[test]
    fn cas_conflict_exhaustion_backs_off() {
        let mut core = synced_core();
        core.add_entry(entry_draft("GitHub", "pw")).unwrap();
        let blob1 = first_upload(&mut core, 1_000);
        core.add_entry(entry_draft("Bank", "pw2")).unwrap();

        assert!(core.sync_tick(2_000).is_some());
        assert!(matches!(
            core.sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone()
                }
            ),
            Some(SyncAction::Push { .. })
        ));
        for v in 2..=3u64 {
            assert!(matches!(
                core.sync_pushed(2_000, SyncPushResult::Conflict { current_version: v }),
                Some(SyncAction::Fetch { .. })
            ));
            assert!(matches!(
                core.sync_fetched(
                    2_000,
                    SyncFetchResult::Ok {
                        version: v,
                        blob: blob1.clone()
                    }
                ),
                Some(SyncAction::Push { .. })
            ));
        }
        // The third conflict exhausts the bounded retries.
        assert!(
            core.sync_pushed(2_000, SyncPushResult::Conflict { current_version: 4 })
                .is_none()
        );
        let sync = core.snapshot().sync;
        assert_eq!(sync.state, SyncState::Error);
        assert_eq!(sync.last_error, Some(SyncErrorKind::Conflict));
        assert!(core.sync_tick(2_029).is_none());
        assert!(core.sync_tick(2_030).is_some());
    }

    #[test]
    fn rollback_offer_is_rejected_and_pinned() {
        let mut core = synced_core();
        core.add_entry(entry_draft("GitHub", "pw")).unwrap();
        let blob1 = first_upload(&mut core, 1_000);
        // A clean pull at version 5 advances the pin.
        assert!(core.sync_tick(1_100).is_some());
        assert!(
            core.sync_fetched(
                1_100,
                SyncFetchResult::Ok {
                    version: 5,
                    blob: blob1.clone()
                }
            )
            .is_none()
        );
        let before = core.raw.clone().unwrap();

        assert!(core.sync_tick(1_200).is_some());
        assert!(
            core.sync_fetched(
                1_200,
                SyncFetchResult::Ok {
                    version: 3,
                    blob: blob1.clone()
                }
            )
            .is_none()
        );
        assert_eq!(
            core.snapshot().sync.last_error,
            Some(SyncErrorKind::Rollback)
        );
        assert_eq!(core.raw.clone().unwrap(), before);
        // No auto-retry for rollback; manual sync re-attempts.
        assert!(core.sync_tick(100_000).is_none());
        core.sync_now();
        assert!(core.sync_tick(100_000).is_some());
    }

    #[test]
    fn remote_vek_mismatch_is_rejected() {
        let mut core = synced_core();
        core.add_entry(entry_draft("GitHub", "pw")).unwrap();
        let blob1 = first_upload(&mut core, 1_000);
        let mut other = vault_core(); // a different VEK
        other.add_entry(entry_draft("Evil", "pw")).unwrap();
        let other_blob = other.raw.clone().unwrap();

        assert!(core.sync_tick(1_100).is_some());
        assert!(
            core.sync_fetched(
                1_100,
                SyncFetchResult::Ok {
                    version: 9,
                    blob: other_blob
                }
            )
            .is_none()
        );
        assert_eq!(
            core.snapshot().sync.last_error,
            Some(SyncErrorKind::RemoteInvalid)
        );
        assert_eq!(core.raw.clone().unwrap(), blob1);
        assert_eq!(core.snapshot().item_count, 1);
        assert!(core.sync_tick(100_000).is_none());
    }

    #[test]
    fn auth_error_waits_for_user_action() {
        let mut core = synced_core();
        assert!(core.sync_tick(1_000).is_some());
        assert!(
            core.sync_fetched(1_000, SyncFetchResult::Err(SyncErrorKind::Auth))
                .is_none()
        );
        assert_eq!(core.snapshot().sync.last_error, Some(SyncErrorKind::Auth));
        assert!(core.sync_tick(100_000).is_none());
        core.sync_now();
        assert!(core.sync_tick(100_000).is_some());
    }

    #[test]
    fn network_backoff_doubles_and_resets() {
        let mut core = synced_core();
        assert!(core.sync_tick(1_000).is_some());
        core.sync_fetched(1_000, SyncFetchResult::Err(SyncErrorKind::Network));
        assert!(core.sync_tick(1_029).is_none());
        assert!(core.sync_tick(1_030).is_some());
        core.sync_fetched(1_030, SyncFetchResult::Err(SyncErrorKind::Network));
        assert!(core.sync_tick(1_089).is_none());
        assert!(core.sync_tick(1_090).is_some());
        // Success resets the backoff.
        core.sync_fetched(1_090, SyncFetchResult::NotFound);
        core.sync_pushed(1_090, SyncPushResult::Ok { new_version: 1 });
        assert!(core.sync_tick(1_150).is_some());
        core.sync_fetched(1_150, SyncFetchResult::Err(SyncErrorKind::Network));
        assert!(core.sync_tick(1_179).is_none());
        assert!(core.sync_tick(1_180).is_some());
    }

    #[test]
    fn pairing_guards_and_disable() {
        let mut empty = Core::new(Box::new(MemoryStore::new())).unwrap();
        empty.set_sync_store(Box::new(MemoryStore::new()));
        assert_eq!(empty.enable_sync("http://x"), Err(Error::NoVault));
        empty.pair_sync("http://x", "vid", "tok").unwrap();
        assert!(empty.snapshot().sync.configured);
        empty.disable_sync().unwrap();
        assert!(!empty.snapshot().sync.configured);
        assert!(empty.sync_tick(1_000).is_none());

        let mut core = synced_core();
        assert_eq!(
            core.pair_sync("http://x", "v", "t"),
            Err(Error::VaultExists)
        );
        core.disable_sync().unwrap();
        assert!(!core.snapshot().sync.configured);
        assert!(core.sync_tick(1_000).is_none());
        assert!(core.has_vault());
    }

    #[test]
    fn mid_round_lock_aborts_and_late_results_are_ignored() {
        let mut core = synced_core();
        core.add_entry(entry_draft("GitHub", "pw")).unwrap();
        assert!(core.sync_tick(1_000).is_some());
        core.lock();
        let blob = core.raw.clone().unwrap();
        assert!(
            core.sync_fetched(1_001, SyncFetchResult::Ok { version: 1, blob })
                .is_none()
        );
        assert!(
            core.sync_pushed(1_001, SyncPushResult::Ok { new_version: 1 })
                .is_none()
        );
        core.unlock(PW).unwrap();
        assert!(core.sync_tick(1_002).is_some());
    }

    #[test]
    fn merge_adopts_remote_wrapped_vek() {
        let mut a = synced_core();
        a.add_entry(entry_draft("GitHub", "pw")).unwrap();
        let blob1 = first_upload(&mut a, 1_000);
        let mut b = restored_core(&blob1, 1, 1_500);
        b.add_entry(entry_draft("Bank", "local")).unwrap(); // force merge-push

        // a changes the master password: same VEK, new wrap, reseal.
        let vek = a.export_vek().unwrap();
        let blob2 = reseal_with_password(&blob1, &vek, "new-password");
        assert!(b.sync_tick(2_000).is_some());
        assert!(matches!(
            b.sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 2,
                    blob: blob2
                }
            ),
            Some(SyncAction::Push { if_match: 2, .. })
        ));
        assert!(
            b.sync_pushed(2_000, SyncPushResult::Ok { new_version: 3 })
                .is_none()
        );
        // b now unwraps with the NEW password; the old one fails.
        b.lock();
        assert_eq!(b.unlock(PW), Err(Error::InvalidPassword));
        b.unlock("new-password").unwrap();
        assert_eq!(b.snapshot().item_count, 2);
    }

    #[test]
    fn password_change_propagates_to_other_device() {
        let mut a = synced_core();
        a.add_entry(entry_draft("GitHub", "s3cret")).unwrap();
        let blob1 = first_upload(&mut a, 1_000);
        let mut b = restored_core(&blob1, 1, 1_500);

        // a changes the master password: content unchanged, wrap refreshed,
        // so the pending-hash check drives a direct push (no adopt path).
        a.change_master_password(PW, "new horse").unwrap();
        assert!(a.sync_pending());
        assert!(matches!(a.sync_tick(2_000), Some(SyncAction::Fetch { .. })));
        let action = a
            .sync_fetched(
                2_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: blob1.clone(),
                },
            )
            .expect("push");
        let blob2 = match action {
            SyncAction::Push { if_match, blob, .. } => {
                assert_eq!(if_match, 1);
                blob
            }
            _ => panic!("expected push"),
        };
        assert_ne!(blob2, blob1);
        assert!(
            a.sync_pushed(2_000, SyncPushResult::Ok { new_version: 2 })
                .is_none()
        );

        // b pulls v2 while clean: adopts the new wrap byte-for-byte.
        assert!(matches!(b.sync_tick(3_000), Some(SyncAction::Fetch { .. })));
        assert!(
            b.sync_fetched(
                3_000,
                SyncFetchResult::Ok {
                    version: 2,
                    blob: blob2
                }
            )
            .is_none()
        );
        b.lock();
        assert_eq!(b.unlock(PW), Err(Error::InvalidPassword));
        b.unlock("new horse").unwrap();
        assert_eq!(b.snapshot().item_count, 1);
        // The VEK never changed: both devices still share it.
        assert_eq!(a.export_vek().unwrap(), b.export_vek().unwrap());
    }

    #[test]
    fn unconfigured_core_never_syncs() {
        let mut core = vault_core();
        assert!(!core.snapshot().sync.configured);
        assert!(core.sync_tick(1_000).is_none());
        core.sync_now();
        assert!(core.sync_tick(1_000).is_none());
    }

    #[test]
    fn restore_rejects_corrupt_blob() {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        core.set_sync_store(Box::new(MemoryStore::new()));
        core.pair_sync("http://x", "v", "t").unwrap();
        assert!(core.sync_tick(1_000).is_some());
        assert!(
            core.sync_fetched(
                1_000,
                SyncFetchResult::Ok {
                    version: 1,
                    blob: b"junk".to_vec()
                }
            )
            .is_none()
        );
        assert_eq!(
            core.snapshot().sync.last_error,
            Some(SyncErrorKind::RemoteInvalid)
        );
        assert!(!core.has_vault());
    }

    #[test]
    fn paired_empty_device_not_found_errors() {
        let mut core = Core::new(Box::new(MemoryStore::new())).unwrap();
        core.set_sync_store(Box::new(MemoryStore::new()));
        core.pair_sync("http://x", "v", "t").unwrap();
        assert!(core.sync_tick(1_000).is_some());
        assert!(
            core.sync_fetched(1_000, SyncFetchResult::NotFound)
                .is_none()
        );
        assert_eq!(
            core.snapshot().sync.last_error,
            Some(SyncErrorKind::NotFound)
        );
    }

    #[test]
    fn stale_results_are_ignored() {
        let mut core = synced_core();
        assert!(
            core.sync_pushed(1_000, SyncPushResult::Ok { new_version: 1 })
                .is_none()
        );
        assert!(
            core.sync_fetched(1_000, SyncFetchResult::NotFound)
                .is_none()
        );
        assert_eq!(core.snapshot().sync.state, SyncState::Idle);
    }

    #[test]
    fn content_equality_ignores_order() {
        // Regression: the clean-pull adopt path must not depend on random
        // id ordering (merge sorts by id; a remote blob keeps insertion
        // order). Vec equality here was a CI flake.
        let e1 = entry("a", 10, "pa");
        let e2 = entry("b", 20, "pb");
        let c1 = content(vec![e1.clone(), e2.clone()], vec![tomb("c", 30)]);
        let c2 = content(vec![e2.clone(), e1.clone()], vec![tomb("c", 30)]);
        assert!(super::same_content(&c1, &c2));
        assert!(!super::same_content(
            &c1,
            &content(vec![entry("a", 10, "different")], vec![])
        ));
        // Duplicate ids must not collapse into equal maps.
        let dup = content(vec![e1.clone(), e1], vec![]);
        assert!(!super::same_content(
            &dup,
            &content(vec![entry("a", 10, "pa")], vec![])
        ));
    }

    // ---- slice ④: token rotation ----

    #[test]
    fn rotate_roundtrip_swaps_token() {
        let mut core = synced_core();
        first_upload(&mut core, 1_000);
        // Capture the old token from a clean pull round.
        let old_token = match core.sync_tick(1_100).unwrap() {
            SyncAction::Fetch { token, .. } => token,
            _ => panic!("expected fetch"),
        };
        let blob = core.raw.clone().unwrap();
        assert!(
            core.sync_fetched(1_100, SyncFetchResult::Ok { version: 1, blob })
                .is_none()
        );

        let pairing = core.rotate_token().unwrap();
        assert_ne!(pairing.token, old_token);
        assert_eq!(pairing.token.len(), 64);
        match core.sync_tick(1_101).unwrap() {
            SyncAction::RotateToken {
                token,
                new_token_hash,
                ..
            } => {
                assert_eq!(token, old_token);
                assert_eq!(new_token_hash, super::image_hash(pairing.token.as_bytes()));
            }
            _ => panic!("expected rotate"),
        }
        core.sync_rotated(1_101, SyncRotateResult::Ok);
        assert_eq!(core.snapshot().sync.state, SyncState::Idle);
        // The next round authenticates with the NEW token.
        core.sync_now();
        match core.sync_tick(1_102).unwrap() {
            SyncAction::Fetch { token, .. } => assert_eq!(token, pairing.token),
            _ => panic!("expected fetch"),
        }
    }

    #[test]
    fn rotate_failure_keeps_old_token() {
        let mut core = synced_core();
        first_upload(&mut core, 1_000);
        let pairing = core.rotate_token().unwrap();
        assert!(matches!(
            core.sync_tick(1_100),
            Some(SyncAction::RotateToken { .. })
        ));
        core.sync_rotated(1_100, SyncRotateResult::Err(SyncErrorKind::Auth));
        assert_eq!(core.snapshot().sync.last_error, Some(SyncErrorKind::Auth));
        // Rotation canceled: a manual round fetches with the OLD token.
        core.sync_now();
        match core.sync_tick(1_101).unwrap() {
            SyncAction::Fetch { token, .. } => assert_ne!(token, pairing.token),
            _ => panic!("expected fetch"),
        }
    }

    #[test]
    fn rotate_requires_unlock_and_config() {
        let mut core = synced_core();
        core.lock();
        assert_eq!(core.rotate_token(), Err(Error::Locked));
        let mut plain = vault_core();
        assert_eq!(plain.rotate_token(), Err(Error::Locked));
    }

    #[test]
    fn lock_cancels_pending_rotate() {
        let mut core = synced_core();
        first_upload(&mut core, 1_000);
        core.rotate_token().unwrap();
        core.lock();
        core.unlock(PW).unwrap();
        assert!(matches!(
            core.sync_tick(1_100),
            Some(SyncAction::Fetch { .. })
        ));
    }

    #[test]
    fn config_view_hides_token() {
        let mut core = vault_core();
        assert!(core.sync_config_view().is_none());
        core.set_sync_store(Box::new(MemoryStore::new()));
        let pairing = core.enable_sync("http://127.0.0.1:8080").unwrap();
        let view = core.sync_config_view().unwrap();
        assert_eq!(view.server_url, pairing.server_url);
        assert_eq!(view.vault_id, pairing.vault_id);
        core.disable_sync().unwrap();
        assert!(core.sync_config_view().is_none());
    }
}
