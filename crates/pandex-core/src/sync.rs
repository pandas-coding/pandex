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

use crate::model::{Entry, Tombstone, VaultContent};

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
}
