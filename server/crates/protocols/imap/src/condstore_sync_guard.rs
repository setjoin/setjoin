//! RFC 7162 conditional flag operations on resolved, live message targets.
//! Supply fresh rights and rows from one selected folder in sequence order.
//! For STORE, hold the locks through evaluation and commit, or atomically
//! recheck scope, rights, checkpoint and row versions before writing. Only
//! committed versions may be sent in FETCH replies, including for .SILENT.
//!
//! This guard requires a coherent snapshot within PostgreSQL's signed bigint
//! range. A future watermark may belong to a different snapshot, so reject
//! it even if FETCH would return nothing or STORE would match every row.
//! Zero is only supported as the UNCHANGEDSINCE conflict sentinel.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::expunge_vanished_plan::{Selection, UidRow};
use crate::idle_notify::FolderKey;
use crate::multiappend_batch_plan::{MAX_FLAGS, MAX_FLAG_BYTES};
use crate::qresync_plan::{Checkpoint, Fetch};
use crate::shared_namespace::Permission;
use std::collections::BTreeSet;

/// Even an uncompressed MODIFIED set of ten-digit numbers fits one line.
pub const MAX_TARGETS: usize = 4096;
const MAX_MODSEQ: u64 = i64::MAX as u64;
const SYSTEM: [&str; 5] = [r"\Seen", r"\Answered", r"\Flagged", r"\Draft", r"\Deleted"];

#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    pub row: UidRow,
    /// One-based position in the full folder, before resolving the target set.
    pub sequence: u32,
    pub flags: &'a [&'a str],
}

#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub key: FolderKey,
    pub checkpoint: Checkpoint,
    pub rights: &'a EffectiveRights,
    /// Trusted mailbox policy. An empty list permits only system flags.
    pub allowed_keywords: &'a [&'a str],
    pub targets: &'a [Message<'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    Uid,
    Sequence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Add,
    Remove,
    Replace,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Update<'a> {
    pub before: Fetch,
    /// Complete replacement in canonical system and policy spelling.
    pub flags: BTreeSet<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct StorePlan<'a> {
    pub key: FolderKey,
    pub checkpoint: Checkpoint,
    /// Lower bound for every changed row's new MODSEQ. The reducer owns
    /// allocation. With no writes the mailbox retains its current value.
    pub minimum_highest_modseq: u64,
    pub updates: Vec<Update<'a>>,
    pub unchanged: Vec<Fetch>,
    /// MODIFIED identifiers in the command's address space, in ascending order.
    pub modified: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    AccessDenied,
    ReadOnly,
    InvalidUidValidity,
    InvalidModSeq,
    ModSeqExhausted,
    InvalidOrder,
    UnexpectedUpdates,
    InvalidFlag,
    LimitExceeded,
}

fn validate_scope(key: FolderKey, expected: FolderKey) -> Result<(), Error> {
    if key != expected || key.user_id <= 0 || key.mailbox_id <= 0 || key.tag_id <= 0 {
        return Err(Error::InvalidScope);
    }
    Ok(())
}

impl StorePlan<'_> {
    /// Check the reducer's result before commit. Supply exactly the updated
    /// rows in plan order. Several rows can share a transaction's MODSEQ.
    pub fn validate_versions(
        &self,
        key: FolderKey,
        after: Checkpoint,
        written: &[UidRow],
    ) -> Result<(), Error> {
        validate_scope(self.key, key)?;
        if after.uid_validity == 0 || after.uid_validity != self.checkpoint.uid_validity {
            return Err(Error::InvalidUidValidity);
        }
        if written.len() != self.updates.len() || written.len() > MAX_TARGETS {
            return Err(Error::UnexpectedUpdates);
        }
        let highest = after.highest_modseq;
        if self.minimum_highest_modseq == 0
            || !(self.minimum_highest_modseq..=MAX_MODSEQ).contains(&highest)
            || (!written.is_empty()
                && self.minimum_highest_modseq <= self.checkpoint.highest_modseq)
            || (written.is_empty() && highest != self.checkpoint.highest_modseq)
        {
            return Err(Error::InvalidModSeq);
        }
        let mut previous_uid = 0;
        for (update, row) in self.updates.iter().zip(written) {
            if update.before.uid <= previous_uid {
                return Err(Error::InvalidOrder);
            }
            previous_uid = update.before.uid;
            if row.key != key {
                return Err(Error::InvalidScope);
            }
            if row.uid_validity != after.uid_validity {
                return Err(Error::InvalidUidValidity);
            }
            if row.value.uid != update.before.uid {
                return Err(Error::UnexpectedUpdates);
            }
            if !(self.minimum_highest_modseq..=highest).contains(&row.value.modseq) {
                return Err(Error::InvalidModSeq);
            }
        }
        Ok(())
    }
}

impl<'a> Snapshot<'a> {
    fn validate(&self, selected: Selection, since: u64) -> Result<(), Error> {
        validate_scope(self.key, selected.key)?;
        if !self.rights.allows(Permission::Read) {
            return Err(Error::AccessDenied);
        }
        let current = self.checkpoint;
        let cached = selected.checkpoint;
        if current.uid_validity == 0 || current.uid_validity != cached.uid_validity {
            return Err(Error::InvalidUidValidity);
        }
        if cached.highest_modseq == 0
            || cached.highest_modseq > current.highest_modseq
            || current.highest_modseq > MAX_MODSEQ
            || since > current.highest_modseq
        {
            return Err(Error::InvalidModSeq);
        }
        if self.targets.len() > MAX_TARGETS || self.allowed_keywords.len() > MAX_FLAGS {
            return Err(Error::LimitExceeded);
        }
        let mut keywords = self.allowed_keywords;
        while let Some((flag, rest)) = keywords.split_first() {
            if flag.is_empty()
                || flag.len() > MAX_FLAG_BYTES
                || !flag
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
                || rest.iter().any(|other| flag.eq_ignore_ascii_case(other))
            {
                return Err(Error::InvalidFlag);
            }
            keywords = rest;
        }
        Ok(())
    }

    fn flags(&self, raw: &[&str]) -> Result<BTreeSet<&'a str>, Error> {
        // Reject duplicates after case folding on both sides of the operation.
        // Silently collapsing them could mask an inconsistent stored flag set.
        if raw.len() > MAX_FLAGS {
            return Err(Error::LimitExceeded);
        }
        let mut flags = BTreeSet::new();
        for name in raw {
            if name.len() > MAX_FLAG_BYTES {
                return Err(Error::InvalidFlag);
            }
            let canonical = SYSTEM
                .iter()
                .chain(self.allowed_keywords)
                .copied()
                .find(|flag| flag.eq_ignore_ascii_case(name))
                .ok_or(Error::InvalidFlag)?;
            if !flags.insert(canonical) {
                return Err(Error::InvalidFlag);
            }
        }
        Ok(flags)
    }

    /// Check excluded rows too. UID gaps may exceed sequence gaps after
    /// expunges. MODSEQs need not be ordered by UID.
    fn visit(
        &self,
        mut accept: impl FnMut(Fetch, BTreeSet<&'a str>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let (mut last_uid, mut last_sequence) = (0, 0);
        for message in self.targets {
            let row = message.row;
            if row.key != self.key {
                return Err(Error::InvalidScope);
            }
            if row.uid_validity != self.checkpoint.uid_validity {
                return Err(Error::InvalidUidValidity);
            }
            let uid = row.value.uid;
            let sequence = message.sequence;
            let gap = sequence
                .checked_sub(last_sequence)
                .ok_or(Error::InvalidOrder)?;
            if gap == 0 || uid.checked_sub(last_uid).ok_or(Error::InvalidOrder)? < gap {
                return Err(Error::InvalidOrder);
            }
            (last_uid, last_sequence) = (uid, sequence);
            let modseq = row.value.modseq;
            if modseq == 0 || modseq > self.checkpoint.highest_modseq {
                return Err(Error::InvalidModSeq);
            }
            accept(
                Fetch {
                    sequence,
                    uid,
                    modseq,
                },
                self.flags(message.flags)?,
            )?;
        }
        Ok(())
    }

    /// FETCH CHANGEDSINCE selects the open-closed interval (since, highest].
    pub fn changed_since(&self, selected: Selection, since: u64) -> Result<Vec<Fetch>, Error> {
        self.validate(selected, since)?;
        if since == 0 {
            return Err(Error::InvalidModSeq);
        }
        let mut changed = Vec::new();
        self.visit(|message, _| {
            if message.modseq > since {
                changed.push(message);
            }
            Ok(())
        })?;
        Ok(changed)
    }

    /// STORE UNCHANGEDSINCE accepts equality. Zero is a STORE-only sentinel
    /// that conflicts with every live row, never a valid stored MODSEQ.
    pub fn unchanged_since(
        &self,
        selected: Selection,
        since: u64,
        addressing: Addressing,
        operation: Operation,
        flags: &[&str],
    ) -> Result<StorePlan<'a>, Error> {
        self.validate(selected, since)?;
        if selected.read_only {
            return Err(Error::ReadOnly);
        }
        let requested = self.flags(flags)?;
        self.check_write(&requested)?;
        let mut plan = StorePlan {
            key: self.key,
            checkpoint: self.checkpoint,
            minimum_highest_modseq: self.checkpoint.highest_modseq,
            updates: Vec::new(),
            unchanged: Vec::new(),
            modified: Vec::new(),
        };
        self.visit(|before, mut current| {
            if before.modseq > since {
                plan.modified.push(match addressing {
                    Addressing::Uid => before.uid,
                    Addressing::Sequence => before.sequence,
                });
                return Ok(());
            }
            let original_len = current.len();
            let changed = match operation {
                Operation::Add => {
                    current.extend(requested.iter().copied());
                    current.len() != original_len
                }
                Operation::Remove => {
                    current.retain(|flag| !requested.contains(flag));
                    current.len() != original_len
                }
                Operation::Replace => {
                    // FLAGS also clears omitted flags, including \Seen and \Deleted.
                    // Require rights over the entire old and new sets, even
                    // when a protected flag would retain its current value.
                    self.check_write(&current)?;
                    let different = current != requested;
                    current.clone_from(&requested);
                    different
                }
            };
            if current.len() > MAX_FLAGS {
                return Err(Error::LimitExceeded);
            }
            if changed {
                plan.updates.push(Update {
                    before,
                    flags: current,
                });
            } else {
                plan.unchanged.push(before);
            }
            Ok(())
        })?;
        if !plan.updates.is_empty() {
            plan.minimum_highest_modseq = self
                .checkpoint
                .highest_modseq
                .checked_add(1)
                .filter(|&next| next <= MAX_MODSEQ)
                .ok_or(Error::ModSeqExhausted)?;
        }
        Ok(plan)
    }

    fn check_write(&self, flags: &BTreeSet<&str>) -> Result<(), Error> {
        for &flag in flags {
            let required = match flag {
                r"\Seen" => Permission::SetSeen,
                r"\Deleted" => Permission::SetDeleted,
                _ => Permission::WriteFlags,
            };
            if !self.rights.allows(required) {
                return Err(Error::AccessDenied);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::qresync_plan::UidModSeq;

    const KEY: FolderKey = FolderKey {
        user_id: 1,
        mailbox_id: 2,
        tag_id: 3,
    };
    const SELECTED: Selection = Selection {
        key: KEY,
        checkpoint: Checkpoint {
            uid_validity: 17,
            highest_modseq: 5,
        },
        read_only: false,
        qresync_enabled: false,
    };

    fn message<'a>(sequence: u32, uid: u32, modseq: u64, flags: &'a [&'a str]) -> Message<'a> {
        Message {
            row: UidRow {
                key: KEY,
                uid_validity: 17,
                value: UidModSeq { uid, modseq },
            },
            sequence,
            flags,
        }
    }

    fn snapshot<'a>(rights: &'a EffectiveRights, targets: &'a [Message<'a>]) -> Snapshot<'a> {
        Snapshot {
            key: KEY,
            checkpoint: Checkpoint {
                uid_validity: 17,
                highest_modseq: 10,
            },
            rights,
            allowed_keywords: &["Project", "$Forwarded"],
            targets,
        }
    }

    #[test]
    fn mixed_batch_partitions_at_equality_and_preserves_original_addresses() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let rows = [
            message(2, 11, 5, &[r"\Draft"]),
            message(4, 19, 10, &[r"\Seen"]),
            message(5, 20, 6, &[]),
            message(8, 25, 3, &[r"\SEEN", "PROJECT"]),
        ];
        let now = snapshot(&rights, &rows);
        let changed = now.changed_since(SELECTED, 5).unwrap();
        assert_eq!(
            changed,
            [
                Fetch {
                    sequence: 4,
                    uid: 19,
                    modseq: 10
                },
                Fetch {
                    sequence: 5,
                    uid: 20,
                    modseq: 6
                },
            ]
        );
        assert!(now.changed_since(SELECTED, 10).unwrap().is_empty());
        for (mode, expected) in [(Addressing::Uid, [19, 20]), (Addressing::Sequence, [4, 5])] {
            let plan = now
                .unchanged_since(SELECTED, 5, mode, Operation::Add, &[r"\seen", "project"])
                .unwrap();
            assert_eq!(plan.modified, expected);
            assert_eq!(
                plan.unchanged,
                [Fetch {
                    sequence: 8,
                    uid: 25,
                    modseq: 3
                }]
            );
            assert_eq!(
                plan.updates,
                [Update {
                    before: Fetch {
                        sequence: 2,
                        uid: 11,
                        modseq: 5
                    },
                    flags: BTreeSet::from([r"\Draft", r"\Seen", "Project"]),
                }]
            );
            assert_eq!(plan.checkpoint, now.checkpoint);
            assert_eq!(plan.minimum_highest_modseq, 11);
        }
    }

    #[test]
    fn remove_and_replace_produce_complete_canonical_flag_sets() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let rows = [message(1, 10, 5, &[r"\Seen", "Project", r"\Deleted"])];
        let now = snapshot(&rights, &rows);
        for (operation, request, expected) in [
            (
                Operation::Remove,
                &[r"\deleted", "PROJECT"][..],
                BTreeSet::from([r"\Seen"]),
            ),
            (
                Operation::Replace,
                &[r"\answered", r"\FLAGGED", "$forwarded"][..],
                BTreeSet::from([r"\Answered", r"\Flagged", "$Forwarded"]),
            ),
            (Operation::Replace, &[][..], BTreeSet::new()),
        ] {
            let plan = now
                .unchanged_since(SELECTED, 5, Addressing::Uid, operation, request)
                .unwrap();
            assert_eq!(plan.updates.len(), 1);
            assert_eq!(plan.updates[0].flags, expected);
        }
    }

    #[test]
    fn only_actual_changes_need_a_new_modseq_and_conflict_precedes_no_op() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let rows = [message(1, u32::MAX, 5, &[r"\Seen"])];
        let mut now = snapshot(&rights, &rows);
        now.checkpoint.highest_modseq = MAX_MODSEQ;
        let add = |since, flag| {
            now.unchanged_since(SELECTED, since, Addressing::Uid, Operation::Add, &[flag])
        };
        for since in [0, 4] {
            let plan = add(since, r"\Seen").unwrap();
            assert_eq!(plan.modified, [u32::MAX]);
            assert!(plan.updates.is_empty() && plan.unchanged.is_empty());
            assert_eq!(plan.minimum_highest_modseq, MAX_MODSEQ);
        }
        let noop = add(5, r"\seen").unwrap();
        assert_eq!(noop.unchanged.len(), 1);
        assert_eq!(noop.minimum_highest_modseq, MAX_MODSEQ);
        assert_eq!(noop.validate_versions(KEY, now.checkpoint, &[]), Ok(()));
        assert_eq!(add(5, r"\Flagged"), Err(Error::ModSeqExhausted));
    }

    #[test]
    fn written_versions_must_cover_exactly_the_updates_and_advance_the_mailbox() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let rows = [
            message(1, 7, 5, &[]),
            message(2, 9, 3, &[]),
            message(3, 10, 8, &[]),
        ];
        let plan = snapshot(&rights, &rows)
            .unchanged_since(SELECTED, 5, Addressing::Uid, Operation::Add, &[r"\Seen"])
            .unwrap();
        let after = Checkpoint {
            highest_modseq: 12,
            ..plan.checkpoint
        };
        let first = message(1, 7, 12, &[]).row;
        let second = message(2, 9, 12, &[]).row;
        let check = |written: &[UidRow]| plan.validate_versions(KEY, after, written);
        assert_eq!(check(&[first, second]), Ok(()));
        assert_eq!(check(&[first]), Err(Error::UnexpectedUpdates));
        assert_eq!(check(&[first, first]), Err(Error::UnexpectedUpdates));
        assert_eq!(check(&[first, rows[2].row]), Err(Error::UnexpectedUpdates));
        assert_eq!(
            plan.validate_versions(KEY, plan.checkpoint, &[first, second]),
            Err(Error::InvalidModSeq)
        );
        for version in [0, 3, 10, 13] {
            assert_eq!(
                check(&[first, message(2, 9, version, &[]).row]),
                Err(Error::InvalidModSeq)
            );
        }
        let foreign = FolderKey { tag_id: 4, ..KEY };
        assert_eq!(
            check(&[
                first,
                UidRow {
                    key: foreign,
                    ..second
                }
            ]),
            Err(Error::InvalidScope)
        );
        assert_eq!(
            check(&[
                first,
                UidRow {
                    uid_validity: 18,
                    ..second
                }
            ]),
            Err(Error::InvalidUidValidity)
        );
    }

    #[test]
    fn matching_written_rows_cannot_legitimize_an_invalid_public_plan() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let rows = [message(1, 7, 5, &[]), message(2, 9, 3, &[])];
        let mut plan = snapshot(&rights, &rows).unchanged_since(
            SELECTED,
            5,
            Addressing::Uid,
            Operation::Add,
            &[r"\Seen"],
        )?;
        let after = Checkpoint {
            highest_modseq: plan.minimum_highest_modseq,
            ..plan.checkpoint
        };
        let mut written = rows.map(|mut message| {
            message.row.value.modseq = after.highest_modseq;
            message.row
        });
        for minimum in [0, 9, plan.checkpoint.highest_modseq] {
            plan.minimum_highest_modseq = minimum;
            assert_eq!(
                plan.validate_versions(KEY, after, &written),
                Err(Error::InvalidModSeq)
            );
        }
        plan.minimum_highest_modseq = after.highest_modseq;
        for uid in [0, 9, 10] {
            plan.updates[0].before.uid = uid;
            written[0].value.uid = uid;
            assert_eq!(
                plan.validate_versions(KEY, after, &written),
                Err(Error::InvalidOrder)
            );
        }
        Ok(())
    }

    #[test]
    fn matching_invalid_scope_or_uid_validity_fails_even_without_writes() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let mut plan = snapshot(&rights, &[]).unchanged_since(
            SELECTED,
            5,
            Addressing::Uid,
            Operation::Add,
            &[r"\Seen"],
        )?;
        for key in [
            FolderKey { user_id: 0, ..KEY },
            FolderKey {
                mailbox_id: -1,
                ..KEY
            },
            FolderKey { tag_id: 0, ..KEY },
        ] {
            plan.key = key;
            assert_eq!(
                plan.validate_versions(key, plan.checkpoint, &[]),
                Err(Error::InvalidScope)
            );
        }
        plan.key = KEY;
        plan.checkpoint.uid_validity = 0;
        assert_eq!(
            plan.validate_versions(KEY, plan.checkpoint, &[]),
            Err(Error::InvalidUidValidity)
        );
        Ok(())
    }

    #[test]
    fn invalid_watermarks_and_stale_uid_validity_fail_closed() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let now = snapshot(&rights, &[]);
        for since in [0, 11, u64::MAX] {
            assert_eq!(
                now.changed_since(SELECTED, since),
                Err(Error::InvalidModSeq)
            );
        }
        assert_eq!(
            now.unchanged_since(SELECTED, 11, Addressing::Uid, Operation::Replace, &[]),
            Err(Error::InvalidModSeq)
        );
        for (cached, current) in [(0, 10), (5, 0), (11, 10), (5, MAX_MODSEQ + 1)] {
            let mut selected = SELECTED;
            selected.checkpoint.highest_modseq = cached;
            let mut invalid = now;
            invalid.checkpoint.highest_modseq = current;
            assert_eq!(
                invalid.changed_since(selected, 1),
                Err(Error::InvalidModSeq)
            );
        }
        for validity in [0, 18] {
            let mut invalid = now;
            invalid.checkpoint.uid_validity = validity;
            assert_eq!(
                invalid.changed_since(SELECTED, 1),
                Err(Error::InvalidUidValidity)
            );
        }
    }

    #[test]
    fn bad_late_rows_invalidate_both_results_even_when_excluded() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let first = message(1, 7, 5, &[]);
        let last = message(2, 9, 8, &[]);
        let check = |bad, error| {
            let rows = [first, bad];
            let now = snapshot(&rights, &rows);
            assert_eq!(now.changed_since(SELECTED, 10), Err(error));
            assert_eq!(
                now.unchanged_since(SELECTED, 5, Addressing::Uid, Operation::Add, &[r"\Seen"]),
                Err(error)
            );
        };
        for key in [
            FolderKey { user_id: 2, ..KEY },
            FolderKey {
                mailbox_id: 1,
                ..KEY
            },
            FolderKey { tag_id: 4, ..KEY },
        ] {
            let mut foreign = last;
            foreign.row.key = key;
            check(foreign, Error::InvalidScope);
            let now = snapshot(&rights, &[]);
            assert_eq!(
                now.changed_since(Selection { key, ..SELECTED }, 1),
                Err(Error::InvalidScope)
            );
        }
        let mut stale = last;
        stale.row.uid_validity = 18;
        check(stale, Error::InvalidUidValidity);
        for version in [0, 11] {
            check(message(2, 9, version, &[]), Error::InvalidModSeq);
        }
        for (seq, uid) in [(0, 9), (1, 9), (2, 0), (2, 7), (2, 6), (4, 9)] {
            check(message(seq, uid, 8, &[]), Error::InvalidOrder);
        }
        check(message(2, 9, 8, &[r"\Recent"]), Error::InvalidFlag);
    }

    #[test]
    fn flag_policy_rejects_unknown_atoms_duplicates_and_system_injection() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let now = snapshot(&rights, &[]);
        let long = "x".repeat(MAX_FLAG_BYTES + 1);
        for bad in [
            "",
            "two words",
            "a\r\n",
            "a\0",
            "é",
            "x]",
            "a*",
            "(",
            r"\*",
            r"\Recent",
            &long,
        ] {
            let policy = [bad];
            let invalid = Snapshot {
                allowed_keywords: &policy,
                ..now
            };
            assert_eq!(invalid.changed_since(SELECTED, 1), Err(Error::InvalidFlag));
        }
        for request in [
            &["Other"][..],
            &[r"\Recent"],
            &[r"\Seen", r"\SEEN"],
            &["Project", "project"],
        ] {
            assert_eq!(
                now.unchanged_since(SELECTED, 5, Addressing::Uid, Operation::Add, request),
                Err(Error::InvalidFlag)
            );
        }
        for policy in [&["Project", "project"][..], &[r"\Seen"]] {
            let invalid = Snapshot {
                allowed_keywords: policy,
                ..now
            };
            assert_eq!(invalid.changed_since(SELECTED, 1), Err(Error::InvalidFlag));
        }
    }

    #[test]
    fn read_only_revocation_and_implicit_removals_respect_current_acl() {
        let rows = [message(1, 8, 5, &[r"\Seen", r"\Deleted", "Project"])];
        let reader = evaluate(DelegateRole::Reviewer.grant(), "");
        let now = snapshot(&reader, &rows);
        let examine = Selection {
            read_only: true,
            ..SELECTED
        };
        assert_eq!(now.changed_since(examine, 4).unwrap().len(), 1);
        assert_eq!(
            now.unchanged_since(examine, 5, Addressing::Uid, Operation::Replace, &[]),
            Err(Error::ReadOnly)
        );
        for (negative, flag) in [("-s", r"\Seen"), ("-t", r"\Deleted"), ("-w", "Project")] {
            let rights = evaluate(DelegateRole::Owner.grant(), negative);
            let now = snapshot(&rights, &rows);
            for (op, request) in [(Operation::Remove, &[flag][..]), (Operation::Replace, &[])] {
                assert_eq!(
                    now.unchanged_since(SELECTED, 5, Addressing::Uid, op, request),
                    Err(Error::AccessDenied)
                );
            }
        }
        let revoked = EffectiveRights::default();
        assert_eq!(
            snapshot(&revoked, &rows).changed_since(SELECTED, 1),
            Err(Error::AccessDenied)
        );
    }

    #[test]
    fn bound_targets_policy_requests_and_resulting_flag_sets() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let large = vec![message(1, 1, 1, &[]); MAX_TARGETS + 1];
        assert_eq!(
            snapshot(&rights, &large).changed_since(SELECTED, 1),
            Err(Error::LimitExceeded)
        );
        let keywords: Vec<_> = (0..MAX_FLAGS).map(|n| format!("k{n}")).collect();
        let names: Vec<_> = keywords.iter().map(String::as_str).collect();
        let rows = [Message {
            flags: &names,
            ..message(1, 1, 1, &[])
        }];
        let now = Snapshot {
            allowed_keywords: &names,
            ..snapshot(&rights, &rows)
        };
        let oversized = ["a"; MAX_FLAGS + 1];
        for request in [&oversized[..], &[r"\Seen"]] {
            assert_eq!(
                now.unchanged_since(SELECTED, 5, Addressing::Uid, Operation::Add, request),
                Err(Error::LimitExceeded)
            );
        }
        let invalid = Snapshot {
            allowed_keywords: &oversized,
            ..now
        };
        assert_eq!(
            invalid.changed_since(SELECTED, 1),
            Err(Error::LimitExceeded)
        );
    }
}
