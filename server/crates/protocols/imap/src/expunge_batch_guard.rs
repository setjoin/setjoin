//! Bounded UID EXPUNGE for one writable selection. Supply fresh effective
//! rights, flags and protection state from the same locked folder snapshot.
//! Recheck them atomically at purge time if the locks are released.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
use crate::expunge_vanished_plan::{LiveMessage, Selection, Snapshot, MAX_ROWS};
use crate::idle_notify::FolderKey;
use crate::qresync_plan::{Checkpoint, Fetch};
use crate::shared_namespace::{Grant, Permission};

/// Even an uncompressed VANISHED set of ten-digit UIDs fits one line.
pub const MAX_BATCH_UIDS: usize = 4_096;
const MAX_GRANT_ENTRIES: usize = 32;
const MAX_MODSEQ: u64 = i64::MAX as u64;

#[derive(Clone, Copy, Debug)]
pub struct Message {
    pub live: LiveMessage,
    /// One-based position before any removals, including undeleted messages.
    pub sequence: u32,
    pub legal_hold: bool,
    pub compliance_locked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    AccessDenied,
    ReadOnly,
    StaleCheckpoint,
    InvalidSequence,
    InvalidUidSet,
    InvalidLimit,
    LimitExceeded,
    Protected,
    UnexpectedRemoval,
    AllocationFailed,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Batch {
    key: FolderKey,
    checkpoint: Checkpoint,
    qresync: bool,
    targets: Vec<Fetch>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Removals {
    /// UIDs for VANISHED without EARLIER.
    Vanished(Vec<u32>),
    /// One-based positions after accounting for preceding removals.
    Expunge(Vec<u32>),
}

fn uid(token: &str) -> Result<u32, Error> {
    if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidUidSet);
    }
    token.parse().map_err(|_| Error::InvalidUidSet)
}

fn requested_uids(set: &str, limit: usize) -> Result<Vec<u32>, Error> {
    if set.len() > MAX_LINE {
        return Err(Error::LimitExceeded);
    }
    let mut uids = Vec::new();
    for part in set.split(',') {
        let (first, last) = match part.split_once(':') {
            Some((a, b)) => (uid(a)?, uid(b)?),
            None => {
                let single = uid(part)?;
                (single, single)
            }
        };
        // Charge every occurrence before expansion, including overlaps and
        // missing UIDs. Each token costs at least one slot.
        let width = last
            .checked_sub(first)
            .ok_or(Error::InvalidUidSet)?
            .checked_add(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::LimitExceeded)?;
        if uids.len().checked_add(width).is_none_or(|n| n > limit) {
            return Err(Error::LimitExceeded);
        }
        uids.try_reserve(width)
            .map_err(|_| Error::AllocationFailed)?;
        uids.extend(first..=last);
    }
    uids.sort_unstable();
    uids.dedup();
    Ok(uids)
}

/// Accept explicit decimal UIDs and ascending inclusive ranges only. Supply
/// all live rows in sequence order. Missing UIDs and messages without
/// `\Deleted` are ignored. A protected target rejects the entire command.
pub fn plan_uid_expunge(
    selected: Selection,
    current: Snapshot<'_>,
    messages: &[Message],
    uid_set: &str,
    max_uids: usize,
) -> Result<Batch, Error> {
    if !(1..=MAX_BATCH_UIDS).contains(&max_uids) {
        return Err(Error::InvalidLimit);
    }
    let Snapshot {
        key,
        checkpoint,
        grant,
    } = current;
    if selected.key != key || key.user_id <= 0 || key.mailbox_id <= 0 || key.tag_id <= 0 {
        return Err(Error::InvalidScope);
    }
    let Grant::Active(rights) = grant else {
        return Err(Error::AccessDenied);
    };
    if rights.len() > MAX_GRANT_ENTRIES
        || !rights.contains(&Permission::Read)
        || !rights.contains(&Permission::Expunge)
    {
        return Err(Error::AccessDenied);
    }
    if selected.read_only {
        return Err(Error::ReadOnly);
    }
    if checkpoint != selected.checkpoint
        || checkpoint.uid_validity == 0
        || !(1..=MAX_MODSEQ).contains(&checkpoint.highest_modseq)
    {
        return Err(Error::StaleCheckpoint);
    }
    if messages.len() > MAX_ROWS {
        return Err(Error::LimitExceeded);
    }
    let requested = requested_uids(uid_set, max_uids)?;
    let mut targets = Vec::new();
    targets
        .try_reserve(requested.len().min(messages.len()))
        .map_err(|_| Error::AllocationFailed)?;
    let (mut previous_uid, mut previous_sequence) = (0, 0);
    for message in messages {
        let row = message.live.row;
        if row.key != key {
            return Err(Error::InvalidScope);
        }
        let uid = row.value.uid;
        let modseq = row.value.modseq;
        if row.uid_validity != checkpoint.uid_validity
            || modseq == 0
            || modseq > checkpoint.highest_modseq
        {
            return Err(Error::StaleCheckpoint);
        }
        let sequence = message.sequence;
        if uid <= previous_uid || sequence.checked_sub(1) != Some(previous_sequence) {
            return Err(Error::InvalidSequence);
        }
        (previous_uid, previous_sequence) = (uid, sequence);
        if !message.live.deleted || requested.binary_search(&uid).is_err() {
            continue;
        }
        if message.legal_hold || message.compliance_locked {
            return Err(Error::Protected);
        }
        targets.push(Fetch {
            sequence,
            uid,
            modseq,
        });
    }
    if !targets.is_empty() && checkpoint.highest_modseq == MAX_MODSEQ {
        return Err(Error::StaleCheckpoint);
    }
    Ok(Batch {
        key,
        checkpoint,
        qresync: selected.qresync_enabled,
        targets,
    })
}

impl Batch {
    /// Unique purge candidates in UID order, with their original positions.
    pub fn targets(&self) -> &[Fetch] {
        &self.targets
    }

    /// Consume the batch only after a known commit. Require a sorted, unique
    /// subset of the planned UIDs. A message retained by the reducer must
    /// neither appear in VANISHED nor shift subsequent EXPUNGE positions.
    pub fn committed(
        self,
        key: FolderKey,
        after: Checkpoint,
        removed: &[u32],
    ) -> Result<Removals, Error> {
        if key != self.key {
            return Err(Error::InvalidScope);
        }
        let before = self.checkpoint.highest_modseq;
        let valid_state = if removed.is_empty() {
            after.highest_modseq == before
        } else {
            after.highest_modseq > before && after.highest_modseq <= MAX_MODSEQ
        };
        if after.uid_validity != self.checkpoint.uid_validity || !valid_state {
            return Err(Error::StaleCheckpoint);
        }
        if removed.len() > self.targets.len() {
            return Err(Error::UnexpectedRemoval);
        }
        let mut values = Vec::new();
        values
            .try_reserve(removed.len())
            .map_err(|_| Error::AllocationFailed)?;
        let mut candidates = self.targets.into_iter();
        for &uid in removed {
            let target = candidates
                .find(|target| target.uid >= uid)
                .filter(|target| target.uid == uid)
                .ok_or(Error::UnexpectedRemoval)?;
            let value = if self.qresync {
                uid
            } else {
                let gone = u32::try_from(values.len()).map_err(|_| Error::LimitExceeded)?;
                target
                    .sequence
                    .checked_sub(gone)
                    .filter(|&n| n > 0)
                    .ok_or(Error::InvalidSequence)?
            };
            values.push(value);
        }
        Ok(if self.qresync {
            Removals::Vanished(values)
        } else {
            Removals::Expunge(values)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::expunge_vanished_plan::UidRow;
    use crate::qresync_plan::UidModSeq;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Permission::{Administer, Expunge, Read, SetDeleted};

    const KEY: FolderKey = FolderKey {
        user_id: 1,
        mailbox_id: 2,
        tag_id: 3,
    };
    const NOW: Snapshot<'static> = Snapshot {
        key: KEY,
        checkpoint: Checkpoint {
            uid_validity: 5,
            highest_modseq: 8,
        },
        grant: Grant::Active(&[Read, Expunge]),
    };
    const SELECTED: Selection = Selection {
        key: KEY,
        checkpoint: NOW.checkpoint,
        read_only: false,
        qresync_enabled: false,
    };
    const AFTER: Checkpoint = Checkpoint {
        highest_modseq: 9,
        ..NOW.checkpoint
    };

    fn message(sequence: u32, uid: u32) -> Message {
        Message {
            live: LiveMessage {
                row: UidRow {
                    key: KEY,
                    uid_validity: NOW.checkpoint.uid_validity,
                    value: UidModSeq { uid, modseq: 7 },
                },
                deleted: true,
            },
            sequence,
            legal_hold: false,
            compliance_locked: false,
        }
    }

    fn plan(messages: &[Message], set: &str) -> Result<Batch, Error> {
        plan_uid_expunge(SELECTED, NOW, messages, set, MAX_BATCH_UIDS)
    }

    #[test]
    fn overlaps_missing_uids_and_undeleted_rows_do_not_add_targets() -> Result<(), Error> {
        let mut kept = message(2, 8);
        kept.live.deleted = false;
        let rows = [message(1, 4), kept, message(3, 9), message(4, u32::MAX)];
        let batch = plan(&rows, "9,4:8,7:9,4294967294:4294967295,4")?;
        assert_eq!(
            batch
                .targets()
                .iter()
                .map(|t| (t.uid, t.sequence))
                .collect::<Vec<_>>(),
            [(4, 1), (9, 3), (u32::MAX, 4)]
        );
        let empty = plan(&rows, "5:8")?;
        assert!(empty.targets().is_empty());
        assert_eq!(
            empty.committed(KEY, NOW.checkpoint, &[]),
            Ok(Removals::Expunge(vec![]))
        );
        Ok(())
    }

    #[test]
    fn reject_malformed_sets_in_full() {
        for set in [
            "",
            "0",
            "01",
            "1,0",
            "1:0",
            "0:1",
            "3:2",
            "1:2:3",
            "1:",
            ":1",
            "1,",
            ",1",
            "1,,2",
            "1:*",
            "-1",
            "+1",
            "1, 2",
            "1,4294967296",
            "1:4294967296",
            "1\r\n",
            "1\0",
            "1\u{202e}",
            "1\u{2066}",
            "1\u{2028}",
            "1\u{2029}",
            "１",
        ] {
            assert_eq!(
                plan(&[message(1, 1)], set),
                Err(Error::InvalidUidSet),
                "{set:?}"
            );
        }
    }

    #[test]
    fn charge_duplicates_and_full_width_ranges_before_filtering() {
        let limited = |set, max| plan_uid_expunge(SELECTED, NOW, &[], set, max);
        for max in [0, MAX_BATCH_UIDS + 1, usize::MAX] {
            assert_eq!(limited("1", max), Err(Error::InvalidLimit));
        }
        assert!(limited("2,1:2", 3).is_ok());
        for set in ["1:3", "2,1:2", "1,1,1", "1:4294967295"] {
            assert_eq!(limited(set, 2), Err(Error::LimitExceeded));
        }
        assert_eq!(
            requested_uids("1:4096", MAX_BATCH_UIDS).map(|v| v.len()),
            Ok(MAX_BATCH_UIDS)
        );
        assert_eq!(plan(&[], "1:4097"), Err(Error::LimitExceeded));
        assert_eq!(
            plan(&[], &"1".repeat(MAX_LINE + 1)),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            plan(&vec![message(1, 1); MAX_ROWS + 1], "1"),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn fresh_explicit_read_and_expunge_required_before_parsing_or_no_op() {
        let stripped = evaluate(DelegateRole::Owner.grant(), "-e");
        let oversized = [Read; MAX_GRANT_ENTRIES + 1];
        for grant in [
            Grant::Revoked,
            Grant::Active(&[Expunge]),
            Grant::Active(&[Read, SetDeleted, Administer]),
            stripped.as_grant(),
            Grant::Active(&oversized),
        ] {
            let current = Snapshot { grant, ..NOW };
            for set in ["", "1"] {
                assert_eq!(
                    plan_uid_expunge(SELECTED, current, &[], set, 1),
                    Err(Error::AccessDenied)
                );
            }
        }
        let examine = Selection {
            read_only: true,
            ..SELECTED
        };
        assert_eq!(
            plan_uid_expunge(examine, NOW, &[], "1", 1),
            Err(Error::ReadOnly)
        );
    }

    #[test]
    fn reject_stale_or_foreign_snapshots_even_without_matches() {
        let other = FolderKey { tag_id: 4, ..KEY };
        let current = Snapshot { key: other, ..NOW };
        assert_eq!(
            plan_uid_expunge(SELECTED, current, &[], "1", 1),
            Err(Error::InvalidScope)
        );
        let invalid = FolderKey { user_id: 0, ..KEY };
        let selected = Selection {
            key: invalid,
            ..SELECTED
        };
        let current = Snapshot {
            key: invalid,
            ..NOW
        };
        assert_eq!(
            plan_uid_expunge(selected, current, &[], "1", 1),
            Err(Error::InvalidScope)
        );
        for checkpoint in [
            AFTER,
            Checkpoint {
                uid_validity: 6,
                ..NOW.checkpoint
            },
        ] {
            let current = Snapshot { checkpoint, ..NOW };
            assert_eq!(
                plan_uid_expunge(SELECTED, current, &[], "1", 1),
                Err(Error::StaleCheckpoint)
            );
        }
        let mut bad = message(2, 9);
        bad.live.deleted = false;
        bad.live.row.key = other;
        assert_eq!(plan(&[message(1, 1), bad], "1"), Err(Error::InvalidScope));
        bad.live.row.key = KEY;
        bad.live.row.value.modseq = 9;
        assert_eq!(
            plan(&[message(1, 1), bad], "1"),
            Err(Error::StaleCheckpoint)
        );
    }

    #[test]
    fn bigint_ceiling_allows_only_no_ops_and_bounds_commit_evidence() -> Result<(), Error> {
        let at = |highest_modseq| Checkpoint {
            highest_modseq,
            ..NOW.checkpoint
        };
        let batch = |highest, set: &str| {
            let checkpoint = at(highest);
            plan_uid_expunge(
                Selection {
                    checkpoint,
                    ..SELECTED
                },
                Snapshot { checkpoint, ..NOW },
                &[message(1, 7)],
                set,
                1,
            )
        };
        let ceiling = i64::MAX as u64;
        assert_eq!(batch(ceiling, "7"), Err(Error::StaleCheckpoint));
        assert!(batch(ceiling, "8")?.targets().is_empty());
        assert_eq!(batch(ceiling + 1, "8"), Err(Error::StaleCheckpoint));
        assert_eq!(
            batch(ceiling - 1, "7")?.committed(KEY, at(ceiling), &[7]),
            Ok(Removals::Expunge(vec![1]))
        );
        assert_eq!(
            batch(ceiling - 1, "7")?.committed(KEY, at(ceiling + 1), &[7]),
            Err(Error::StaleCheckpoint)
        );
        Ok(())
    }

    #[test]
    fn either_protection_vetoes_the_whole_batch_but_only_for_targets() {
        let first = message(1, 7);
        for protected in [
            Message {
                legal_hold: true,
                ..message(2, 8)
            },
            Message {
                compliance_locked: true,
                ..message(2, 8)
            },
        ] {
            assert_eq!(plan(&[first, protected], "7:8"), Err(Error::Protected));
            assert!(plan(&[first, protected], "7").is_ok());
        }
    }

    #[test]
    fn no_reused_missing_or_zero_positions_or_uids() {
        for bad in [
            message(0, 9),
            message(1, 9),
            message(3, 9),
            message(2, 0),
            message(2, 7),
            message(2, 6),
        ] {
            assert_eq!(
                plan(&[message(1, 7), bad], "7"),
                Err(Error::InvalidSequence)
            );
        }
    }

    #[test]
    fn only_committed_removals_shift_sequences_and_qresync_uses_uids() -> Result<(), Error> {
        let rows = [message(1, 7), message(2, 8), message(3, 9), message(4, 12)];
        let removed = [7, 9, 12];
        let batch = plan(&rows, "7:12")?;
        assert_eq!(
            batch.committed(KEY, AFTER, &removed),
            Ok(Removals::Expunge(vec![1, 2, 2]))
        );
        let selected = Selection {
            qresync_enabled: true,
            ..SELECTED
        };
        let batch = plan_uid_expunge(selected, NOW, &rows, "7:12", 6)?;
        assert_eq!(
            batch.committed(KEY, AFTER, &removed),
            Ok(Removals::Vanished(removed.to_vec()))
        );
        Ok(())
    }

    #[test]
    fn reject_ambiguous_vanished_evidence() -> Result<(), Error> {
        let rows = [message(1, 7), message(2, 8), message(3, 9)];
        let batch = || plan(&rows, "7,9");
        for removed in [[7, 7], [9, 7], [7, 8], [0, 9]] {
            assert_eq!(
                batch()?.committed(KEY, AFTER, &removed),
                Err(Error::UnexpectedRemoval)
            );
        }
        assert_eq!(
            batch()?.committed(KEY, NOW.checkpoint, &[7]),
            Err(Error::StaleCheckpoint)
        );
        assert_eq!(
            batch()?.committed(KEY, AFTER, &[]),
            Err(Error::StaleCheckpoint)
        );
        let other = FolderKey {
            mailbox_id: 3,
            ..KEY
        };
        assert_eq!(
            batch()?.committed(other, AFTER, &[7]),
            Err(Error::InvalidScope)
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0008),
            ..ProptestConfig::default()
        })]

        #[test]
        fn overlapping_ranges_match_a_set_at_the_exact_budget(
            spans in proptest::collection::vec((1u32..=128, 0u32..=15), 1..32),
        ) {
            let mut expected = std::collections::BTreeSet::new();
            let mut count = 0;
            let mut parts = Vec::new();
            for (first, offset) in spans {
                let last = first + offset;
                expected.extend(first..=last);
                count += offset as usize + 1;
                parts.push(format!("{first}:{last}"));
            }
            let set = parts.join(",");
            prop_assert_eq!(requested_uids(&set, count), Ok(expected.into_iter().collect()));
            prop_assert_eq!(requested_uids(&set, count - 1), Err(Error::LimitExceeded));
        }
    }
}
