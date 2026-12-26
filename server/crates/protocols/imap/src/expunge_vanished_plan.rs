//! Pure RFC 7162 history and RFC 4315 UID EXPUNGE planning.
//! The caller supplies authenticated folder keys, fresh grants and committed
//! rows in strictly increasing UID order. Resolve wildcards and normalize
//! client sequence sets before passing inclusive ranges to this module.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
use crate::idle_notify::FolderKey;
use crate::qresync_plan::{Checkpoint, UidModSeq};
use crate::shared_namespace::{Grant, Permission};

pub const MAX_ROWS: usize = 65_536;
/// Applies to the input UID set and to the coalesced result independently.
pub const MAX_RANGES: usize = 4_096;
const MAX_GRANT_ENTRIES: usize = 32;
const EARLIER: &str = "* VANISHED (EARLIER) ";

/// The session's observed checkpoint, or the client's cached checkpoint
/// for resynchronization. Read-only selections can still receive history.
#[derive(Clone, Copy, Debug)]
pub struct Selection {
    pub key: FolderKey,
    pub checkpoint: Checkpoint,
    pub read_only: bool,
    pub qresync_enabled: bool,
}

/// Current state and effective rights for this exact folder and principal.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub key: FolderKey,
    pub checkpoint: Checkpoint,
    pub grant: Grant<'a>,
}

#[derive(Clone, Copy, Debug)]
pub struct UidRow {
    pub key: FolderKey,
    pub uid_validity: u32,
    pub value: UidModSeq,
}

#[derive(Clone, Copy, Debug)]
pub struct LiveMessage {
    pub row: UidRow,
    pub deleted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UidRange {
    pub first: u32,
    pub last: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ExpungePlan {
    pub key: FolderKey,
    pub checkpoint: Checkpoint,
    /// Candidate UIDs only. Held messages may survive the actual purge.
    pub targets: Vec<UidRange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    AccessDenied,
    ReadOnly,
    QresyncNotEnabled,
    InvalidUidValidity,
    InvalidModSeq,
    StaleCheckpoint,
    MissingHistory,
    InvalidRange,
    InvalidUidOrder,
    LimitExceeded,
    LineTooLong,
}

impl<'a> Snapshot<'a> {
    fn validate(self, selected: Selection) -> Result<&'a [Permission], Error> {
        if self.key != selected.key
            || self.key.user_id <= 0
            || self.key.mailbox_id <= 0
            || self.key.tag_id <= 0
        {
            return Err(Error::InvalidScope);
        }
        let Grant::Active(rights) = self.grant else {
            return Err(Error::AccessDenied);
        };
        if rights.len() > MAX_GRANT_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        if !rights.contains(&Permission::Read) {
            return Err(Error::AccessDenied);
        }
        let cached = selected.checkpoint;
        if cached.uid_validity == 0 || self.checkpoint.uid_validity == 0 {
            return Err(Error::InvalidUidValidity);
        }
        if cached.highest_modseq == 0 || self.checkpoint.highest_modseq == 0 {
            return Err(Error::InvalidModSeq);
        }
        if cached.uid_validity != self.checkpoint.uid_validity
            || cached.highest_modseq > self.checkpoint.highest_modseq
        {
            return Err(Error::StaleCheckpoint);
        }
        Ok(rights)
    }

    /// Walk the two sorted streams once. Validate even excluded rows so
    /// a mixed snapshot cannot yield a partial plan or a successful no-op.
    fn select(
        self,
        rows: impl ExactSizeIterator<Item = (UidRow, bool)>,
        filter: Option<&[UidRange]>,
    ) -> Result<Vec<UidRange>, Error> {
        if rows.len() > MAX_ROWS {
            return Err(Error::LimitExceeded);
        }
        let ranges = filter.map(coalesce_ranges).transpose()?;
        let mut remaining = ranges.iter().flatten().peekable();
        let mut out = Vec::new();
        let mut previous = 0;
        for (row, eligible) in rows {
            if row.key != self.key {
                return Err(Error::InvalidScope);
            }
            if row.uid_validity != self.checkpoint.uid_validity {
                return Err(Error::InvalidUidValidity);
            }
            let UidModSeq { uid, modseq } = row.value;
            if uid <= previous {
                return Err(Error::InvalidUidOrder);
            }
            previous = uid;
            if modseq == 0 || modseq > self.checkpoint.highest_modseq {
                return Err(Error::InvalidModSeq);
            }
            while remaining.peek().is_some_and(|r| r.last < uid) {
                remaining.next();
            }
            if eligible && (ranges.is_none() || remaining.peek().is_some_and(|r| r.first <= uid)) {
                append_range(
                    &mut out,
                    UidRange {
                        first: uid,
                        last: uid,
                    },
                )?;
            }
        }
        Ok(out)
    }
}

/// Merge adjacent spans without enumerating even a full-width UID set.
/// Reversed, overlapping, duplicate and out-of-order inputs are errors.
pub fn coalesce_ranges(input: &[UidRange]) -> Result<Vec<UidRange>, Error> {
    if input.len() > MAX_RANGES {
        return Err(Error::LimitExceeded);
    }
    let mut out = Vec::new();
    for &range in input {
        append_range(&mut out, range)?;
    }
    Ok(out)
}

fn append_range(out: &mut Vec<UidRange>, range: UidRange) -> Result<(), Error> {
    if range.first == 0 || range.last < range.first {
        return Err(Error::InvalidRange);
    }
    if let Some(prev) = out.last_mut() {
        if range.first <= prev.last {
            return Err(Error::InvalidRange);
        }
        if prev.last.checked_add(1) == Some(range.first) {
            prev.last = range.last;
            return Ok(());
        }
    }
    if out.len() >= MAX_RANGES {
        return Err(Error::LimitExceeded);
    }
    out.push(range);
    Ok(())
}

/// Plan complete CRLF-terminated lines for expunges in (cached, current].
/// Missing or truncated history must be supplied as None and fails closed.
/// An omitted known UID set includes all UIDs. The line budget includes
/// the prefix and CRLF and cannot exceed the listener's 64 KiB limit.
pub fn plan_vanished_earlier(
    selected: Selection,
    current: Snapshot<'_>,
    history: Option<&[UidRow]>,
    known_uids: Option<&[UidRange]>,
    line_bytes: usize,
) -> Result<Vec<String>, Error> {
    current.validate(selected)?;
    if !selected.qresync_enabled {
        return Err(Error::QresyncNotEnabled);
    }
    if line_bytes > MAX_LINE {
        return Err(Error::LimitExceeded);
    }
    let history = history.ok_or(Error::MissingHistory)?;
    let since = selected.checkpoint.highest_modseq;
    let rows = history.iter().map(|&row| (row, row.value.modseq > since));
    let ranges = current.select(rows, known_uids)?;
    earlier_lines(&ranges, line_bytes)
}

fn earlier_lines(ranges: &[UidRange], line_bytes: usize) -> Result<Vec<String>, Error> {
    let payload = line_bytes
        .checked_sub(EARLIER.len())
        .and_then(|n| n.checked_sub(2))
        .filter(|&n| n > 0)
        .ok_or(Error::LineTooLong)?;
    let mut lines = Vec::new();
    let mut set = String::new();
    for &UidRange { first, last } in ranges {
        let token = if first == last {
            first.to_string()
        } else {
            format!("{first}:{last}")
        };
        if token.len() > payload {
            return Err(Error::LineTooLong);
        }
        if !set.is_empty() {
            let next_len = set
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_add(token.len()));
            if next_len.ok_or(Error::LimitExceeded)? > payload {
                lines.push(format!("{EARLIER}{set}\r\n"));
                set.clear();
            } else {
                set.push(',');
            }
        }
        set.push_str(&token);
    }
    if !set.is_empty() {
        lines.push(format!("{EARLIER}{set}\r\n"));
    }
    Ok(lines)
}

/// Intersect a nonempty UID set with live `\Deleted` messages. Replan on
/// snapshot drift. The host must recheck rights, state and flags atomically
/// and announce only committed removals, never with the EARLIER modifier.
pub fn plan_uid_expunge(
    selected: Selection,
    current: Snapshot<'_>,
    messages: &[LiveMessage],
    requested: &[UidRange],
) -> Result<ExpungePlan, Error> {
    let rights = current.validate(selected)?;
    if selected.read_only {
        return Err(Error::ReadOnly);
    }
    if !rights.contains(&Permission::Expunge) {
        return Err(Error::AccessDenied);
    }
    if selected.checkpoint != current.checkpoint {
        return Err(Error::StaleCheckpoint);
    }
    if requested.is_empty() {
        return Err(Error::InvalidRange);
    }
    let rows = messages.iter().map(|m| (m.row, m.deleted));
    let targets = current.select(rows, Some(requested))?;
    Ok(ExpungePlan {
        key: current.key,
        checkpoint: current.checkpoint,
        targets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::{Administer, Expunge, Read, SetDeleted};

    const KEY: FolderKey = FolderKey {
        user_id: 1,
        mailbox_id: 2,
        tag_id: 3,
    };
    const NOW: Snapshot<'static> = Snapshot {
        key: KEY,
        checkpoint: checkpoint(9),
        grant: Grant::Active(&[Read, Expunge]),
    };
    const SELECTED: Selection = Selection {
        key: KEY,
        checkpoint: NOW.checkpoint,
        read_only: false,
        qresync_enabled: false,
    };
    const CACHED: Selection = Selection {
        checkpoint: checkpoint(5),
        read_only: true,
        qresync_enabled: true,
        ..SELECTED
    };
    const ALL: &[UidRange] = &[range(1, u32::MAX)];

    const fn checkpoint(highest_modseq: u64) -> Checkpoint {
        Checkpoint {
            uid_validity: 17,
            highest_modseq,
        }
    }

    const fn range(first: u32, last: u32) -> UidRange {
        UidRange { first, last }
    }

    fn row(uid: u32, modseq: u64) -> UidRow {
        UidRow {
            key: KEY,
            uid_validity: NOW.checkpoint.uid_validity,
            value: UidModSeq { uid, modseq },
        }
    }

    fn live(uid: u32, deleted: bool) -> LiveMessage {
        LiveMessage {
            row: row(uid, 7),
            deleted,
        }
    }

    #[test]
    fn earlier_intersects_known_uids_with_open_closed_modseq_window() {
        let history = [row(1, 5), row(2, 9), row(3, 6), row(4, 8), row(7, 7)];
        let reader = Snapshot {
            grant: Grant::Active(&[Read]),
            ..NOW
        };
        let known = [range(1, 3), range(6, 8)];
        assert_eq!(
            plan_vanished_earlier(CACHED, reader, Some(&history), Some(&known), MAX_LINE),
            Ok(vec!["* VANISHED (EARLIER) 2:3,7\r\n".into()])
        );
        for filter in [None, Some(&[][..])] {
            assert_eq!(
                plan_vanished_earlier(CACHED, reader, Some(&history[..1]), filter, MAX_LINE),
                Ok(vec![])
            );
        }
        assert_eq!(
            plan_vanished_earlier(CACHED, reader, Some(&history), Some(&[]), MAX_LINE),
            Ok(vec![])
        );
        assert_eq!(
            plan_vanished_earlier(CACHED, reader, None, None, MAX_LINE),
            Err(Error::MissingHistory)
        );
        assert_eq!(
            plan_vanished_earlier(SELECTED, reader, Some(&history), None, MAX_LINE),
            Err(Error::QresyncNotEnabled)
        );
    }

    #[test]
    fn line_limit_counts_prefix_commas_and_crlf_and_never_splits_a_span() {
        let history = [row(1, 6), row(2, 6), row(5, 8), row(10, 9), row(11, 9)];
        let plan = |limit| plan_vanished_earlier(CACHED, NOW, Some(&history), None, limit);
        let exact = "* VANISHED (EARLIER) 1:2,5\r\n";
        assert_eq!(
            plan(exact.len()),
            Ok(vec![exact.into(), "* VANISHED (EARLIER) 10:11\r\n".into()])
        );
        for limit in [0, exact.len() - 1] {
            assert_eq!(plan(limit), Err(Error::LineTooLong));
        }
        assert_eq!(plan(MAX_LINE + 1), Err(Error::LimitExceeded));
    }

    #[test]
    fn maximum_uid_and_modseq_never_wrap() {
        let current = Snapshot {
            checkpoint: checkpoint(u64::MAX),
            ..NOW
        };
        let cached = Selection {
            checkpoint: checkpoint(u64::MAX - 1),
            ..CACHED
        };
        let history = [row(u32::MAX - 1, u64::MAX), row(u32::MAX, u64::MAX)];
        assert_eq!(
            plan_vanished_earlier(cached, current, Some(&history), Some(ALL), MAX_LINE),
            Ok(vec!["* VANISHED (EARLIER) 4294967294:4294967295\r\n".into()])
        );
        assert_eq!(
            coalesce_ranges(&[range(1, 7), range(8, u32::MAX)]),
            Ok(ALL.to_vec())
        );
    }

    #[test]
    fn expunge_targets_only_requested_deleted_members_without_filling_gaps() {
        let messages = [
            live(1, true),
            live(2, true),
            live(3, true),
            live(4, false),
            live(5, true),
            live(7, true),
            live(8, true),
            live(u32::MAX, true),
        ];
        let requested = [range(2, 2), range(3, 7), range(9, u32::MAX)];
        assert_eq!(
            plan_uid_expunge(SELECTED, NOW, &messages, &requested),
            Ok(ExpungePlan {
                key: KEY,
                checkpoint: NOW.checkpoint,
                targets: vec![
                    range(2, 3),
                    range(5, 5),
                    range(7, 7),
                    range(u32::MAX, u32::MAX)
                ],
            })
        );
        assert_eq!(
            plan_uid_expunge(SELECTED, NOW, &messages, &[range(4, 4), range(6, 6)])
                .map(|p| p.targets),
            Ok(vec![])
        );
        assert_eq!(
            plan_uid_expunge(SELECTED, NOW, &messages, &[]),
            Err(Error::InvalidRange)
        );
    }

    #[test]
    fn expunge_requires_writable_selection_and_fresh_explicit_rights_even_for_no_op() {
        let examine = Selection {
            read_only: true,
            ..SELECTED
        };
        assert_eq!(
            plan_uid_expunge(examine, NOW, &[], ALL),
            Err(Error::ReadOnly)
        );
        for grant in [
            Grant::Revoked,
            Grant::Active(&[Expunge]),
            Grant::Active(&[Read, Administer, SetDeleted]),
        ] {
            let current = Snapshot { grant, ..NOW };
            assert_eq!(
                plan_uid_expunge(SELECTED, current, &[], ALL),
                Err(Error::AccessDenied)
            );
        }
        for grant in [Grant::Revoked, Grant::Active(&[Expunge, Administer])] {
            let current = Snapshot { grant, ..NOW };
            assert_eq!(
                plan_vanished_earlier(CACHED, current, Some(&[]), None, MAX_LINE),
                Err(Error::AccessDenied)
            );
        }
        let stale = Selection {
            checkpoint: checkpoint(8),
            ..SELECTED
        };
        assert_eq!(
            plan_uid_expunge(stale, NOW, &[], ALL),
            Err(Error::StaleCheckpoint)
        );
    }

    #[test]
    fn invalid_checkpoints_fail_before_empty_results() {
        for (bad, error) in [
            (
                Checkpoint {
                    uid_validity: 0,
                    ..checkpoint(9)
                },
                Error::InvalidUidValidity,
            ),
            (checkpoint(0), Error::InvalidModSeq),
            (
                Checkpoint {
                    uid_validity: 18,
                    ..checkpoint(9)
                },
                Error::StaleCheckpoint,
            ),
        ] {
            for (observed, current) in [(bad, NOW.checkpoint), (NOW.checkpoint, bad)] {
                let selected = Selection {
                    checkpoint: observed,
                    qresync_enabled: true,
                    ..SELECTED
                };
                let snapshot = Snapshot {
                    checkpoint: current,
                    ..NOW
                };
                assert_eq!(plan_uid_expunge(selected, snapshot, &[], ALL), Err(error));
                assert_eq!(
                    plan_vanished_earlier(selected, snapshot, Some(&[]), None, MAX_LINE),
                    Err(error)
                );
            }
        }
        let regressed = Snapshot {
            checkpoint: checkpoint(4),
            ..NOW
        };
        assert_eq!(
            plan_vanished_earlier(CACHED, regressed, Some(&[]), None, MAX_LINE),
            Err(Error::StaleCheckpoint)
        );
    }

    fn reject_even_if_filtered(bad: UidRow, error: Error) {
        let only_two = [range(2, 2)];
        let history = [row(2, 7), bad];
        let messages = [
            live(2, true),
            LiveMessage {
                row: bad,
                deleted: false,
            },
        ];
        assert_eq!(
            plan_vanished_earlier(CACHED, NOW, Some(&history), Some(&only_two), MAX_LINE),
            Err(error)
        );
        assert_eq!(
            plan_uid_expunge(SELECTED, NOW, &messages, &only_two),
            Err(error)
        );
    }

    #[test]
    fn scope_is_checked_on_snapshot_and_every_row_even_for_identical_uidvalidity() {
        for key in [
            FolderKey { user_id: 2, ..KEY },
            FolderKey {
                mailbox_id: 3,
                ..KEY
            },
            FolderKey { tag_id: 4, ..KEY },
        ] {
            let other = Snapshot { key, ..NOW };
            assert_eq!(
                plan_uid_expunge(SELECTED, other, &[], ALL),
                Err(Error::InvalidScope)
            );
            assert_eq!(
                plan_vanished_earlier(CACHED, other, Some(&[]), None, MAX_LINE),
                Err(Error::InvalidScope)
            );
            reject_even_if_filtered(UidRow { key, ..row(3, 4) }, Error::InvalidScope);
        }
        let invalid = FolderKey {
            mailbox_id: 0,
            ..KEY
        };
        let selection = Selection {
            key: invalid,
            ..SELECTED
        };
        let snapshot = Snapshot {
            key: invalid,
            ..NOW
        };
        assert_eq!(
            plan_uid_expunge(selection, snapshot, &[], ALL),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn invalid_uid_order_generation_or_modseq_rejects_whole_batch() {
        for uid in [0, 1, 2] {
            reject_even_if_filtered(row(uid, 7), Error::InvalidUidOrder);
        }
        for modseq in [0, 10] {
            reject_even_if_filtered(row(3, modseq), Error::InvalidModSeq);
        }
        for uid_validity in [0, 18] {
            reject_even_if_filtered(
                UidRow {
                    uid_validity,
                    ..row(3, 8)
                },
                Error::InvalidUidValidity,
            );
        }
    }

    #[test]
    fn invalid_ranges_rejected_by_both_commands_before_matching() {
        for bad in [
            [range(0, 1), range(2, 2)],
            [range(1, 2), range(4, 3)],
            [range(1, 2), range(2, 4)],
            [range(5, 6), range(1, 2)],
            [range(u32::MAX, u32::MAX); 2],
        ] {
            assert_eq!(
                plan_uid_expunge(SELECTED, NOW, &[], &bad),
                Err(Error::InvalidRange)
            );
            assert_eq!(
                plan_vanished_earlier(CACHED, NOW, Some(&[]), Some(&bad), MAX_LINE),
                Err(Error::InvalidRange)
            );
        }
    }

    #[test]
    fn bound_input_before_scanning_and_output_after_coalescing() {
        let rights = [Read; MAX_GRANT_ENTRIES + 1];
        let snapshot = Snapshot {
            grant: Grant::Active(&rights),
            ..NOW
        };
        assert_eq!(
            plan_uid_expunge(SELECTED, snapshot, &[], ALL),
            Err(Error::LimitExceeded)
        );
        let oversized = vec![row(1, 6); MAX_ROWS + 1];
        assert_eq!(
            plan_vanished_earlier(CACHED, NOW, Some(&oversized), None, MAX_LINE),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            coalesce_ranges(&vec![range(1, 1); MAX_RANGES + 1]),
            Err(Error::LimitExceeded)
        );
        let sparse: Vec<_> = (1..)
            .step_by(2)
            .take(MAX_RANGES + 1)
            .map(|uid| live(uid, true))
            .collect();
        assert_eq!(
            plan_uid_expunge(SELECTED, NOW, &sparse, ALL),
            Err(Error::LimitExceeded)
        );
        let dense: Vec<_> = (1..).take(MAX_ROWS).map(|uid| live(uid, true)).collect();
        assert_eq!(
            plan_uid_expunge(SELECTED, NOW, &dense, ALL).map(|p| p.targets),
            Ok(vec![range(1, 65_536)])
        );
    }
}
