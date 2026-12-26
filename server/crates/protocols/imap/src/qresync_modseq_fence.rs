//! RFC 7162 checkpoint validation for one authenticated folder. The caller
//! supplies the saved cursor's original scope and a fresh, authorized snapshot.
//! Check the entire VANISHED (EARLIER) set before deduplication or delivery.
#![forbid(unsafe_code)]

use crate::expunge_vanished_plan::{UidRange, MAX_RANGES, MAX_ROWS};
use crate::notify_event_guard::Folder;
use crate::qresync_plan::Checkpoint;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidUidValidity,
    UidValidityMismatch,
    InvalidModSeq,
    ModSeqRegression,
    MissingHistory,
    VanishedWithoutAdvance,
    InvalidRange,
    DuplicateOrUnorderedUid,
    LimitExceeded,
}

/// A checkpoint cannot be rebound to a different tenant, user, mailbox or tag.
#[derive(Debug, Eq, PartialEq)]
pub struct Cursor {
    folder: Folder,
    checkpoint: Checkpoint,
}

impl Cursor {
    pub fn new(folder: Folder, checkpoint: Checkpoint) -> Result<Self, Error> {
        let key = folder.key;
        if folder.tenant_id <= 0 || key.user_id <= 0 || key.mailbox_id <= 0 || key.tag_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if checkpoint.uid_validity == 0 {
            return Err(Error::InvalidUidValidity);
        }
        if checkpoint.highest_modseq == 0 {
            return Err(Error::InvalidModSeq);
        }
        Ok(Self { folder, checkpoint })
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint
    }

    /// Install a committed snapshot only after validating the complete delta
    /// in `(saved, current]`. Pass `None` for missing or truncated expunge history
    /// and `Some(&[])` for a known empty delta. An unchanged HIGHESTMODSEQ
    /// permits no removals. On error, discard the delta and retain the cursor.
    pub fn advance(
        &mut self,
        folder: Folder,
        current: Checkpoint,
        vanished: Option<&[UidRange]>,
    ) -> Result<(), Error> {
        if folder != self.folder {
            return Err(Error::InvalidScope);
        }
        let next = Self::new(folder, current)?;
        if current.uid_validity != self.checkpoint.uid_validity {
            return Err(Error::UidValidityMismatch);
        }
        if current.highest_modseq < self.checkpoint.highest_modseq {
            return Err(Error::ModSeqRegression);
        }
        let ranges = vanished.ok_or(Error::MissingHistory)?;
        if !ranges.is_empty() {
            if current.highest_modseq == self.checkpoint.highest_modseq {
                return Err(Error::VanishedWithoutAdvance);
            }
            validate_sequence_set(ranges)?;
        }
        *self = next;
        Ok(())
    }
}

/// Count a nonempty, decoded sequence set without expanding its ranges.
/// Supply inclusive, ascending spans in UID order, preserving duplicates.
/// Both the number of spans and their combined cardinality are bounded.
pub fn validate_sequence_set(ranges: &[UidRange]) -> Result<usize, Error> {
    if ranges.is_empty() {
        return Err(Error::InvalidRange);
    }
    if ranges.len() > MAX_RANGES {
        return Err(Error::LimitExceeded);
    }
    let mut previous = 0;
    let mut count = 0usize;
    for &UidRange { first, last } in ranges {
        if first == 0 || last < first {
            return Err(Error::InvalidRange);
        }
        if first <= previous {
            return Err(Error::DuplicateOrUnorderedUid);
        }
        let width = last
            .checked_sub(first)
            .and_then(|n| n.checked_add(1))
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::LimitExceeded)?;
        count = count
            .checked_add(width)
            .filter(|&n| n <= MAX_ROWS)
            .ok_or(Error::LimitExceeded)?;
        previous = last;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;

    const KEY: FolderKey = FolderKey {
        user_id: 2,
        mailbox_id: 3,
        tag_id: 4,
    };
    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: KEY,
    };

    fn state(highest_modseq: u64) -> Checkpoint {
        Checkpoint {
            uid_validity: 17,
            highest_modseq,
        }
    }

    fn range(first: u32, last: u32) -> UidRange {
        UidRange { first, last }
    }

    #[test]
    fn rejects_replay_across_tenants_users_mailboxes_and_tags() -> Result<(), Error> {
        let mut cursor = Cursor::new(FOLDER, state(5))?;
        let folder = |key| Folder { key, ..FOLDER };
        for other in [
            Folder {
                tenant_id: 9,
                ..FOLDER
            },
            folder(FolderKey { user_id: 9, ..KEY }),
            folder(FolderKey {
                mailbox_id: 9,
                ..KEY
            }),
            folder(FolderKey { tag_id: 9, ..KEY }),
        ] {
            assert_eq!(
                cursor.advance(other, state(6), Some(&[])),
                Err(Error::InvalidScope)
            );
        }
        for bad in [
            Folder {
                tenant_id: 0,
                ..FOLDER
            },
            folder(FolderKey { user_id: -1, ..KEY }),
            folder(FolderKey {
                mailbox_id: 0,
                ..KEY
            }),
            folder(FolderKey { tag_id: -1, ..KEY }),
        ] {
            assert_eq!(Cursor::new(bad, state(5)), Err(Error::InvalidScope));
        }
        assert_eq!(cursor.checkpoint(), state(5));
        Ok(())
    }

    #[test]
    fn rejects_zero_on_either_side_and_epoch_changes_in_both_directions() -> Result<(), Error> {
        let mut cursor = Cursor::new(FOLDER, state(5))?;
        for (bad, error) in [
            (
                Checkpoint {
                    uid_validity: 0,
                    ..state(6)
                },
                Error::InvalidUidValidity,
            ),
            (state(0), Error::InvalidModSeq),
        ] {
            assert_eq!(Cursor::new(FOLDER, bad), Err(error));
            assert_eq!(cursor.advance(FOLDER, bad, Some(&[])), Err(error));
        }
        for uid_validity in [16, 18] {
            let changed = Checkpoint {
                uid_validity,
                ..state(6)
            };
            assert_eq!(
                cursor.advance(FOLDER, changed, Some(&[])),
                Err(Error::UidValidityMismatch)
            );
        }
        assert_eq!(cursor.checkpoint(), state(5));
        Ok(())
    }

    #[test]
    fn only_complete_deltas_advance_the_high_water_mark() -> Result<(), Error> {
        let mut cursor = Cursor::new(FOLDER, state(1))?;
        assert_eq!(
            cursor.advance(FOLDER, state(2), None),
            Err(Error::MissingHistory)
        );
        cursor.advance(FOLDER, state(2), Some(&[]))?;
        let end = state(u64::MAX);
        let removed = [range(1, 2), range(3, 3), range(u32::MAX, u32::MAX)];
        cursor.advance(FOLDER, end, Some(&removed))?;
        assert_eq!(cursor.checkpoint(), end);
        cursor.advance(FOLDER, end, Some(&[]))?;
        assert_eq!(
            cursor.advance(FOLDER, end, Some(&removed)),
            Err(Error::VanishedWithoutAdvance)
        );
        assert_eq!(
            cursor.advance(FOLDER, state(2), Some(&[])),
            Err(Error::ModSeqRegression)
        );
        assert_eq!(cursor.checkpoint(), end);
        Ok(())
    }

    #[test]
    fn a_bad_tail_rejects_the_whole_vanished_set() -> Result<(), Error> {
        let mut cursor = Cursor::new(FOLDER, state(5))?;
        for bad in [
            range(7, 7),
            range(7, 10),
            range(8, 8),
            range(9, 10),
            range(2, 2),
            range(2, 7),
            range(3, 3),
            range(1, 1),
        ] {
            let ranges = [range(2, 2), range(7, 9), bad];
            assert_eq!(
                cursor.advance(FOLDER, state(6), Some(&ranges)),
                Err(Error::DuplicateOrUnorderedUid)
            );
            assert_eq!(cursor.checkpoint(), state(5));
        }
        for bad in [range(0, 1), range(9, 8)] {
            assert_eq!(
                cursor.advance(FOLDER, state(6), Some(&[bad])),
                Err(Error::InvalidRange)
            );
        }
        cursor.advance(FOLDER, state(6), Some(&[range(2, 4), range(7, 7)]))?;
        assert_eq!(cursor.checkpoint(), state(6));
        Ok(())
    }

    #[test]
    fn limits_cover_each_span_and_the_whole_set_before_expansion() -> Result<(), Error> {
        assert_eq!(validate_sequence_set(&[]), Err(Error::InvalidRange));
        let limit = u32::try_from(MAX_ROWS).map_err(|_| Error::LimitExceeded)?;
        let over = limit.checked_add(1).ok_or(Error::LimitExceeded)?;
        assert_eq!(validate_sequence_set(&[range(1, limit)]), Ok(MAX_ROWS));
        let mut cursor = Cursor::new(FOLDER, state(5))?;
        for ranges in [
            vec![range(1, u32::MAX)],
            vec![range(1, over)],
            vec![range(1, limit), range(u32::MAX, u32::MAX)],
        ] {
            assert_eq!(
                cursor.advance(FOLDER, state(6), Some(&ranges)),
                Err(Error::LimitExceeded)
            );
        }
        let max_ranges = u32::try_from(MAX_RANGES).map_err(|_| Error::LimitExceeded)?;
        let mut spans: Vec<_> = (1..=max_ranges).map(|uid| range(uid, uid)).collect();
        assert_eq!(validate_sequence_set(&spans), Ok(MAX_RANGES));
        spans.push(range(u32::MAX, u32::MAX));
        assert_eq!(
            cursor.advance(FOLDER, state(6), Some(&spans)),
            Err(Error::LimitExceeded)
        );
        assert_eq!(cursor.checkpoint(), state(5));
        Ok(())
    }
}
