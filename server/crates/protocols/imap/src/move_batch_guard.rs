//! RFC 6851 UID MOVE preflight for two IMAP folders in one authenticated
//! mailbox. Supply fresh ACLs, hold state, quota and matches from one locked
//! snapshot. Keep the locks through validation and commit, or repeat the
//! checks in the write transaction. Publish responses only after commit.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
pub use crate::expunge_vanished_plan::{UidRange, MAX_RANGES, MAX_ROWS as MAX_MOVE_UIDS};
use crate::notify_event_guard::Folder;
use crate::qresync_modseq_fence::{self, validate_sequence_set};
use crate::shared_namespace::Permission;

/// The authenticated selection, including EXAMINE state.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    pub folder: Folder,
    pub rights: &'a EffectiveRights,
    pub read_only: bool,
    pub legal_hold: bool,
    pub locked: bool,
}

/// Resolved destination with its effective byte limit and usage, including
/// outstanding reservations. A zero limit grants no space.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub folder: Folder,
    pub rights: &'a EffectiveRights,
    pub read_only: bool,
    pub locked: bool,
    pub used_bytes: u64,
    pub limit_bytes: u64,
}

/// One live match and its authoritative size in octets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    pub folder: Folder,
    pub uid: u32,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    AccessDenied,
    SameMailbox,
    LegalHold,
    Locked,
    InvalidRange,
    BatchTooLarge,
    InvalidMatch,
    Overflow,
    OverQuota,
    IncompleteMove,
}

/// No writes or quota reservations occur during planning.
#[derive(Debug, Eq, PartialEq)]
pub struct MoveBatch<'a> {
    source: Folder,
    target: Folder,
    messages: &'a [Message],
    projected_bytes: u64,
}

impl MoveBatch<'_> {
    /// Apply only these exact matches, never the original ranges.
    pub fn messages(&self) -> &[Message] {
        self.messages
    }

    pub fn projected_bytes(&self) -> u64 {
        self.projected_bytes
    }

    /// Compare actual transaction effects before commit. Both lists contain
    /// source UIDs in ascending order. Roll back both sides on any mismatch.
    pub fn validate_effects(
        &self,
        source: Folder,
        target: Folder,
        copied_source_uids: &[u32],
        expunged_uids: &[u32],
    ) -> Result<(), Error> {
        if source != self.source || target != self.target {
            return Err(Error::InvalidScope);
        }
        let expected = self.messages.iter().map(|message| message.uid);
        if copied_source_uids.len() != self.messages.len()
            || expunged_uids.len() != self.messages.len()
            || copied_source_uids != expunged_uids
            || expected.ne(copied_source_uids.iter().copied())
        {
            return Err(Error::IncompleteMove);
        }
        Ok(())
    }
}

/// Check authority and bound the lookup before resolving any messages.
/// Supply ascending inclusive ranges with wildcards resolved. The count
/// includes missing UIDs and cannot exceed [`MAX_MOVE_UIDS`] across at
/// most [`MAX_RANGES`] ranges.
pub fn validate_request(
    source: Source<'_>,
    target: Target<'_>,
    requested: &[UidRange],
) -> Result<usize, Error> {
    let from = source.folder.key;
    let to = target.folder.key;
    if source.folder.tenant_id <= 0
        || source.folder.tenant_id != target.folder.tenant_id
        || from.user_id <= 0
        || from.user_id != to.user_id
        || from.mailbox_id <= 0
        || from.mailbox_id != to.mailbox_id
        || from.tag_id <= 0
        || to.tag_id <= 0
    {
        return Err(Error::InvalidScope);
    }
    if source.read_only
        || target.read_only
        || !source.rights.allows(Permission::Read)
        || !source.rights.allows(Permission::SetDeleted)
        || !source.rights.allows(Permission::Expunge)
        || !target.rights.allows(Permission::Insert)
    {
        return Err(Error::AccessDenied);
    }
    if from.tag_id == to.tag_id {
        return Err(Error::SameMailbox);
    }
    if source.legal_hold {
        return Err(Error::LegalHold);
    }
    if source.locked || target.locked {
        return Err(Error::Locked);
    }
    if target.used_bytes > target.limit_bytes {
        return Err(Error::OverQuota);
    }
    validate_sequence_set(requested).map_err(|error| match error {
        qresync_modseq_fence::Error::LimitExceeded => Error::BatchTooLarge,
        _ => Error::InvalidRange,
    })
}

/// Repeat [`validate_request`] and charge only the complete, ordered set
/// of live matches. A failed or truncated lookup must never be passed as
/// a successful result.
pub fn plan_uid_move<'a>(
    source: Source<'_>,
    target: Target<'_>,
    requested: &[UidRange],
    matches: &'a [Message],
) -> Result<MoveBatch<'a>, Error> {
    let count = validate_request(source, target, requested)?;
    if matches.len() > count {
        return Err(Error::InvalidMatch);
    }

    // Walk both ordered inputs once without expanding UID spans.
    let mut ranges = requested.iter().peekable();
    let mut previous = 0;
    let mut projected_bytes = target.used_bytes;
    for message in matches {
        if message.folder != source.folder {
            return Err(Error::InvalidScope);
        }
        while ranges.peek().is_some_and(|r| r.last < message.uid) {
            ranges.next();
        }
        if message.uid <= previous
            || ranges.peek().is_none_or(|r| message.uid < r.first)
            || message.bytes == 0
        {
            return Err(Error::InvalidMatch);
        }
        previous = message.uid;
        projected_bytes = projected_bytes
            .checked_add(message.bytes)
            .ok_or(Error::Overflow)?;
    }
    if projected_bytes > target.limit_bytes {
        return Err(Error::OverQuota);
    }
    Ok(MoveBatch {
        source: source.folder,
        target: target.folder,
        messages: matches,
        projected_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;

    const FROM: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const TO: Folder = Folder {
        key: FolderKey {
            tag_id: 5,
            ..FROM.key
        },
        ..FROM
    };
    const REQUEST: &[UidRange] = &[range(1, 3), range(7, 8)];
    const MATCHES: &[Message] = &[message(2, 10), message(8, 20)];

    const fn range(first: u32, last: u32) -> UidRange {
        UidRange { first, last }
    }

    const fn message(uid: u32, bytes: u64) -> Message {
        Message {
            folder: FROM,
            uid,
            bytes,
        }
    }

    fn source(rights: &EffectiveRights) -> Source<'_> {
        Source {
            folder: FROM,
            rights,
            read_only: false,
            legal_hold: false,
            locked: false,
        }
    }

    fn target(rights: &EffectiveRights) -> Target<'_> {
        Target {
            folder: TO,
            rights,
            read_only: false,
            locked: false,
            used_bytes: 70,
            limit_bytes: 100,
        }
    }

    fn owner() -> EffectiveRights {
        evaluate(DelegateRole::Owner.grant(), "")
    }

    #[test]
    fn sparse_matches_fit_exactly_with_minimum_move_rights() -> Result<(), Error> {
        let source_rights = evaluate(
            Grant::Active(&[
                Permission::Read,
                Permission::SetDeleted,
                Permission::Expunge,
            ]),
            "",
        );
        let insert = evaluate(Grant::Active(&[Permission::Insert]), "");
        let plan = plan_uid_move(source(&source_rights), target(&insert), REQUEST, MATCHES)?;
        assert_eq!(plan.messages(), MATCHES);
        assert_eq!(plan.projected_bytes(), 100);
        plan.validate_effects(FROM, TO, &[2, 8], &[2, 8])?;
        assert_eq!(
            plan_uid_move(source(&insert), target(&source_rights), REQUEST, MATCHES),
            Err(Error::AccessDenied)
        );
        Ok(())
    }

    #[test]
    fn check_both_effective_grants_and_read_only_even_without_matches() {
        let rights = owner();
        let revoked = evaluate(Grant::Revoked, "");
        let no_read = evaluate(DelegateRole::Owner.grant(), "-r");
        let no_set_deleted = evaluate(DelegateRole::Owner.grant(), "-t");
        let no_expunge = evaluate(DelegateRole::Owner.grant(), "-e");
        let no_insert = evaluate(DelegateRole::Owner.grant(), "-i");
        let from = source(&rights);
        let to = target(&rights);
        for (src, dst) in [
            (source(&no_read), to),
            (source(&no_set_deleted), to),
            (source(&no_expunge), to),
            (from, target(&no_insert)),
            (source(&revoked), to),
            (from, target(&revoked)),
            (
                Source {
                    read_only: true,
                    ..from
                },
                to,
            ),
            (
                from,
                Target {
                    read_only: true,
                    ..to
                },
            ),
        ] {
            assert_eq!(
                plan_uid_move(src, dst, REQUEST, &[]),
                Err(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn hold_and_locks_block_even_an_owner() {
        let rights = owner();
        let mut from = source(&rights);
        let mut to = target(&rights);
        from.legal_hold = true;
        assert_eq!(
            plan_uid_move(from, to, REQUEST, MATCHES),
            Err(Error::LegalHold)
        );
        from.legal_hold = false;
        from.locked = true;
        assert_eq!(
            plan_uid_move(from, to, REQUEST, MATCHES),
            Err(Error::Locked)
        );
        from.locked = false;
        to.locked = true;
        assert_eq!(
            plan_uid_move(from, to, REQUEST, MATCHES),
            Err(Error::Locked)
        );
    }

    #[test]
    fn reject_self_move_and_foreign_or_invalid_scope() {
        let rights = owner();
        let from = source(&rights);
        let mut to = target(&rights);
        to.folder = FROM;
        assert_eq!(
            plan_uid_move(from, to, REQUEST, &[]),
            Err(Error::SameMailbox)
        );
        for folder in [
            Folder { tenant_id: 9, ..TO },
            Folder {
                key: FolderKey {
                    user_id: 9,
                    ..TO.key
                },
                ..TO
            },
            Folder {
                key: FolderKey {
                    mailbox_id: 9,
                    ..TO.key
                },
                ..TO
            },
            Folder {
                key: FolderKey {
                    tag_id: 0,
                    ..TO.key
                },
                ..TO
            },
        ] {
            to.folder = folder;
            assert_eq!(
                plan_uid_move(from, to, REQUEST, &[]),
                Err(Error::InvalidScope)
            );
        }
        let mut invalid = from;
        invalid.folder.tenant_id = 0;
        to.folder = TO;
        to.folder.tenant_id = 0;
        assert_eq!(
            plan_uid_move(invalid, to, REQUEST, &[]),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn reject_bad_ranges_before_matching() {
        let rights = owner();
        let check =
            |ranges: &[UidRange]| validate_request(source(&rights), target(&rights), ranges);
        assert_eq!(check(&[]), Err(Error::InvalidRange));
        assert_eq!(check(&[range(0, 1)]), Err(Error::InvalidRange));
        for bad in [
            range(0, 0),
            range(0, 3),
            range(9, 8),
            range(4, 6),
            range(1, 2),
        ] {
            assert_eq!(check(&[range(3, 4), bad]), Err(Error::InvalidRange));
        }
    }

    #[test]
    fn cap_inclusive_width_and_range_count_even_for_sparse_results() -> Result<(), Error> {
        let rights = owner();
        let plan =
            |ranges: &[UidRange]| plan_uid_move(source(&rights), target(&rights), ranges, &[]);
        let limit = u32::try_from(MAX_MOVE_UIDS).map_err(|_| Error::Overflow)?;
        let last = range(u32::MAX, u32::MAX);
        assert_eq!(
            validate_request(source(&rights), target(&rights), &[range(1, limit)]),
            Ok(MAX_MOVE_UIDS)
        );
        assert!(plan(&[range(1, limit)])?.messages().is_empty());
        assert_eq!(plan(&[range(1, u32::MAX)]), Err(Error::BatchTooLarge));
        assert_eq!(plan(&[range(1, limit), last]), Err(Error::BatchTooLarge));
        assert_eq!(plan(&vec![last; MAX_RANGES + 1]), Err(Error::BatchTooLarge));
        let messages = [message(u32::MAX, 1)];
        let batch = plan_uid_move(source(&rights), target(&rights), &[last], &messages)?;
        assert_eq!(batch.projected_bytes(), 71);
        Ok(())
    }

    #[test]
    fn invalid_late_matches_never_release_a_prefix() {
        let rights = owner();
        assert_eq!(
            plan_uid_move(source(&rights), target(&rights), &[range(2, 2)], MATCHES),
            Err(Error::InvalidMatch)
        );
        for bad in [
            message(0, 1),
            message(1, 1),
            message(2, 1),
            message(4, 1),
            message(9, 1),
            message(8, 0),
        ] {
            assert_eq!(
                plan_uid_move(
                    source(&rights),
                    target(&rights),
                    REQUEST,
                    &[message(2, 1), bad]
                ),
                Err(Error::InvalidMatch)
            );
        }
        let foreign = Message {
            folder: TO,
            ..message(8, 1)
        };
        assert_eq!(
            plan_uid_move(
                source(&rights),
                target(&rights),
                REQUEST,
                &[message(2, 1), foreign]
            ),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn reject_aggregate_over_quota_and_checked_add_overflow() {
        let rights = owner();
        let from = source(&rights);
        let mut to = target(&rights);
        to.limit_bytes = 99;
        assert_eq!(
            plan_uid_move(from, to, REQUEST, MATCHES),
            Err(Error::OverQuota)
        );
        to.limit_bytes = 0;
        assert_eq!(plan_uid_move(from, to, REQUEST, &[]), Err(Error::OverQuota));
        to.limit_bytes = u64::MAX;
        to.used_bytes = u64::MAX - 29;
        assert_eq!(
            plan_uid_move(from, to, REQUEST, MATCHES),
            Err(Error::Overflow)
        );
        to.used_bytes = 0;
        let enormous = [message(2, u64::MAX), message(8, 1)];
        assert_eq!(
            plan_uid_move(from, to, REQUEST, &enormous),
            Err(Error::Overflow)
        );
    }

    #[test]
    fn both_transaction_effects_must_match_the_entire_plan() -> Result<(), Error> {
        let rights = owner();
        let batch = plan_uid_move(source(&rights), target(&rights), REQUEST, MATCHES)?;
        let all: &[u32] = &[2, 8];
        let mismatches: &[&[u32]] = &[&[2], &[2, 7], &[2, 2], &[8, 2], &[2, 8, 9]];
        for &wrong in mismatches {
            for (copies, removals) in [(wrong, all), (all, wrong), (wrong, wrong)] {
                assert_eq!(
                    batch.validate_effects(FROM, TO, copies, removals),
                    Err(Error::IncompleteMove)
                );
            }
        }
        assert_eq!(
            batch.validate_effects(TO, FROM, all, all),
            Err(Error::InvalidScope)
        );
        Ok(())
    }
}
