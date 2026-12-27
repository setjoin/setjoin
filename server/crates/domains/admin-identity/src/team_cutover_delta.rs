//! Post-cutover team recovery verification (#1196, H11 Stage A).
//!
//! Start once at the trusted cutover cursor and retain the verifier for the
//! entire recovery. It tracks only post-cutover changes. A cursor alone cannot
//! restore the membership history or the set of recovered message IDs.
//! Supply counts from the source manifest independently of the recovered rows.
//! This in-memory projection grants no access and performs no writes.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub team_id: i64,
    pub cutover_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeltaCursor {
    pub scope: Scope,
    pub position: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Membership {
    Active,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MembershipDelta {
    pub scope: Scope,
    pub member_id: i64,
    /// Positive source version for this member, independent of delivery order.
    pub version: u64,
    pub membership: Membership,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelMessage {
    pub scope: Scope,
    pub channel_id: i64,
    /// Unique across all channels of the team.
    pub message_id: i64,
}

/// Independent source counts for the window, before membership reconciliation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub adds: usize,
    pub removals: usize,
    pub messages: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct DeltaBatch<'a> {
    pub from: DeltaCursor,
    /// Inclusive high-water mark in the same stream as `from` (exclusive).
    pub through: u64,
    pub expected: Counts,
    pub memberships: &'a [MembershipDelta],
    pub messages: &'a [ChannelMessage],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeltaError {
    InvalidScope,
    ScopeMismatch,
    StaleCursor,
    CursorGap,
    InvalidMembership,
    DuplicateMembership,
    InvalidMessage,
    DuplicateMessage,
    CountOverflow,
    CountMismatch,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DeltaVerifier {
    cursor: DeltaCursor,
    members: HashMap<i64, MembershipDelta>,
    seen_memberships: HashSet<(i64, u64, Membership)>,
    message_channels: HashMap<i64, i64>,
}

impl DeltaVerifier {
    /// Supply the current trusted scope independently of the cutover cursor.
    pub fn new(scope: Scope, cutover: DeltaCursor) -> Result<Self, DeltaError> {
        if scope.tenant_id <= 0 || scope.team_id <= 0 || scope.cutover_epoch == 0 {
            return Err(DeltaError::InvalidScope);
        }
        if cutover.scope != scope {
            return Err(DeltaError::ScopeMismatch);
        }
        Ok(Self {
            cursor: cutover,
            members: HashMap::new(),
            seen_memberships: HashSet::new(),
            message_channels: HashMap::new(),
        })
    }

    pub fn cursor(&self) -> DeltaCursor {
        self.cursor
    }

    /// Returns None outside the pinned scope or without a post-cutover change.
    pub fn membership(&self, scope: Scope, member_id: i64) -> Option<Membership> {
        if scope != self.cursor.scope {
            return None;
        }
        self.members.get(&member_id).map(|row| row.membership)
    }

    pub fn message_channel(&self, scope: Scope, message_id: i64) -> Option<i64> {
        if scope != self.cursor.scope {
            return None;
        }
        self.message_channels.get(&message_id).copied()
    }

    /// Accept only a complete continuation. Every error, including a replay,
    /// leaves the cursor, membership history and message index unchanged.
    pub fn apply(&mut self, batch: DeltaBatch<'_>) -> Result<DeltaCursor, DeltaError> {
        if batch.from.scope != self.cursor.scope {
            return Err(DeltaError::ScopeMismatch);
        }
        if batch.from.position < self.cursor.position || batch.through <= self.cursor.position {
            return Err(DeltaError::StaleCursor);
        }
        if batch.from.position > self.cursor.position {
            return Err(DeltaError::CursorGap);
        }

        let expected = batch.expected;
        let member_rows = expected
            .adds
            .checked_add(expected.removals)
            .ok_or(DeltaError::CountOverflow)?;
        if member_rows != batch.memberships.len() || expected.messages != batch.messages.len() {
            return Err(DeltaError::CountMismatch);
        }
        // With the total fixed, checking removals also verifies the add count.
        let mut remaining_removals = expected.removals;
        let mut memberships = HashSet::new();
        for row in batch.memberships {
            if row.scope != self.cursor.scope {
                return Err(DeltaError::ScopeMismatch);
            }
            if row.member_id <= 0 || row.version == 0 {
                return Err(DeltaError::InvalidMembership);
            }
            let key = (row.member_id, row.version, row.membership);
            if self.seen_memberships.contains(&key) || !memberships.insert(key) {
                return Err(DeltaError::DuplicateMembership);
            }
            if row.membership == Membership::Revoked {
                remaining_removals = remaining_removals
                    .checked_sub(1)
                    .ok_or(DeltaError::CountMismatch)?;
            }
        }
        if remaining_removals != 0 {
            return Err(DeltaError::CountMismatch);
        }

        let mut messages = HashMap::new();
        for row in batch.messages {
            if row.scope != self.cursor.scope {
                return Err(DeltaError::ScopeMismatch);
            }
            if row.channel_id <= 0 || row.message_id <= 0 {
                return Err(DeltaError::InvalidMessage);
            }
            if self.message_channels.contains_key(&row.message_id)
                || messages.insert(row.message_id, row.channel_id).is_some()
            {
                return Err(DeltaError::DuplicateMessage);
            }
        }

        // All fallible checks are complete. Retain removals even for unseen
        // members. Only a strictly newer add can supersede a removal.
        for &row in batch.memberships {
            let current = self.members.entry(row.member_id).or_insert(row);
            if row.version > current.version
                || (row.version == current.version && row.membership == Membership::Revoked)
            {
                *current = row;
            }
        }
        self.seen_memberships.extend(memberships);
        self.message_channels.extend(messages);
        self.cursor.position = batch.through;
        Ok(self.cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Membership::{Active, Revoked};

    const TEAM: Scope = Scope {
        tenant_id: 1,
        team_id: 2,
        cutover_epoch: 5,
    };
    const START: DeltaCursor = DeltaCursor {
        scope: TEAM,
        position: 10,
    };
    const ADD: MembershipDelta = MembershipDelta {
        scope: TEAM,
        member_id: 3,
        version: 1,
        membership: Active,
    };
    const REMOVE: MembershipDelta = MembershipDelta {
        member_id: 4,
        version: 2,
        membership: Revoked,
        ..ADD
    };
    const MESSAGE: ChannelMessage = ChannelMessage {
        scope: TEAM,
        channel_id: 5,
        message_id: 6,
    };
    const BATCH: DeltaBatch<'static> = DeltaBatch {
        from: START,
        through: 20,
        expected: Counts {
            adds: 1,
            removals: 1,
            messages: 1,
        },
        memberships: &[ADD, REMOVE],
        messages: &[MESSAGE],
    };

    #[test]
    fn replay_is_rejected_without_reapplying_effects() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        let cursor = verifier.apply(BATCH)?;
        assert_eq!(
            cursor,
            DeltaCursor {
                position: 20,
                ..START
            }
        );
        assert_eq!(verifier.apply(BATCH), Err(DeltaError::StaleCursor));
        assert_eq!(verifier.cursor(), cursor);
        assert_eq!(verifier.membership(TEAM, 3), Some(Active));
        assert_eq!(verifier.membership(TEAM, 4), Some(Revoked));
        assert_eq!(verifier.message_channel(TEAM, 6), Some(5));
        Ok(())
    }

    #[test]
    fn removal_wins_over_older_or_tied_add_in_either_order() -> Result<(), DeltaError> {
        for version in [1, 2] {
            let add = MembershipDelta {
                member_id: 4,
                version,
                ..ADD
            };
            for rows in [[REMOVE, add], [add, REMOVE]] {
                let mut verifier = DeltaVerifier::new(TEAM, START)?;
                verifier.apply(DeltaBatch {
                    memberships: &rows,
                    ..BATCH
                })?;
                assert_eq!(verifier.membership(TEAM, 4), Some(Revoked));
            }
        }
        Ok(())
    }

    #[test]
    fn newer_batch_cannot_restore_a_member_with_an_old_add() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        verifier.apply(BATCH)?;
        for (through, version, status) in [(30, 1, Revoked), (40, 2, Revoked), (50, 3, Active)] {
            verifier.apply(DeltaBatch {
                from: verifier.cursor(),
                through,
                expected: Counts {
                    adds: 1,
                    ..Counts::default()
                },
                memberships: &[MembershipDelta {
                    member_id: 4,
                    version,
                    ..ADD
                }],
                messages: &[],
            })?;
            assert_eq!(verifier.membership(TEAM, 4), Some(status));
        }
        Ok(())
    }

    #[test]
    fn scope_must_match_on_construction_cursor_rows_and_reads() -> Result<(), DeltaError> {
        for scope in [
            Scope {
                tenant_id: 9,
                ..TEAM
            },
            Scope { team_id: 9, ..TEAM },
            Scope {
                cutover_epoch: 0,
                ..TEAM
            },
            Scope {
                cutover_epoch: 4,
                ..TEAM
            },
            Scope {
                cutover_epoch: 6,
                ..TEAM
            },
        ] {
            let from = DeltaCursor { scope, ..START };
            assert_eq!(
                DeltaVerifier::new(TEAM, from),
                Err(DeltaError::ScopeMismatch)
            );
            let mut verifier = DeltaVerifier::new(TEAM, START)?;
            let foreign_remove = MembershipDelta { scope, ..REMOVE };
            let foreign_message = ChannelMessage { scope, ..MESSAGE };
            for batch in [
                DeltaBatch { from, ..BATCH },
                DeltaBatch {
                    memberships: &[ADD, foreign_remove],
                    ..BATCH
                },
                DeltaBatch {
                    messages: &[foreign_message],
                    ..BATCH
                },
            ] {
                assert_eq!(verifier.apply(batch), Err(DeltaError::ScopeMismatch));
                assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);
            }
            verifier.apply(BATCH)?;
            assert_eq!(verifier.membership(scope, 4), None);
            assert_eq!(verifier.message_channel(scope, 6), None);
        }
        Ok(())
    }

    #[test]
    fn invalid_scope_ids_and_source_versions_are_rejected() -> Result<(), DeltaError> {
        for scope in [
            Scope {
                tenant_id: 0,
                ..TEAM
            },
            Scope {
                team_id: -1,
                ..TEAM
            },
            Scope {
                cutover_epoch: 0,
                ..TEAM
            },
        ] {
            assert_eq!(
                DeltaVerifier::new(scope, DeltaCursor { scope, ..START }),
                Err(DeltaError::InvalidScope)
            );
        }
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        for row in [
            MembershipDelta {
                member_id: 0,
                ..ADD
            },
            MembershipDelta { version: 0, ..ADD },
        ] {
            let batch = DeltaBatch {
                memberships: &[row, REMOVE],
                ..BATCH
            };
            assert_eq!(verifier.apply(batch), Err(DeltaError::InvalidMembership));
        }
        for row in [
            ChannelMessage {
                channel_id: 0,
                ..MESSAGE
            },
            ChannelMessage {
                message_id: -1,
                ..MESSAGE
            },
        ] {
            let batch = DeltaBatch {
                messages: &[row],
                ..BATCH
            };
            assert_eq!(verifier.apply(batch), Err(DeltaError::InvalidMessage));
        }
        assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);
        Ok(())
    }

    #[test]
    fn reject_regression_overlap_and_gaps() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        for (position, through, error) in [
            (10, 9, DeltaError::StaleCursor),
            (10, 10, DeltaError::StaleCursor),
            (9, 20, DeltaError::StaleCursor),
            (11, 20, DeltaError::CursorGap),
        ] {
            let batch = DeltaBatch {
                from: DeltaCursor { position, ..START },
                through,
                ..BATCH
            };
            assert_eq!(verifier.apply(batch), Err(error));
            assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);
        }
        Ok(())
    }

    #[test]
    fn detect_missing_rows_and_substitutions_even_with_matching_total() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        for batch in [
            DeltaBatch {
                messages: &[],
                ..BATCH
            },
            DeltaBatch {
                memberships: &[ADD],
                ..BATCH
            },
            DeltaBatch {
                memberships: &[REMOVE],
                ..BATCH
            },
            DeltaBatch {
                memberships: &[
                    ADD,
                    MembershipDelta {
                        member_id: 4,
                        ..ADD
                    },
                ],
                ..BATCH
            },
            DeltaBatch {
                memberships: &[
                    REMOVE,
                    MembershipDelta {
                        member_id: 3,
                        ..REMOVE
                    },
                ],
                ..BATCH
            },
            DeltaBatch {
                expected: Counts {
                    messages: 0,
                    ..BATCH.expected
                },
                ..BATCH
            },
        ] {
            assert_eq!(verifier.apply(batch), Err(DeltaError::CountMismatch));
            assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);
        }
        Ok(())
    }

    #[test]
    fn overflowing_counts_cannot_wrap_to_an_empty_batch() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        let batch = DeltaBatch {
            expected: Counts {
                adds: usize::MAX,
                removals: 1,
                messages: 0,
            },
            memberships: &[],
            messages: &[],
            ..BATCH
        };
        assert_eq!(verifier.apply(batch), Err(DeltaError::CountOverflow));
        assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);
        Ok(())
    }

    #[test]
    fn duplicate_revocations_in_one_batch_are_atomic_errors() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        let batch = DeltaBatch {
            expected: Counts {
                removals: 2,
                ..BATCH.expected
            },
            memberships: &[ADD, REMOVE, REMOVE],
            ..BATCH
        };
        assert_eq!(verifier.apply(batch), Err(DeltaError::DuplicateMembership));
        assert_eq!(verifier.cursor(), START);
        assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);
        Ok(())
    }

    #[test]
    fn duplicate_revocations_across_batches_are_atomic_errors() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        let first = DeltaBatch {
            expected: Counts {
                messages: 0,
                ..BATCH.expected
            },
            memberships: &[
                REMOVE,
                MembershipDelta {
                    member_id: 4,
                    version: 3,
                    ..ADD
                },
            ],
            messages: &[],
            ..BATCH
        };
        let from = verifier.apply(first)?;
        assert_eq!(verifier.membership(TEAM, 4), Some(Active));
        let batch = DeltaBatch {
            from,
            through: 30,
            ..BATCH
        };
        assert_eq!(verifier.apply(batch), Err(DeltaError::DuplicateMembership));
        assert_eq!(verifier.cursor(), from);
        let mut unchanged = DeltaVerifier::new(TEAM, START)?;
        unchanged.apply(first)?;
        assert_eq!(verifier, unchanged);
        Ok(())
    }

    #[test]
    fn duplicate_ids_across_channels_or_batches_are_atomic_errors() -> Result<(), DeltaError> {
        let mut verifier = DeltaVerifier::new(TEAM, START)?;
        let duplicate = ChannelMessage {
            channel_id: 7,
            ..MESSAGE
        };
        let batch = DeltaBatch {
            expected: Counts {
                messages: 2,
                ..BATCH.expected
            },
            messages: &[MESSAGE, duplicate],
            ..BATCH
        };
        assert_eq!(verifier.apply(batch), Err(DeltaError::DuplicateMessage));
        assert_eq!(verifier, DeltaVerifier::new(TEAM, START)?);

        let from = verifier.apply(BATCH)?;
        let fresh = ChannelMessage {
            message_id: 8,
            ..MESSAGE
        };
        let retry = DeltaBatch {
            from,
            through: 30,
            messages: &[fresh, duplicate],
            memberships: &[
                MembershipDelta {
                    member_id: 3,
                    ..REMOVE
                },
                MembershipDelta { version: 2, ..ADD },
            ],
            ..batch
        };
        assert_eq!(verifier.apply(retry), Err(DeltaError::DuplicateMessage));
        assert_eq!(verifier.cursor(), from);
        assert_eq!(verifier.message_channel(TEAM, 6), Some(5));
        assert_eq!(verifier.message_channel(TEAM, 8), None);
        assert_eq!(verifier.membership(TEAM, 3), Some(Active));

        verifier.apply(DeltaBatch {
            messages: &[fresh],
            expected: BATCH.expected,
            ..retry
        })?;
        assert_eq!(verifier.message_channel(TEAM, 8), Some(5));
        assert_eq!(verifier.membership(TEAM, 3), Some(Revoked));
        Ok(())
    }
}
