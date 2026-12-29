//! Tenant policy around one append-only Chat ledger. Supply server time, the
//! current effective grants and complete hold decisions from the same snapshot.
//! The reducer remains responsible for rechecking and committing changes and
//! audit together. This guard performs no I/O and never authorizes a purge.
#![forbid(unsafe_code)]

use crate::{
    message_edit_ledger::{
        Access, Action, Change, Evidence, HoldSnapshot, LedgerError, MemberAccess, MemberView,
        MessageEditLedger, MessageKey, Revision, MAX_EDIT_WINDOW_SECS, MAX_REVISIONS,
    },
    reaction_pin_policy::{Actor, Channel},
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};

#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    /// Unix seconds from creation, exclusive at expiry. Zero disables edits.
    pub edit_window_secs: i64,
    /// Counts the original and edits. The ledger reserves a separate deletion
    /// marker, so the largest configurable body count is MAX_REVISIONS - 1.
    pub max_revisions: u32,
}

#[derive(Clone, Copy)]
pub struct Message {
    pub tenant_id: i64,
    pub target: MessageKey,
    pub author_id: i64,
    /// Immutable channel sequence at creation, independent of edits and IDs.
    pub created_seq: i64,
    pub created_at_secs: i64,
}

/// Each policy can only narrow the current grant's authorized intervals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinRangeVisibility {
    FullHistory,
    FromJoin,
    /// Positive window including messages exactly this many seconds old.
    RollingWindow {
        seconds: i64,
    },
    /// Inclusive channel creation sequences.
    ExplicitRange {
        start_seq: i64,
        end_seq: i64,
    },
}

/// Server projection for one admission. Never merge across a removal or
/// reuse a generation. Only the first admission may include earlier history.
#[derive(Clone, Copy)]
pub struct JoinRange<'a> {
    pub channel: Channel,
    pub member_id: i64,
    /// One for first admission, increasing on each rejoin.
    pub generation: u64,
    /// Channel high-water mark at this admission, exclusive.
    pub join_floor_seq: i64,
    pub joined_at_secs: i64,
    /// Ordered, disjoint, inclusive (start_seq, end_seq) pairs.
    pub intervals: &'a [(i64, i64)],
    pub visibility: JoinRangeVisibility,
}

/// Current server decision after entitlement and membership checks.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub tenant_id: i64,
    pub target: MessageKey,
    pub actor_id: i64,
    pub access: Access,
    /// From live membership, independently of the supplied history snapshot.
    pub membership_generation: u64,
    /// None for removed, revoked, unknown or incomplete membership.
    pub history: Option<JoinRange<'a>>,
}

#[derive(Clone, Copy)]
pub struct Write<'a> {
    pub grant: Grant<'a>,
    pub policy: TenantPolicy,
    /// Includes inherited tenant holds. Unknown or partial evidence is None.
    pub holds: Option<HoldSnapshot>,
    pub expected_revision: u32,
    pub now_secs: i64,
}

/// Server-only receipt for each attempt. No content, digest or body length.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub tenant_id: Option<i64>,
    pub target: MessageKey,
    pub actor_id: i64,
    pub action: Action,
    pub at_secs: i64,
    pub outcome: Result<u32, LedgerError>,
}

pub struct LiveMessage<'a> {
    pub revision: u32,
    pub body: &'a str,
}

pub struct EditHistoryGuard {
    message: Message,
    creation_cap: u32,
    // MemberView exposes the revision but omits its timestamp.
    last_at_secs: i64,
    ledger: MessageEditLedger,
}

impl TenantPolicy {
    fn deadline(self, message: Message) -> Result<i64, LedgerError> {
        if self.tenant_id <= 0 || self.tenant_id != message.tenant_id {
            return Err(LedgerError::AccessDenied);
        }
        if !(1..MAX_REVISIONS).contains(&self.max_revisions) {
            return Err(LedgerError::RevisionLimit);
        }
        if !(0..=MAX_EDIT_WINDOW_SECS).contains(&self.edit_window_secs) {
            return Err(LedgerError::InvalidWindow);
        }
        message
            .created_at_secs
            .checked_add(self.edit_window_secs)
            .ok_or(LedgerError::InvalidTime)
    }
}

impl JoinRange<'_> {
    fn allows(self, message: Message, now_secs: i64) -> bool {
        if self.join_floor_seq < 0
            || !(0..=now_secs).contains(&self.joined_at_secs)
            || !(0..=now_secs).contains(&message.created_at_secs)
            || !self.contains_sequence(message.created_seq)
        {
            return false;
        }

        let seq = message.created_seq;
        if (self.generation > 1 || self.visibility == JoinRangeVisibility::FromJoin)
            && (seq <= self.join_floor_seq || message.created_at_secs < self.joined_at_secs)
        {
            return false;
        }

        match self.visibility {
            JoinRangeVisibility::FullHistory | JoinRangeVisibility::FromJoin => true,
            JoinRangeVisibility::RollingWindow { seconds } => {
                seconds > 0
                    && now_secs
                        .checked_sub(message.created_at_secs)
                        .is_some_and(|age| age <= seconds)
            }
            JoinRangeVisibility::ExplicitRange { start_seq, end_seq } => {
                start_seq > 0 && start_seq <= end_seq && (start_seq..=end_seq).contains(&seq)
            }
        }
    }

    // Validate even the tail after a match. Never bridge a gap or accept
    // a partial decision from an inconsistent snapshot.
    fn contains_sequence(self, seq: i64) -> bool {
        let mut previous_end = 0;
        let mut authorized = false;
        for &(start_seq, end_seq) in self.intervals {
            if start_seq <= previous_end || start_seq > end_seq {
                return false;
            }
            authorized |= (start_seq..=end_seq).contains(&seq);
            previous_end = end_seq;
        }
        authorized
    }
}

impl Message {
    fn authorize(self, actor: Actor, grant: Grant<'_>, now_secs: i64) -> Result<(), LedgerError> {
        let history = grant.history.ok_or(LedgerError::AccessDenied)?;
        if actor.guest
            || actor.user_id <= 0
            || actor.user_id != grant.actor_id
            || actor.tenant_id != self.tenant_id
            || grant.tenant_id != self.tenant_id
            || grant.target != self.target
            || grant.access == Access::Denied
            || history.channel.tenant_id != self.tenant_id
            || history.channel.channel_id != self.target.channel_id
            || history.member_id != actor.user_id
            || history.generation == 0
            || history.generation != grant.membership_generation
            || !history.allows(self, now_secs)
        {
            return Err(LedgerError::AccessDenied);
        }
        Ok(())
    }
}

fn actor(user: &UserPrincipal) -> Result<Actor, LedgerError> {
    Ok(Actor {
        tenant_id: user.domain_id().ok_or(LedgerError::AccessDenied)?,
        user_id: user.user().get(),
        guest: user.is_guest(),
    })
}

impl EditHistoryGuard {
    /// Start at creation only. The original deadline and cap remain ceilings
    /// even if the tenant subsequently relaxes its policy.
    pub fn new(
        message: Message,
        policy: TenantPolicy,
        holds: HoldSnapshot,
        body: &str,
    ) -> Result<Self, LedgerError> {
        policy.deadline(message)?;
        if message.created_seq <= 0 {
            return Err(LedgerError::InvalidMessage);
        }
        let ledger = MessageEditLedger::new(
            message.target,
            message.author_id,
            message.created_at_secs,
            body,
            policy.edit_window_secs,
            holds,
        )?;
        Ok(Self {
            message,
            creation_cap: policy.max_revisions,
            last_at_secs: message.created_at_secs,
            ledger,
        })
    }

    fn authorize_write(
        &self,
        actor: Actor,
        write: Write<'_>,
        action: Action,
    ) -> Result<HoldSnapshot, LedgerError> {
        self.message.authorize(actor, write.grant, write.now_secs)?;
        let moderator_delete = action == Action::Deleted && write.grant.access == Access::Moderator;
        if !matches!(write.grant.access, Access::Member | Access::Moderator)
            || (actor.user_id != self.message.author_id && !moderator_delete)
        {
            return Err(LedgerError::AccessDenied);
        }
        if write.policy.tenant_id != self.message.tenant_id {
            return Err(LedgerError::AccessDenied);
        }
        write.holds.ok_or(LedgerError::AccessDenied)
    }

    fn check_write(
        &self,
        head: MemberView<'_>,
        write: Write<'_>,
        action: Action,
    ) -> Result<(), LedgerError> {
        let MemberView::Live { revision, .. } = head else {
            return Err(LedgerError::AccessDenied);
        };
        if write.expected_revision != revision {
            return Err(LedgerError::RevisionConflict);
        }
        if write.now_secs < self.last_at_secs {
            return Err(LedgerError::InvalidTime);
        }
        let deadline = write.policy.deadline(self.message)?;
        if action == Action::Edited {
            if write.now_secs >= deadline {
                return Err(LedgerError::WindowClosed);
            }
            if revision >= self.creation_cap.min(write.policy.max_revisions) {
                return Err(LedgerError::RevisionLimit);
            }
        }
        Ok(())
    }

    /// The ledger preserves exact prior bodies across hold changes and appends
    /// a terminal marker on deletion. Only deletion can use moderator authority.
    pub fn apply(&mut self, user: &UserPrincipal, write: Write<'_>, change: Change<'_>) -> Audit {
        let action = match change {
            Change::Edit(_) => Action::Edited,
            Change::Delete => Action::Deleted,
        };
        let grant = write.grant;
        let outcome = actor(user)
            .and_then(|actor| self.authorize_write(actor, write, action))
            .and_then(|holds| {
                let member = MemberAccess::for_user(user, grant.target, grant.access);
                self.check_write(self.ledger.member_view(member)?, write, action)?;
                let revision = self.ledger.apply(
                    member,
                    write.expected_revision,
                    write.now_secs,
                    holds,
                    change,
                )?;
                self.last_at_secs = write.now_secs;
                Ok(revision)
            });
        Audit {
            tenant_id: Some(self.message.tenant_id),
            target: self.message.target,
            actor_id: user.user().get(),
            action,
            at_secs: write.now_secs,
            outcome,
        }
    }

    /// Omit hidden and deleted rows alike, even under hold. Filter before
    /// counting, paginating or deriving any other member-visible metadata.
    pub fn member_view(
        &self,
        user: &UserPrincipal,
        grant: Grant<'_>,
        now_secs: i64,
    ) -> Result<Option<LiveMessage<'_>>, LedgerError> {
        if now_secs < self.last_at_secs
            || actor(user)
                .and_then(|actor| self.message.authorize(actor, grant, now_secs))
                .is_err()
        {
            return Ok(None);
        }
        let member = MemberAccess::for_user(user, grant.target, grant.access);
        Ok(live_message(self.ledger.member_view(member)?))
    }

    pub fn admin_history<'a>(
        &'a self,
        admin: &'a AdminPrincipal,
    ) -> Result<impl Iterator<Item = Revision> + 'a, LedgerError> {
        self.ledger.admin_history(admin)
    }

    /// Only for a separately authorized and audited case covering this message.
    pub fn ediscovery<'a>(
        &'a self,
        admin: &'a AdminPrincipal,
    ) -> Result<impl Iterator<Item = Evidence<'a>>, LedgerError> {
        self.ledger.ediscovery(admin)
    }
}

fn live_message(view: MemberView<'_>) -> Option<LiveMessage<'_>> {
    match view {
        MemberView::Live { revision, body } => Some(LiveMessage { revision, body }),
        MemberView::Tombstone { .. } => None,
    }
}

// Principals can only be minted by authz. Compile both modules together in
// the isolated doctest crate so only the principal inputs need stand-ins.
#[cfg(doctest)]
/// ```rust
/// extern crate self as setjoin_authz;
/// use setjoin_chat::{reaction_pin_policy, retention_purge_plan, MANAGE, VIEW};
/// mod message_edit_ledger {
#[doc = include_str!("message_edit_ledger.rs")]
/// }
/// mod edit_history_guard {
#[doc = include_str!("edit_history_guard.rs")]
/// }
///
/// mod principals {
///     pub struct UserPrincipal { pub tenant_id: i64, pub user_id: std::num::NonZeroI64 }
///     impl UserPrincipal {
///         pub fn domain_id(&self) -> Option<i64> { Some(self.tenant_id) }
///         pub fn user(&self) -> std::num::NonZeroI64 { self.user_id }
///         pub fn is_guest(&self) -> bool { false }
///     }
///     pub struct AdminPrincipal(pub &'static str);
///     impl AdminPrincipal {
///         pub fn require_global_permission(&self, required: &[&str]) -> Result<(), ()> {
///             required.contains(&self.0).then_some(()).ok_or(())
///         }
///     }
/// }
///
/// use edit_history_guard::*;
/// use message_edit_ledger::*;
/// use principals::{AdminPrincipal, UserPrincipal};
/// use retention_purge_plan::Holds;
///
/// fn main() -> Result<(), LedgerError> {
///     let user_id = std::num::NonZeroI64::new(2).ok_or(LedgerError::InvalidMessage)?;
///     let author = UserPrincipal { tenant_id: 1, user_id };
///     let target = MessageKey { channel_id: 3, message_id: 4 };
///     let message = Message { tenant_id: 1, target, author_id: 2, created_seq: 12, created_at_secs: 100 };
///     let policy = TenantPolicy { tenant_id: 1, edit_window_secs: 60, max_revisions: 3 };
///     let clear = Holds { legal: false, litigation: false };
///     let holds = HoldSnapshot { conversation: clear, message: clear };
///     let history = JoinRange {
///         channel: reaction_pin_policy::Channel { tenant_id: 1, channel_id: 3 },
///         member_id: 2, generation: 1, join_floor_seq: 10, joined_at_secs: 90,
///         intervals: &[(1, 12)], visibility: JoinRangeVisibility::FromJoin,
///     };
///     let grant = Grant {
///         tenant_id: 1, actor_id: 2, target, access: Access::Member,
///         membership_generation: 1, history: Some(history),
///     };
///     let write = Write { grant, policy, holds: Some(holds), expected_revision: 1, now_secs: 150 };
///     let mut guard = EditHistoryGuard::new(message, policy, holds, "original")?;
///
///     let other = Grant { target: MessageKey { message_id: 9, ..target }, ..grant };
///     let foreign = UserPrincipal { tenant_id: 8, ..author };
///     for (user, grant) in [(&author, other), (&foreign, grant)] {
///         let attempt = Write { grant, expected_revision: 99, now_secs: 200, ..write };
///         assert_eq!(guard.apply(user, attempt, Change::Edit("denied")), Audit {
///             tenant_id: Some(1), target, actor_id: 2, action: Action::Edited,
///             at_secs: 200, outcome: Err(LedgerError::AccessDenied),
///         });
///     }
///     assert_eq!(guard.apply(&author, write, Change::Edit(" exact ")), Audit {
///         tenant_id: Some(1), target, actor_id: 2, action: Action::Edited,
///         at_secs: 150, outcome: Ok(2),
///     });
///     let relaxed = TenantPolicy { edit_window_secs: 120, ..policy };
///     let late = Write { expected_revision: 2, policy: relaxed, now_secs: 160, ..write };
///     let earlier = Write {
///         policy: TenantPolicy { edit_window_secs: 10, max_revisions: 2, ..policy },
///         now_secs: 149, ..late
///     };
///     for (attempt, error) in [
///         (late, LedgerError::WindowClosed),
///         (earlier, LedgerError::InvalidTime),
///         (Write { expected_revision: u32::MAX, ..write }, LedgerError::RevisionConflict),
///         (Write { now_secs: 160, ..write }, LedgerError::RevisionConflict),
///     ] {
///         assert_eq!(guard.apply(&author, attempt, Change::Edit("oops")).outcome, Err(error));
///     }
///     let rejoined = Grant {
///         membership_generation: 2,
///         history: Some(JoinRange {
///             generation: 2, join_floor_seq: 13, joined_at_secs: 120,
///             intervals: &[(1, 14)], visibility: JoinRangeVisibility::FullHistory, ..history
///         }),
///         ..grant
///     };
///     let gap = Grant {
///         history: Some(JoinRange { intervals: &[(1, 11), (13, 14)], ..history }),
///         ..grant
///     };
///     let expired = Grant {
///         history: Some(JoinRange {
///             visibility: JoinRangeVisibility::RollingWindow { seconds: 30 }, ..history
///         }),
///         ..grant
///     };
///     assert!(guard.member_view(&author, expired, 130)?.is_none());
///     assert!(guard.member_view(&author, grant, 149)?.is_none());
///     assert!(matches!(guard.member_view(&author, grant, 150)?,
///         Some(LiveMessage { revision: 2, body: " exact " })));
///     for hidden in [other, Grant { history: None, ..grant }, rejoined, gap, expired] {
///         assert!(guard.member_view(&author, hidden, 160)?.is_none());
///         let attempt = Write { grant: hidden, expected_revision: 99, ..late };
///         assert_eq!(guard.apply(&author, attempt, Change::Delete).outcome,
///             Err(LedgerError::AccessDenied));
///     }
///     assert!(matches!(guard.member_view(&author, grant, 160)?,
///         Some(LiveMessage { revision: 2, body: " exact " })));
///     assert_eq!(guard.apply(&author, late, Change::Delete).outcome, Ok(3));
///     for change in [Change::Edit("restore"), Change::Delete] {
///         let attempt = Write { expected_revision: 3, now_secs: 200, ..write };
///         assert_eq!(guard.apply(&author, attempt, change).outcome, Err(LedgerError::AccessDenied));
///     }
///     assert!(guard.member_view(&author, grant, 200)?.is_none());
///     let admin = AdminPrincipal(VIEW);
///     let case = AdminPrincipal("chat.ediscovery");
///     assert!(matches!(guard.ediscovery(&admin), Err(LedgerError::AccessDenied)));
///     assert!(matches!(guard.admin_history(&case), Err(LedgerError::AccessDenied)));
///     let history: Vec<_> = guard.admin_history(&admin)?.map(|r| (r.number, r.action)).collect();
///     assert_eq!(history, [(1, Action::Created), (2, Action::Edited), (3, Action::Deleted)]);
///     let evidence: Vec<_> = guard.ediscovery(&case)?.map(|e| (e.revision.number, e.body)).collect();
///     assert_eq!(evidence, [(1, "original"), (2, " exact "), (3, " exact ")]);
///     Ok(())
/// }
/// ```
mod guarded_history {}

#[cfg(test)]
mod tests {
    use super::JoinRangeVisibility::*;
    use super::*;
    use crate::{message_edit_ledger::MAX_BODY_BYTES, retention_purge_plan::Holds};

    const AUTHOR: Actor = Actor {
        tenant_id: 1,
        user_id: 2,
        guest: false,
    };
    const MESSAGE: Message = Message {
        tenant_id: AUTHOR.tenant_id,
        target: MessageKey {
            channel_id: 3,
            message_id: 4,
        },
        author_id: AUTHOR.user_id,
        created_seq: 12,
        created_at_secs: 100,
    };
    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: AUTHOR.tenant_id,
        edit_window_secs: 60,
        max_revisions: 3,
    };
    const CLEAR: Holds = Holds {
        legal: false,
        litigation: false,
    };
    const FREE: HoldSnapshot = HoldSnapshot {
        conversation: CLEAR,
        message: CLEAR,
    };
    const HISTORY: JoinRange<'static> = JoinRange {
        channel: Channel {
            tenant_id: AUTHOR.tenant_id,
            channel_id: MESSAGE.target.channel_id,
        },
        member_id: AUTHOR.user_id,
        generation: 1,
        join_floor_seq: 10,
        joined_at_secs: 90,
        intervals: &[(1, 6), (11, 20)],
        visibility: JoinRangeVisibility::FromJoin,
    };
    const GRANT: Grant<'static> = Grant {
        tenant_id: AUTHOR.tenant_id,
        actor_id: AUTHOR.user_id,
        target: MESSAGE.target,
        access: Access::Member,
        membership_generation: 1,
        history: Some(HISTORY),
    };
    const WRITE: Write<'static> = Write {
        grant: GRANT,
        policy: POLICY,
        holds: Some(FREE),
        expected_revision: 1,
        now_secs: 101,
    };

    fn visible(message: Message, history: JoinRange<'_>, now_secs: i64) -> bool {
        let grant = Grant {
            access: Access::ReadOnly,
            membership_generation: history.generation,
            history: Some(history),
            ..GRANT
        };
        message.authorize(AUTHOR, grant, now_secs).is_ok()
    }

    #[test]
    fn first_admission_intersects_each_policy_with_disjoint_intervals() {
        for (visibility, expected) in [
            (
                FullHistory,
                vec![1, 2, 3, 4, 5, 6, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
            ),
            (FromJoin, (11..=20).collect::<Vec<i64>>()),
            (
                RollingWindow { seconds: 14 },
                vec![6, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
            ),
            (
                ExplicitRange {
                    start_seq: 6,
                    end_seq: 12,
                },
                vec![6, 11, 12],
            ),
            (
                ExplicitRange {
                    start_seq: 11,
                    end_seq: 11,
                },
                vec![11],
            ),
            (
                ExplicitRange {
                    start_seq: 7,
                    end_seq: 10,
                },
                vec![],
            ),
        ] {
            let history = JoinRange {
                visibility,
                ..HISTORY
            };
            let rows: Vec<_> = (1..=21)
                .filter(|&created_seq| {
                    let message = Message {
                        created_seq,
                        created_at_secs: 80 + created_seq,
                        ..MESSAGE
                    };
                    visible(message, history, 100)
                })
                .collect();
            assert_eq!(rows, expected, "{visibility:?}");
        }
    }

    #[test]
    fn from_join_and_every_rejoin_require_both_sequence_and_creation_time() {
        for (generation, visibility) in [
            (1, FromJoin),
            (2, FullHistory),
            (2, FromJoin),
            (2, RollingWindow { seconds: i64::MAX }),
            (
                3,
                ExplicitRange {
                    start_seq: 1,
                    end_seq: i64::MAX,
                },
            ),
        ] {
            let history = JoinRange {
                visibility,
                generation,
                intervals: &[(1, 20)],
                ..HISTORY
            };
            for (created_seq, created_at_secs, allowed) in [
                (1, 10, false),
                (9, 89, false),
                (10, 90, false),
                (10, 91, false),
                (11, 89, false),
                (11, 90, true),
                (20, 100, true),
                (21, 100, false),
            ] {
                let message = Message {
                    created_seq,
                    created_at_secs,
                    ..MESSAGE
                };
                assert_eq!(
                    visible(message, history, 100),
                    allowed,
                    "{visibility:?} seq {created_seq}"
                );
            }
        }
    }

    #[test]
    fn history_requires_current_member_channel_tenant_and_generation() -> Result<(), LedgerError> {
        let guard = EditHistoryGuard::new(MESSAGE, POLICY, FREE, "original")?;
        let channel = HISTORY.channel;
        for history in [
            None,
            Some(JoinRange {
                member_id: 9,
                ..HISTORY
            }),
            Some(JoinRange {
                channel: Channel {
                    tenant_id: 9,
                    ..channel
                },
                ..HISTORY
            }),
            Some(JoinRange {
                channel: Channel {
                    channel_id: 9,
                    ..channel
                },
                ..HISTORY
            }),
            Some(JoinRange {
                generation: 2,
                ..HISTORY
            }),
            Some(JoinRange {
                intervals: &[(1, 11), (13, 20)],
                ..HISTORY
            }),
        ] {
            let grant = Grant {
                history,
                access: Access::Moderator,
                ..GRANT
            };
            assert_eq!(
                MESSAGE.authorize(AUTHOR, grant, 101),
                Err(LedgerError::AccessDenied)
            );
            let write = Write {
                grant,
                expected_revision: u32::MAX,
                ..WRITE
            };
            for action in [Action::Edited, Action::Deleted] {
                assert_eq!(
                    guard.authorize_write(AUTHOR, write, action),
                    Err(LedgerError::AccessDenied)
                );
            }
        }
        let stale = Grant {
            membership_generation: 2,
            ..GRANT
        };
        assert_eq!(
            MESSAGE.authorize(AUTHOR, stale, 101),
            Err(LedgerError::AccessDenied)
        );
        assert!(!visible(
            MESSAGE,
            JoinRange {
                generation: 0,
                ..HISTORY
            },
            101
        ));
        Ok(())
    }

    #[test]
    fn invalid_ranges_reject_the_entire_snapshot() {
        let invalid: &[&[(i64, i64)]] = &[
            &[],
            &[(-1, 12)],
            &[(0, 12)],
            &[(11, 12), (15, 14)],
            &[(11, 12), (12, 13)],
            &[(11, 12), (1, 2)],
            &[(11, 12), (11, 12)],
        ];
        for &intervals in invalid {
            assert!(!visible(
                MESSAGE,
                JoinRange {
                    intervals,
                    ..HISTORY
                },
                101
            ));
        }
        for (start_seq, end_seq) in [(13, 11), (0, 12), (-1, 12)] {
            let visibility = ExplicitRange { start_seq, end_seq };
            assert!(!visible(
                MESSAGE,
                JoinRange {
                    visibility,
                    ..HISTORY
                },
                101
            ));
        }
        let message = Message {
            created_seq: i64::MAX,
            ..MESSAGE
        };
        let history = JoinRange {
            intervals: &[(1, i64::MAX - 1), (i64::MAX, i64::MAX)],
            visibility: ExplicitRange {
                start_seq: i64::MAX,
                end_seq: i64::MAX,
            },
            ..HISTORY
        };
        assert!(visible(message, history, 101));
        for created_seq in [i64::MIN, -1, 0] {
            let message = Message {
                created_seq,
                ..MESSAGE
            };
            assert!(matches!(
                EditHistoryGuard::new(message, POLICY, FREE, "body"),
                Err(LedgerError::InvalidMessage)
            ));
        }
    }

    #[test]
    fn rolling_window_checks_creation_time_and_server_clock_without_overflow() {
        for (seconds, now_secs, allowed) in [
            (0, 100, false),
            (-1, 100, false),
            (1, 99, false),
            (1, 100, true),
            (1, 101, true),
            (1, 102, false),
            (i64::MIN, i64::MAX, false),
            (i64::MAX, i64::MAX, true),
            (i64::MAX, i64::MIN, false),
        ] {
            let history = JoinRange {
                visibility: RollingWindow { seconds },
                ..HISTORY
            };
            assert_eq!(visible(MESSAGE, history, now_secs), allowed);
        }
        for history in [
            JoinRange {
                joined_at_secs: -1,
                ..HISTORY
            },
            JoinRange {
                joined_at_secs: 102,
                ..HISTORY
            },
            JoinRange {
                join_floor_seq: -1,
                ..HISTORY
            },
        ] {
            assert!(!visible(
                MESSAGE,
                JoinRange {
                    visibility: FullHistory,
                    ..history
                },
                101
            ));
        }
    }

    #[test]
    fn reject_invalid_policies_and_initial_snapshots() {
        let new = |policy| EditHistoryGuard::new(MESSAGE, policy, FREE, "original");
        for tenant_id in [0, -1, 8] {
            assert!(matches!(
                new(TenantPolicy {
                    tenant_id,
                    ..POLICY
                }),
                Err(LedgerError::AccessDenied)
            ));
        }
        for max_revisions in [0, MAX_REVISIONS, u32::MAX] {
            assert!(matches!(
                new(TenantPolicy {
                    max_revisions,
                    ..POLICY
                }),
                Err(LedgerError::RevisionLimit)
            ));
        }
        for edit_window_secs in [-1, MAX_EDIT_WINDOW_SECS + 1, i64::MAX] {
            assert!(matches!(
                new(TenantPolicy {
                    edit_window_secs,
                    ..POLICY
                }),
                Err(LedgerError::InvalidWindow)
            ));
        }
        for created_at_secs in [-1, i64::MAX] {
            let message = Message {
                created_at_secs,
                ..MESSAGE
            };
            assert!(matches!(
                EditHistoryGuard::new(message, POLICY, FREE, "body"),
                Err(LedgerError::InvalidTime)
            ));
        }
        let over = "a".repeat(MAX_BODY_BYTES + 1);
        for body in ["", " \t", "a\0b", &over] {
            assert!(matches!(
                EditHistoryGuard::new(MESSAGE, POLICY, FREE, body),
                Err(LedgerError::InvalidBody)
            ));
        }
    }

    #[test]
    fn scope_and_author_are_checked_before_policy_details() -> Result<(), LedgerError> {
        let guard = EditHistoryGuard::new(MESSAGE, POLICY, FREE, "original")?;
        let expired = Write {
            now_secs: 160,
            ..WRITE
        };
        for actor in [
            Actor {
                guest: true,
                ..AUTHOR
            },
            Actor {
                tenant_id: 2,
                ..AUTHOR
            },
            Actor {
                user_id: 5,
                ..AUTHOR
            },
        ] {
            assert_eq!(
                guard.authorize_write(actor, expired, Action::Edited),
                Err(LedgerError::AccessDenied)
            );
        }
        for grant in [
            Grant {
                access: Access::Denied,
                ..GRANT
            },
            Grant {
                access: Access::ReadOnly,
                ..GRANT
            },
            Grant {
                tenant_id: 2,
                ..GRANT
            },
            Grant {
                actor_id: 5,
                ..GRANT
            },
            Grant {
                target: MessageKey {
                    channel_id: 5,
                    ..MESSAGE.target
                },
                ..GRANT
            },
            Grant {
                target: MessageKey {
                    message_id: 5,
                    ..MESSAGE.target
                },
                ..GRANT
            },
        ] {
            for action in [Action::Edited, Action::Deleted] {
                assert_eq!(
                    guard.authorize_write(AUTHOR, Write { grant, ..expired }, action),
                    Err(LedgerError::AccessDenied)
                );
            }
        }
        let other = Actor {
            user_id: 6,
            ..AUTHOR
        };
        for access in [Access::Member, Access::Moderator] {
            let grant = Grant {
                actor_id: other.user_id,
                history: Some(JoinRange {
                    member_id: other.user_id,
                    ..HISTORY
                }),
                access,
                ..GRANT
            };
            let write = Write { grant, ..expired };
            assert_eq!(
                guard.authorize_write(other, write, Action::Edited),
                Err(LedgerError::AccessDenied)
            );
            assert_eq!(
                guard.authorize_write(other, write, Action::Deleted).is_ok(),
                access == Access::Moderator
            );
        }
        Ok(())
    }

    fn live(revision: u32) -> MemberView<'static> {
        MemberView::Live {
            revision,
            body: "original",
        }
    }

    #[test]
    fn ledger_errors_precede_window_and_cap_errors() -> Result<(), LedgerError> {
        let guard = EditHistoryGuard::new(MESSAGE, POLICY, FREE, "original")?;
        let expired = Write {
            now_secs: 160,
            expected_revision: u32::MAX,
            ..WRITE
        };
        let capped = Write {
            policy: TenantPolicy {
                max_revisions: 1,
                ..POLICY
            },
            now_secs: 99,
            ..WRITE
        };
        for action in [Action::Edited, Action::Deleted] {
            assert_eq!(
                guard.check_write(MemberView::Tombstone { revision: 2 }, expired, action),
                Err(LedgerError::AccessDenied)
            );
            assert_eq!(
                guard.check_write(live(1), expired, action),
                Err(LedgerError::RevisionConflict)
            );
            assert_eq!(
                guard.check_write(live(1), capped, action),
                Err(LedgerError::InvalidTime)
            );
        }
        Ok(())
    }

    #[test]
    fn current_window_is_half_open_and_anchored_to_creation() -> Result<(), LedgerError> {
        let guard = EditHistoryGuard::new(MESSAGE, POLICY, FREE, "original")?;
        for (edit_window_secs, now_secs, allowed) in [
            (0, 100, false),
            (1, 100, true),
            (1, 101, false),
            (60, 159, true),
            (60, 160, false),
            (60, i64::MAX, false),
        ] {
            let write = Write {
                policy: TenantPolicy {
                    edit_window_secs,
                    ..POLICY
                },
                expected_revision: 2,
                now_secs,
                ..WRITE
            };
            let result = guard.check_write(live(2), write, Action::Edited);
            if allowed {
                result?;
            } else {
                assert_eq!(result, Err(LedgerError::WindowClosed));
            }
            guard.check_write(live(2), write, Action::Deleted)?;
        }
        Ok(())
    }

    #[test]
    fn enforce_both_caps_and_keep_a_deletion_slot_under_hold() -> Result<(), LedgerError> {
        let guard = EditHistoryGuard::new(MESSAGE, POLICY, FREE, "original")?;
        let held = HoldSnapshot {
            conversation: Holds {
                legal: true,
                ..CLEAR
            },
            message: Holds {
                litigation: true,
                ..CLEAR
            },
        };
        for (max_revisions, expected_revision, allowed) in [
            (1, 1, false),
            (2, 1, true),
            (2, 2, false),
            (3, 2, true),
            (3, 3, false),
            (MAX_REVISIONS - 1, 3, false),
        ] {
            let write = Write {
                policy: TenantPolicy {
                    max_revisions,
                    ..POLICY
                },
                holds: Some(held),
                expected_revision,
                ..WRITE
            };
            assert_eq!(guard.authorize_write(AUTHOR, write, Action::Edited)?, held);
            let result = guard.check_write(live(expected_revision), write, Action::Edited);
            if allowed {
                result?;
            } else {
                assert_eq!(result, Err(LedgerError::RevisionLimit));
            }
            assert_eq!(guard.authorize_write(AUTHOR, write, Action::Deleted)?, held);
            guard.check_write(live(expected_revision), write, Action::Deleted)?;
        }
        for write in [
            Write {
                holds: None,
                ..WRITE
            },
            Write {
                policy: TenantPolicy {
                    tenant_id: 5,
                    ..POLICY
                },
                ..WRITE
            },
        ] {
            for action in [Action::Edited, Action::Deleted] {
                assert_eq!(
                    guard.authorize_write(AUTHOR, write, action),
                    Err(LedgerError::AccessDenied)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn member_projection_omits_the_entire_tombstone() {
        assert!(live_message(MemberView::Tombstone { revision: 3 }).is_none());
        assert!(matches!(
            live_message(MemberView::Live {
                revision: 2,
                body: " exact "
            }),
            Some(LiveMessage {
                revision: 2,
                body: " exact "
            })
        ));
    }
}
