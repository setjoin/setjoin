//! RFC 2177 / RFC 5465 count summaries for one authenticated mailbox.
//!
//! The host resolves the subscription, supplies effective grants and reads
//! committed snapshots. Events carry no authority or counters. Send ordered
//! removals (EXPUNGE or VANISHED) before these summaries. Command framing,
//! MOVE command replies and write authorization stay with the caller.
#![forbid(unsafe_code)]

use crate::idle_notify::{Enqueued, EventKind, FolderKey, Mailbox, Mode, Planner, MAX_PENDING};
use crate::quota_move::{self, Destination, DestinationUids, MoveKind, MovePlan, SourceMessage};
use crate::shared_namespace::{Grant, Permission};
use std::collections::BTreeSet;

pub const MAX_EVENTS: usize = 4096;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_NAME_BYTES: usize = 4096;
const MAX_SET_BYTES: usize = 65_536;
const MAX_MOVE_MESSAGES: usize = 65_536;
const MAX_ROOTS: usize = 64;
const MAX_GRANT_ENTRIES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidBudget,
    InputTooLarge,
    InvalidSnapshot,
    BudgetExceeded,
    Move(quota_move::Error),
}

/// Limits apply to the whole batch after filtering and coalescing.
/// Bytes include all quoting, UTF-8 and CRLF terminators.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub lines: usize,
    pub bytes: usize,
}

/// An exact subscription with its effective grant at event admission.
/// Supply explicit Read for authorized personal folders too. A mailbox
/// name, namespace prefix or selection never confers permission.
#[derive(Clone, Copy, Debug)]
pub struct Watch<'a> {
    pub key: FolderKey,
    pub grant: Grant<'a>,
}

/// The grant must come from the same fresh read as these counters.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub mailbox: Mailbox<'a>,
    pub grant: Grant<'a>,
}

fn readable(grant: Grant<'_>) -> Result<bool, Error> {
    match grant {
        Grant::Revoked => Ok(false),
        Grant::Active(rights) if rights.len() > MAX_GRANT_ENTRIES => Err(Error::InputTooLarge),
        Grant::Active(rights) => Ok(rights.contains(&Permission::Read)),
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Change(FolderKey, EventKind),
    Move(CommittedMove),
}

/// Keep both wakeups in one event so a batch can be retried atomically.
#[derive(Clone, Copy, Debug)]
pub struct CommittedMove {
    source: FolderKey,
    destination: FolderKey,
}

pub struct PreparedMove {
    source: FolderKey,
    destination: FolderKey,
    plan: MovePlan,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    Committed,
    RolledBack,
    Unknown,
}

impl PreparedMove {
    /// Use the entries for the atomic transfer. The listener owns command
    /// replies, including the self-MOVE exception to removal reporting.
    pub fn plan(&self) -> &MovePlan {
        &self.plan
    }

    /// Consume the plan only after resolving the transaction outcome.
    /// Empty UID MOVE and self-MOVE leave membership counts unchanged.
    pub fn finish(self, outcome: CommitOutcome) -> Option<Event> {
        if outcome != CommitOutcome::Committed
            || self.plan.entries().is_empty()
            || self.source == self.destination
        {
            return None;
        }
        Some(Event::Move(CommittedMove {
            source: self.source,
            destination: self.destination,
        }))
    }
}

/// Recreate on selection, mailbox or NOTIFY subscription changes.
pub struct Bridge {
    user_id: i64,
    mailbox_id: i64,
    selected: Option<FolderKey>,
    mode: Mode,
}

impl Bridge {
    pub fn new(
        user_id: i64,
        mailbox_id: i64,
        selected: Option<FolderKey>,
        mode: Mode,
    ) -> Result<Self, Error> {
        let bridge = Self {
            user_id,
            mailbox_id,
            selected,
            mode,
        };
        if user_id <= 0 || mailbox_id <= 0 || selected.is_some_and(|key| !bridge.in_scope(key)) {
            return Err(Error::InvalidScope);
        }
        Ok(bridge)
    }

    fn in_scope(&self, key: FolderKey) -> bool {
        key.user_id == self.user_id && key.mailbox_id == self.mailbox_id && key.tag_id > 0
    }

    /// Bind both endpoints before planning. The caller must resolve the
    /// destination and its charged roots for this exact key and commit the
    /// plan against the same source snapshot and UID reservation.
    pub fn prepare_move(
        &self,
        kind: MoveKind,
        set: &str,
        source: FolderKey,
        messages: &[SourceMessage],
        destination: FolderKey,
        target: Destination<'_>,
    ) -> Result<PreparedMove, Error> {
        if !self.in_scope(source) || !self.in_scope(destination) {
            return Err(Error::InvalidScope);
        }
        if set.len() > MAX_SET_BYTES
            || messages.len() > MAX_MOVE_MESSAGES
            || target.mailbox.len() > MAX_NAME_BYTES
            || matches!(target.uids, DestinationUids::Assigned(ids) if ids.len() > MAX_MOVE_MESSAGES)
            || target.quota_roots.len() > MAX_ROOTS
            || target
                .quota_roots
                .iter()
                .any(|root| root.name.len() > MAX_NAME_BYTES || root.resources.len() > 4)
        {
            return Err(Error::InputTooLarge);
        }
        let plan = quota_move::plan_move(kind, set, messages, target).map_err(Error::Move)?;
        Ok(PreparedMove {
            source,
            destination,
            plan,
        })
    }

    /// Produce complete lines in first-event order or no output on error.
    /// Retain the input batch for retry with fresh snapshots. A missing row
    /// suppresses that folder, including a previously readable selection.
    pub fn responses(
        &self,
        events: &[Event],
        watches: &[Watch<'_>],
        current: &[Snapshot<'_>],
        budget: Budget,
    ) -> Result<Vec<String>, Error> {
        if events.len() > MAX_EVENTS || watches.len() > MAX_PENDING || current.len() > MAX_PENDING {
            return Err(Error::InputTooLarge);
        }
        if !(1..=MAX_RESPONSE_BYTES).contains(&budget.bytes) {
            return Err(Error::InvalidBudget);
        }
        let mut planner = Planner::new(self.user_id, self.selected, self.mode, budget.lines)
            .map_err(|_| Error::InvalidBudget)?;
        let visible = self.visible(watches, current)?;
        // Bound temporary formatting space too. Each STATUS must contain
        // at least the unescaped name. Charge it once per distinct folder.
        let mut name_budget = budget.bytes;
        let mut enqueue = |key, kind| {
            let Some(mailbox) = visible.iter().find(|m| m.key == key) else {
                return Ok(());
            };
            let result = planner
                .enqueue(key, kind, &[mailbox.key])
                .map_err(|_| Error::BudgetExceeded)?;
            if result != Enqueued::Queued {
                return Ok(());
            }
            if mailbox.name.len() > MAX_NAME_BYTES {
                return Err(Error::InputTooLarge);
            }
            if self.selected != Some(key) {
                name_budget = name_budget
                    .checked_sub(mailbox.name.len())
                    .ok_or(Error::BudgetExceeded)?;
            }
            Ok(())
        };
        for &event in events {
            match event {
                Event::Change(key, kind) => enqueue(key, kind)?,
                Event::Move(moved) => {
                    enqueue(moved.source, EventKind::MessageExpunge)?;
                    enqueue(moved.destination, EventKind::MessageNew)?;
                }
            }
        }
        let lines = planner
            .drain(&visible)
            .map_err(|_| Error::InvalidSnapshot)?;
        let mut remaining = budget.bytes;
        for line in &lines {
            remaining = remaining
                .checked_sub(line.len())
                .ok_or(Error::BudgetExceeded)?;
        }
        Ok(lines)
    }

    fn visible<'a>(
        &self,
        watches: &[Watch<'_>],
        current: &[Snapshot<'a>],
    ) -> Result<Vec<Mailbox<'a>>, Error> {
        let mut seen = BTreeSet::new();
        let mut visible = Vec::new();
        for &Watch { key, grant } in watches {
            if !self.in_scope(key) {
                continue;
            }
            if !seen.insert(key.tag_id) {
                return Err(Error::InvalidSnapshot);
            }
            if !readable(grant)? {
                continue;
            }
            let mut matches = current.iter().filter(|s| s.mailbox.key == key);
            let Some(snapshot) = matches.next() else {
                continue;
            };
            if matches.next().is_some() {
                return Err(Error::InvalidSnapshot);
            }
            if readable(snapshot.grant)? {
                visible.push(snapshot.mailbox);
            }
        }
        Ok(visible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::{EventKind::*, EventMask};
    use crate::quota_move::{Quota, QuotaResource, QuotaRoot};
    use std::num::NonZeroU32;

    const INBOX: FolderKey = FolderKey {
        user_id: 1,
        mailbox_id: 2,
        tag_id: 3,
    };
    const TEAM: FolderKey = FolderKey { tag_id: 4, ..INBOX };
    const FOREIGN: FolderKey = FolderKey {
        mailbox_id: 5,
        ..TEAM
    };
    const READ: Grant<'static> = Grant::Active(&[Permission::Read]);
    const BOTH: [Watch<'static>; 2] = [
        Watch {
            key: INBOX,
            grant: READ,
        },
        Watch {
            key: TEAM,
            grant: READ,
        },
    ];
    const BUDGET: Budget = Budget {
        lines: 2,
        bytes: 512,
    };
    const EXISTS: &str = "* 5 EXISTS\r\n";
    const STATUS: &str = "* STATUS \"Shared/Team\" (MESSAGES 7 UNSEEN 2 UIDNEXT 12)\r\n";

    fn snapshot(key: FolderKey) -> Snapshot<'static> {
        Snapshot {
            mailbox: Mailbox {
                key,
                name: if key == INBOX { "INBOX" } else { "Shared/Team" },
                messages: if key == INBOX { 5 } else { 7 },
                unseen: 2,
                uid_next: NonZeroU32::new(12).unwrap(),
            },
            grant: READ,
        }
    }

    fn bridge(mode: Mode) -> Bridge {
        Bridge::new(1, 2, Some(INBOX), mode).unwrap()
    }

    #[test]
    fn idle_only_reports_readable_selected_message_changes() {
        let idle = Bridge::new(1, 2, Some(TEAM), Mode::Idle).unwrap();
        let current = [snapshot(INBOX), snapshot(TEAM)];
        let ignored = [
            Event::Change(INBOX, MessageNew),
            Event::Change(TEAM, MailboxName),
        ];
        assert!(idle
            .responses(&ignored, &BOTH, &current, BUDGET)
            .unwrap()
            .is_empty());
        let events = [
            Event::Change(TEAM, MessageNew),
            Event::Change(TEAM, FlagChange),
        ];
        let one = Budget {
            lines: 1,
            bytes: 12,
        };
        assert_eq!(
            idle.responses(&events, &BOTH, &current, one).unwrap(),
            ["* 7 EXISTS\r\n"]
        );
        let unselected = Bridge::new(1, 2, None, Mode::Idle).unwrap();
        assert!(unselected
            .responses(&events, &BOTH, &current, one)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn shared_read_is_required_twice_even_for_selection() {
        let event = [Event::Change(TEAM, MessageNew)];
        for selected in [Some(TEAM), Some(INBOX)] {
            let notify = Bridge::new(1, 2, selected, Mode::Notify(EventMask::ALL)).unwrap();
            for denied in [
                Grant::Revoked,
                Grant::Active(&[]),
                Grant::Active(&[
                    Permission::Lookup,
                    Permission::Insert,
                    Permission::Administer,
                ]),
            ] {
                let watch = [Watch {
                    key: TEAM,
                    grant: denied,
                }];
                let revoked = Snapshot {
                    grant: denied,
                    ..snapshot(TEAM)
                };
                assert!(notify
                    .responses(&event, &watch, &[snapshot(TEAM)], BUDGET)
                    .unwrap()
                    .is_empty());
                assert!(notify
                    .responses(&event, &BOTH, &[revoked], BUDGET)
                    .unwrap()
                    .is_empty());
            }
        }
    }

    #[test]
    fn matching_names_or_partial_identities_cannot_cross_scope() {
        let notify = bridge(Mode::Notify(EventMask::ALL));
        for other in [
            FOREIGN,
            FolderKey { user_id: 6, ..TEAM },
            FolderKey { tag_id: 0, ..TEAM },
        ] {
            assert!(matches!(
                Bridge::new(1, 2, Some(other), Mode::Idle),
                Err(Error::InvalidScope)
            ));
            let watches = [
                BOTH[1],
                Watch {
                    key: other,
                    grant: READ,
                },
            ];
            let current = [snapshot(TEAM), snapshot(other)];
            let foreign = [Event::Change(other, MessageNew)];
            assert!(notify
                .responses(&foreign, &watches, &current, BUDGET)
                .unwrap()
                .is_empty());
            let local = [Event::Change(TEAM, MessageNew)];
            assert!(notify
                .responses(&local, &watches[1..], &current, BUDGET)
                .unwrap()
                .is_empty());
            assert!(notify
                .responses(&local, &watches, &current[1..], BUDGET)
                .unwrap()
                .is_empty());
        }
    }

    #[test]
    fn coalesced_lines_are_charged_in_wire_bytes_and_can_be_retried() {
        let notify = bridge(Mode::Notify(EventMask::ALL));
        let events = [
            Event::Change(TEAM, MailboxName),
            Event::Change(INBOX, MessageNew),
            Event::Change(TEAM, FlagChange),
        ];
        let mut team = snapshot(TEAM);
        team.mailbox.name = "Shared/\"中\"\\";
        let current = [snapshot(INBOX), team];
        let status = "* STATUS \"Shared/\\\"中\\\"\\\\\" (MESSAGES 7 UNSEEN 2 UIDNEXT 12)\r\n";
        let exact = Budget {
            lines: 2,
            bytes: status.len() + EXISTS.len(),
        };
        let short = Budget {
            bytes: exact.bytes - 1,
            ..exact
        };
        assert_eq!(
            notify.responses(&events, &BOTH, &current, short),
            Err(Error::BudgetExceeded)
        );
        assert_eq!(
            notify.responses(&events, &BOTH, &current, exact).unwrap(),
            [status, EXISTS]
        );
        team.grant = Grant::Revoked;
        let one = Budget {
            lines: 1,
            bytes: EXISTS.len(),
        };
        assert_eq!(
            notify
                .responses(&events, &BOTH, &[snapshot(INBOX), team], one)
                .unwrap(),
            [EXISTS]
        );
    }

    #[test]
    fn ambiguous_or_invalid_snapshots_fail_the_entire_batch() {
        let notify = bridge(Mode::Notify(EventMask::ALL));
        let events = [
            Event::Change(INBOX, MessageNew),
            Event::Change(TEAM, FlagChange),
        ];
        let inbox = snapshot(INBOX);
        let team = snapshot(TEAM);
        let revoked = Snapshot {
            grant: Grant::Revoked,
            ..team
        };
        let mut malformed = team;
        malformed.mailbox.name = "Shared/A\r\n* BYE";
        let mut inconsistent = team;
        inconsistent.mailbox.unseen = 8;
        for current in [
            &[inbox, team, revoked][..],
            &[inbox, malformed],
            &[inbox, inconsistent],
        ] {
            assert_eq!(
                notify.responses(&events, &BOTH, current, BUDGET),
                Err(Error::InvalidSnapshot)
            );
        }
        let duplicate = [
            BOTH[1],
            Watch {
                key: TEAM,
                grant: Grant::Revoked,
            },
        ];
        assert_eq!(
            notify.responses(&events, &duplicate, &[team], BUDGET),
            Err(Error::InvalidSnapshot)
        );
    }

    fn prepare(
        bridge: &Bridge,
        key: FolderKey,
        set: &str,
        limit: u64,
    ) -> Result<PreparedMove, Error> {
        let message = SourceMessage {
            uid: 8,
            deleted: false,
            storage: 3,
            annotation_storage: 0,
        };
        let quota = Quota {
            resource: QuotaResource::Storage,
            usage: 4,
            limit,
        };
        let destination = Destination {
            mailbox: snapshot(key).mailbox.name,
            uid_validity: 5,
            uids: DestinationUids::Consecutive(11),
            quota_roots: &[QuotaRoot {
                name: "",
                resources: &[quota],
            }],
        };
        bridge.prepare_move(MoveKind::UidMove, set, INBOX, &[message], key, destination)
    }

    #[test]
    fn quota_failure_noop_and_unconfirmed_transactions_cannot_publish() {
        let notify = bridge(Mode::Notify(EventMask::ALL));
        assert!(matches!(
            prepare(&notify, TEAM, "8", 6),
            Err(Error::Move(quota_move::Error::OverQuota(
                QuotaResource::Storage
            )))
        ));
        for key in [FOREIGN, FolderKey { user_id: 6, ..TEAM }] {
            assert!(matches!(
                prepare(&notify, key, "8", 7),
                Err(Error::InvalidScope)
            ));
        }
        for outcome in [CommitOutcome::RolledBack, CommitOutcome::Unknown] {
            assert!(prepare(&notify, TEAM, "8", 7)
                .unwrap()
                .finish(outcome)
                .is_none());
        }
        assert!(prepare(&notify, TEAM, "9", 7)
            .unwrap()
            .finish(CommitOutcome::Committed)
            .is_none());
    }

    #[test]
    fn self_move_does_not_signal_a_removal_or_arrival() {
        let notify = bridge(Mode::Notify(EventMask::ALL));
        let prepared = prepare(&notify, INBOX, "8", 7).unwrap();
        assert_eq!(prepared.plan().entries().len(), 1);
        assert!(prepared.finish(CommitOutcome::Committed).is_none());
    }

    #[test]
    fn committed_move_coalesces_both_sides_and_filters_them_independently() {
        let notify = bridge(Mode::Notify(EventMask::ALL));
        let prepared = prepare(&notify, TEAM, "8,8", 7).unwrap();
        assert_eq!(prepared.plan().entries().len(), 1);
        let moved = prepared.finish(CommitOutcome::Committed).unwrap();
        let events = [moved, Event::Change(TEAM, MessageNew)];
        let current = [snapshot(INBOX), snapshot(TEAM)];
        let one = Budget { lines: 1, ..BUDGET };
        assert_eq!(
            notify.responses(&events, &BOTH, &current, one),
            Err(Error::BudgetExceeded)
        );
        assert_eq!(
            notify.responses(&events, &BOTH, &current, BUDGET).unwrap(),
            [EXISTS, STATUS]
        );
        let new_only = bridge(Mode::Notify(EventMask::new(&[MessageNew])));
        assert_eq!(
            new_only.responses(&[moved], &BOTH, &current, one).unwrap(),
            [STATUS]
        );
        assert_eq!(
            bridge(Mode::Idle)
                .responses(&[moved], &BOTH, &current, one)
                .unwrap(),
            [EXISTS]
        );
        assert_eq!(
            notify
                .responses(&[moved], &BOTH, &current[..1], one)
                .unwrap(),
            [EXISTS]
        );
        assert_eq!(
            notify
                .responses(&[moved], &BOTH[1..], &current, one)
                .unwrap(),
            [STATUS]
        );
    }

    #[test]
    fn full_event_batch_spends_only_one_line_for_one_visible_folder() {
        let notify = bridge(Mode::Notify(EventMask::new(&[MessageNew])));
        let mut events = vec![Event::Change(TEAM, MessageNew); MAX_EVENTS];
        events[0] = Event::Change(FOREIGN, MessageNew);
        events[1] = Event::Change(INBOX, FlagChange);
        let current = [snapshot(TEAM), snapshot(INBOX), snapshot(FOREIGN)];
        let one = Budget {
            lines: 1,
            bytes: STATUS.len(),
        };
        assert_eq!(
            notify.responses(&events, &BOTH, &current, one).unwrap(),
            [STATUS]
        );
    }

    #[test]
    fn oversized_inputs_and_invalid_budgets_fail_before_processing() {
        let notify = bridge(Mode::Notify(EventMask::NONE));
        for budget in [
            Budget { lines: 0, ..BUDGET },
            Budget {
                lines: MAX_PENDING + 1,
                ..BUDGET
            },
            Budget { bytes: 0, ..BUDGET },
            Budget {
                bytes: usize::MAX,
                ..BUDGET
            },
        ] {
            assert_eq!(
                notify.responses(&[], &[], &[], budget),
                Err(Error::InvalidBudget)
            );
        }
        let events = vec![Event::Change(INBOX, MessageNew); MAX_EVENTS + 1];
        assert_eq!(
            notify.responses(&events, &BOTH, &[], BUDGET),
            Err(Error::InputTooLarge)
        );
        let oversized = "8".repeat(MAX_SET_BYTES + 1);
        assert!(matches!(
            prepare(&notify, TEAM, &oversized, 7),
            Err(Error::InputTooLarge)
        ));
        let oversized_grant = Watch {
            key: TEAM,
            grant: Grant::Active(&[Permission::Read; MAX_GRANT_ENTRIES + 1]),
        };
        assert_eq!(
            notify.responses(&[], &[oversized_grant], &[snapshot(TEAM)], BUDGET),
            Err(Error::InputTooLarge)
        );
    }
}
