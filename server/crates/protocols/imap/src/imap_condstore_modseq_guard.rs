//! RFC 7162 preflight for one tenant-budgeted selection. Serialize observations,
//! command admission and delivery. Use one committed folder snapshot and keep
//! the guard until deselection. An interrupted delivery must be observed as
//! an abort. FullResync requires discarding the client's cached UID mapping.
#![forbid(unsafe_code)]

pub use crate::condstore_modseq_cap_guard::Binding;
use crate::expunge_vanished_plan::UidRange;
pub use crate::expunge_vanished_plan::MAX_RANGES;
use crate::qresync_modseq_fence::{validate_sequence_set, Error as SetError};
use crate::qresync_plan::Checkpoint;
use crate::select_mailbox_acl_guard::Selection;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

// The journal and the conditional STORE planner use PostgreSQL bigint.
const MAX_MODSEQ: u64 = i64::MAX as u64;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_vanished_ranges: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Error> {
        if !(1..=ceiling).contains(&self.max_vanished_ranges) {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted host evidence. Keep the original binding (including tag and
/// UIDVALIDITY) separate from the current server checkpoint.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub checkpoint: Checkpoint,
    pub eligible: bool,
    pub revoked: bool,
    pub aborted: bool,
    pub read_only: bool,
    /// Effective rights after negative ACLs.
    pub grant: Grant<'a>,
    pub policy: Policy,
    pub qresync_enabled: bool,
    /// Complete (cached, current] history before coalescing. Use None for
    /// missing or truncated history and Some(&[]) for a known empty delta.
    pub vanished: Option<&'a [UidRange]>,
}

#[derive(Clone, Copy)]
pub enum Request<'a> {
    UnchangedSince {
        value: u64,
        /// Distinct STORE rights required by the resolved flag operation.
        required: &'a [Permission],
    },
    Qresync {
        cached: Checkpoint,
    },
}

/// STORE still requires per-row conflict and flag checks under the write
/// locks. Only the reducer can allocate a new MODSEQ.
#[must_use]
pub enum Plan {
    ConflictAll,
    Store { minimum_next_modseq: u64 },
    Vanished(Vec<UidRange>),
}

/// Fixed internal categories. Never include input values in wire failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    FullResync,
    InvalidTime,
    InvalidPolicy,
    InvalidModSeq,
    ModSeqRegression,
    ModSeqExhausted,
    InvalidHistory,
    LimitExceeded,
    Capacity,
}

pub struct Guard<'a> {
    selected: &'a Selection,
    binding: Binding,
    ceiling: Policy,
    held_floor: u64,
    last_now: i64,
    terminal: Option<Error>,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Error> {
    let folder = binding.folder;
    if binding.generation == Generation(0)
        || user.domain_id() != Some(folder.tenant_id)
        || user.user().get() != folder.key.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != folder.key.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl<'a> Guard<'a> {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        selected: &'a Selection,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        let binding = Binding {
            folder: selected.folder(),
            generation: user.generation(),
            uid_validity: selected.checkpoint().uid_validity,
        };
        require_direct_user(user, mailbox, binding)?;
        Self::bind_verified(selected, binding, ceiling)
    }

    fn bind_verified(
        selected: &'a Selection,
        binding: Binding,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        // Selection already validates positive folder IDs and checkpoint.
        let checkpoint = selected.checkpoint();
        if binding.folder != selected.folder()
            || binding.generation == Generation(0)
            || binding.uid_validity == 0
            || binding.uid_validity != checkpoint.uid_validity
        {
            return Err(Error::AccessDenied);
        }
        ceiling.validate(MAX_RANGES)?;
        Ok(Self {
            selected,
            binding,
            ceiling,
            held_floor: checkpoint.highest_modseq,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless lifecycle input. A foreign event cannot discover or install
    /// a terminal reason. A server epoch change requires a fresh selection.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.grant, Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else if live.checkpoint.uid_validity != self.binding.uid_validity {
            Error::FullResync
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Plan, Error> {
        self.admit(live, request, now, || {
            require_direct_user(user, mailbox, live.binding)?;
            if matches!(request, Request::UnchangedSince { .. })
                && !mailbox.authority().can_mutate()
            {
                return Err(Error::AccessDenied);
            }
            Ok(())
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Plan, Error> {
        self.observe(live)?;
        authorize()?;
        live.authorize(self.selected, request)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        live.policy.validate(self.ceiling.max_vanished_ranges)?;
        let highest = live.checkpoint.highest_modseq;
        if !(1..=MAX_MODSEQ).contains(&highest) {
            return Err(Error::InvalidModSeq);
        }
        if highest < self.held_floor {
            return Err(Error::ModSeqRegression);
        }
        let plan = match request {
            Request::UnchangedSince { value, .. } => {
                if value > highest {
                    return Err(Error::InvalidModSeq);
                }
                if value == 0 {
                    Plan::ConflictAll
                } else {
                    let minimum_next_modseq = highest
                        .checked_add(1)
                        .filter(|&next| next <= MAX_MODSEQ)
                        .ok_or(Error::ModSeqExhausted)?;
                    Plan::Store {
                        minimum_next_modseq,
                    }
                }
            }
            Request::Qresync { cached } => live.plan_vanished(cached)?,
        };
        // Only a complete plan can advance either watermark. A proposed
        // STORE bump is not evidence that the transaction committed.
        self.held_floor = highest;
        self.last_now = now;
        Ok(plan)
    }
}

impl Snapshot<'_> {
    fn authorize(self, selected: &Selection, request: Request<'_>) -> Result<(), Error> {
        use Permission::{Lookup, Read, SetDeleted, SetSeen, WriteFlags};

        let Grant::Active(rights) = self.grant else {
            return Err(Error::Revoked);
        };
        if !self.eligible
            || rights.len() > 11
            || !rights.contains(&Lookup)
            || !rights.contains(&Read)
        {
            return Err(Error::AccessDenied);
        }
        match request {
            Request::Qresync { .. } => {
                if !self.qresync_enabled {
                    return Err(Error::AccessDenied);
                }
            }
            Request::UnchangedSince { mut required, .. } => {
                if selected.is_read_only() || self.read_only || !(1..=3).contains(&required.len()) {
                    return Err(Error::AccessDenied);
                }
                while let Some((right, rest)) = required.split_first() {
                    if !matches!(right, SetSeen | WriteFlags | SetDeleted)
                        || !rights.contains(right)
                        || rest.contains(right)
                    {
                        return Err(Error::AccessDenied);
                    }
                    required = rest;
                }
            }
        }
        Ok(())
    }

    fn plan_vanished(self, cached: Checkpoint) -> Result<Plan, Error> {
        // Stale client input cannot terminate a valid server selection.
        if cached.uid_validity != self.checkpoint.uid_validity {
            return Err(Error::FullResync);
        }
        if !(1..=self.checkpoint.highest_modseq).contains(&cached.highest_modseq) {
            return Err(Error::InvalidModSeq);
        }
        let ranges = self.vanished.ok_or(Error::FullResync)?;
        if ranges.len() > self.policy.max_vanished_ranges {
            return Err(Error::LimitExceeded);
        }
        if !ranges.is_empty() {
            if self.checkpoint.highest_modseq == cached.highest_modseq {
                return Err(Error::InvalidHistory);
            }
            validate_sequence_set(ranges).map_err(|error| match error {
                SetError::LimitExceeded => Error::LimitExceeded,
                _ => Error::InvalidHistory,
            })?;
        }
        let mut vanished = Vec::new();
        vanished
            .try_reserve(ranges.len())
            .map_err(|_| Error::Capacity)?;
        vanished.extend_from_slice(ranges);
        Ok(Plan::Vanished(vanished))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use crate::namespace_acl_guard::{Guard as NamespaceGuard, Mailbox, Namespace, Prefixes};
    use crate::notify_event_guard::{Acl, Folder};
    use crate::select_mailbox_acl_guard as select;
    use Error::*;
    use Permission::{Lookup, Read, SetSeen, WriteFlags};

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const BINDING: Binding = Binding {
        folder: FOLDER,
        generation: Generation(5),
        uid_validity: 6,
    };
    const POLICY: Policy = Policy {
        max_vanished_ranges: 2,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        checkpoint: checkpoint(10),
        eligible: true,
        revoked: false,
        aborted: false,
        read_only: false,
        grant: Grant::Active(&[Lookup, Read, SetSeen]),
        policy: POLICY,
        qresync_enabled: true,
        vanished: Some(&[]),
    };
    const SYNC: Request<'static> = Request::Qresync {
        cached: checkpoint(4),
    };

    const fn checkpoint(highest_modseq: u64) -> Checkpoint {
        Checkpoint {
            uid_validity: BINDING.uid_validity,
            highest_modseq,
        }
    }

    fn store(value: u64) -> Request<'static> {
        Request::UnchangedSince {
            value,
            required: &[SetSeen],
        }
    }

    fn selection(command: select::Command) -> Selection {
        let budget = select::TenantBudget::new(
            FOLDER.tenant_id,
            select::Policy {
                max_per_user: 1,
                max_per_tenant: 1,
            },
        )
        .unwrap();
        let session = NamespaceGuard::new(
            FOLDER.tenant_id,
            FOLDER.key.user_id,
            '/',
            Prefixes::default(),
        )
        .unwrap();
        let target = select::Target {
            folder: FOLDER,
            namespace: Namespace::Personal,
        };
        let snapshot = select::Snapshot {
            mailbox: Mailbox {
                folder: FOLDER,
                owner_user_id: Some(FOLDER.key.user_id),
                path: "INBOX",
                acl: Some(Acl {
                    folder: FOLDER,
                    grant: LIVE.grant,
                    negative_rights: "",
                }),
            },
            selectable: true,
            read_only: false,
            checkpoint: checkpoint(7),
        };
        budget.open(&session, command, target, &snapshot).unwrap()
    }

    fn guard(selected: &Selection) -> Guard<'_> {
        Guard::bind_verified(selected, BINDING, POLICY).unwrap()
    }

    fn denied(
        g: &mut Guard<'_>,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        reason: Error,
    ) {
        let before = (g.held_floor, g.last_now);
        assert_eq!(g.admit(live, request, now, || Ok(())).err(), Some(reason));
        assert_eq!((g.held_floor, g.last_now), before);
    }

    #[test]
    fn invalid_epoch_generation_and_ceiling_cannot_bind() {
        let selected = selection(select::Command::Select);
        for binding in [
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                uid_validity: 0,
                ..BINDING
            },
            Binding {
                uid_validity: 7,
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::bind_verified(&selected, binding, POLICY).err(),
                Some(AccessDenied)
            );
        }
        for max_vanished_ranges in [0, MAX_RANGES + 1, usize::MAX] {
            let policy = Policy {
                max_vanished_ranges,
            };
            assert_eq!(
                Guard::bind_verified(&selected, BINDING, policy).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn foreign_binding_cannot_set_or_read_terminal_state() {
        let selected = selection(select::Command::Select);
        for field in 0..6 {
            let mut g = guard(&selected);
            let mut foreign = Snapshot {
                revoked: true,
                ..LIVE
            };
            match field {
                0 => foreign.binding.folder.tenant_id = 9,
                1 => foreign.binding.folder.key.user_id = 9,
                2 => foreign.binding.folder.key.mailbox_id = 9,
                3 => foreign.binding.folder.key.tag_id = 9,
                4 => foreign.binding.generation = Generation(9),
                _ => foreign.binding.uid_validity = 9,
            }
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(
                g.observe(Snapshot {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            denied(&mut g, foreign, SYNC, -1, AccessDenied);
            denied(&mut g, LIVE, SYNC, 0, Aborted);
        }
    }

    #[test]
    fn terminal_evidence_precedes_authority_clock_and_policy_and_survives_recovery() {
        let selected = selection(select::Command::Select);
        for (event, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    aborted: true,
                    ..LIVE
                },
                Aborted,
            ),
            (
                Snapshot {
                    checkpoint: Checkpoint {
                        uid_validity: 0,
                        ..checkpoint(1)
                    },
                    ..LIVE
                },
                FullResync,
            ),
            (
                Snapshot {
                    checkpoint: Checkpoint {
                        uid_validity: 8,
                        ..checkpoint(1)
                    },
                    ..LIVE
                },
                FullResync,
            ),
        ] {
            let mut g = guard(&selected);
            let bad = Snapshot {
                eligible: false,
                policy: Policy {
                    max_vanished_ranges: 0,
                },
                ..event
            };
            for live in [bad, LIVE] {
                assert_eq!(
                    g.admit(live, SYNC, -1, || unreachable!()).err(),
                    Some(reason)
                );
            }
            denied(&mut g, LIVE, SYNC, 1, reason);
        }
    }

    #[test]
    fn access_and_negotiation_failures_are_retryable() {
        let selected = selection(select::Command::Select);
        let mut g = guard(&selected);
        assert_eq!(
            g.admit(LIVE, SYNC, 7, || Err(AccessDenied)).err(),
            Some(AccessDenied)
        );
        for live in [
            Snapshot {
                eligible: false,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Lookup]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Read]),
                ..LIVE
            },
            Snapshot {
                qresync_enabled: false,
                ..LIVE
            },
        ] {
            denied(&mut g, live, SYNC, 7, AccessDenied);
        }
        for required in [
            &[][..],
            &[Read],
            &[SetSeen, SetSeen],
            &[SetSeen, WriteFlags],
        ] {
            denied(
                &mut g,
                LIVE,
                Request::UnchangedSince { value: 7, required },
                7,
                AccessDenied,
            );
        }
        denied(
            &mut g,
            Snapshot {
                read_only: true,
                ..LIVE
            },
            store(7),
            7,
            AccessDenied,
        );
        assert!(g.admit(LIVE, store(7), 0, || Ok(())).is_ok());
        let examined = selection(select::Command::Examine);
        let mut read_only = guard(&examined);
        denied(&mut read_only, LIVE, store(7), 0, AccessDenied);
        assert!(read_only.admit(LIVE, SYNC, 0, || Ok(())).is_ok());
    }

    #[test]
    fn only_committed_highest_ratchets_across_store_and_qresync() {
        let selected = selection(select::Command::Select);
        let mut g = guard(&selected);
        denied(
            &mut g,
            Snapshot {
                checkpoint: checkpoint(6),
                ..LIVE
            },
            SYNC,
            0,
            ModSeqRegression,
        );
        assert!(matches!(
            g.admit(LIVE, store(10), 0, || Ok(())),
            Ok(Plan::Store {
                minimum_next_modseq: 11
            })
        ));
        assert_eq!(g.held_floor, 10);
        assert!(g.admit(LIVE, SYNC, 0, || Ok(())).is_ok());
        let newer = Snapshot {
            checkpoint: checkpoint(12),
            ..LIVE
        };
        assert!(g.admit(newer, SYNC, 1, || Ok(())).is_ok());
        denied(&mut g, LIVE, store(7), 2, ModSeqRegression);
        assert!(matches!(
            g.admit(newer, store(0), 1, || Ok(())),
            Ok(Plan::ConflictAll)
        ));
    }

    #[test]
    fn future_watermarks_and_exhaustion_fail_before_state_changes() {
        let selected = selection(select::Command::Select);
        let mut g = guard(&selected);
        for value in [11, u64::MAX] {
            denied(&mut g, LIVE, store(value), 1, InvalidModSeq);
        }
        for value in [0, MAX_MODSEQ + 1, u64::MAX] {
            denied(
                &mut g,
                Snapshot {
                    checkpoint: checkpoint(value),
                    ..LIVE
                },
                store(1),
                1,
                InvalidModSeq,
            );
        }
        for since in [0, 11, u64::MAX] {
            denied(
                &mut g,
                LIVE,
                Request::Qresync {
                    cached: checkpoint(since),
                },
                1,
                InvalidModSeq,
            );
        }
        let full = Snapshot {
            checkpoint: checkpoint(MAX_MODSEQ),
            ..LIVE
        };
        denied(&mut g, full, store(MAX_MODSEQ), 2, ModSeqExhausted);
        assert!(g.admit(full, SYNC, 1, || Ok(())).is_ok());
    }

    #[test]
    fn invalid_live_policy_and_clock_cannot_poison_either_watermark() {
        let selected = selection(select::Command::Select);
        let mut g = guard(&selected);
        assert!(g.admit(LIVE, SYNC, 2, || Ok(())).is_ok());
        let future = Snapshot {
            checkpoint: checkpoint(80),
            ..LIVE
        };
        for max_vanished_ranges in [0, 3, usize::MAX] {
            let bad = Snapshot {
                policy: Policy {
                    max_vanished_ranges,
                },
                ..future
            };
            denied(&mut g, bad, SYNC, 100, InvalidPolicy);
        }
        for now in [-1, 1, i64::MAX] {
            denied(&mut g, future, SYNC, now, InvalidTime);
        }
        assert!(g.admit(LIVE, SYNC, 3, || Ok(())).is_ok());
    }

    #[test]
    fn client_epoch_mismatch_and_missing_history_require_full_sync_without_latching() {
        let selected = selection(select::Command::Select);
        let mut g = guard(&selected);
        for uid_validity in [0, 8] {
            let cached = Checkpoint {
                uid_validity,
                ..checkpoint(4)
            };
            denied(&mut g, LIVE, Request::Qresync { cached }, 1, FullResync);
        }
        denied(
            &mut g,
            Snapshot {
                vanished: None,
                ..LIVE
            },
            SYNC,
            1,
            FullResync,
        );
        let same = Request::Qresync {
            cached: LIVE.checkpoint,
        };
        assert!(matches!(g.admit(LIVE, same, 0, || Ok(())), Ok(Plan::Vanished(v)) if v.is_empty()));
    }

    #[test]
    fn vanished_window_is_all_or_nothing_and_stays_compressed() {
        let selected = selection(select::Command::Select);
        let mut g = guard(&selected);
        let first = UidRange { first: 1, last: 3 };
        let end = UidRange {
            first: u32::MAX,
            last: u32::MAX,
        };
        let ranges = [first, end];
        let exact = Snapshot {
            vanished: Some(&ranges),
            ..LIVE
        };
        let tight = Snapshot {
            policy: Policy {
                max_vanished_ranges: 1,
            },
            ..exact
        };
        denied(&mut g, tight, SYNC, 1, LimitExceeded);
        let huge = [UidRange {
            first: 1,
            last: u32::MAX,
        }];
        denied(
            &mut g,
            Snapshot {
                vanished: Some(&huge),
                ..LIVE
            },
            SYNC,
            1,
            LimitExceeded,
        );
        denied(
            &mut g,
            exact,
            Request::Qresync {
                cached: LIVE.checkpoint,
            },
            1,
            InvalidHistory,
        );
        for invalid in [
            [first, first],
            [end, first],
            [first, UidRange { first: 3, last: 4 }],
            [first, UidRange { first: 6, last: 5 }],
            [UidRange { first: 0, last: 1 }, end],
        ] {
            denied(
                &mut g,
                Snapshot {
                    vanished: Some(&invalid),
                    ..LIVE
                },
                SYNC,
                1,
                InvalidHistory,
            );
        }
        assert!(matches!(g.admit(exact, SYNC, 0, || Ok(())), Ok(Plan::Vanished(v)) if v == ranges));
    }
}
