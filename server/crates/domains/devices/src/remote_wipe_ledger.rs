//! ActiveSync remote wipes for one authoritative enrollment. Resolve the live
//! binding and admin reach on the server, including on retries. Device events
//! require an authenticated session for that binding and evidence for the
//! exact command. Never fill a missing generation from the latest request.
//!
//! Acknowledge receipt separately from client-attested execution. Neither
//! event restores access. Only an explicit pre-ack admin cancellation ends a
//! request early. Keep cancelled and completed records across restarts.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
use setjoin_authz::principals::AdminPrincipal;
use setjoin_contracts::ids::{ActorId, OperationId};

/// Enrollment includes the owner, canonical devices.id and enrollment generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub enrollment: Enrollment,
}

/// Server-issued command. The wipe generation starts at one per enrollment
/// and advances only when issuing a new command after cancellation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Wipe {
    pub binding: Binding,
    pub generation: u64,
    pub operation: OperationId,
    pub level: WipeLevel,
}

impl Wipe {
    fn valid(self) -> bool {
        self.binding.tenant_id > 0 && self.generation != 0 && self.operation.0 != [0; 16]
    }
}

/// Single-use authority for an exact command within the admin's resolved reach.
/// The store must repeat the live reach check in the committing transaction.
pub struct Admin {
    actor: ActorId,
    target: Wipe,
}

// Keep the production implementation sealed to the live RBAC principal.
mod sealed {
    use super::*;

    pub trait Principal {
        fn domain_scope(&self) -> Option<i64>;
        fn global_actor(&self, required: &[&str]) -> Option<ActorId>;
    }

    impl Principal for AdminPrincipal {
        fn domain_scope(&self) -> Option<i64> {
            self.enforced_domain_scope()
        }

        fn global_actor(&self, required: &[&str]) -> Option<ActorId> {
            self.require_global_permission(required)
                .ok()
                .map(|proof| proof.actor())
        }
    }
}

impl Admin {
    /// A tenant ID alone cannot prove domain or OU reach. Require an
    /// unrestricted assignment for mam.write itself, even for mixed roles.
    pub fn for_target(principal: &impl sealed::Principal, target: Wipe) -> Result<Self, Denial> {
        if !target.valid() {
            return Err(Denial::InvalidCommand);
        }
        if principal.domain_scope().is_some() {
            return Err(Denial::Forbidden);
        }
        let actor = principal
            .global_actor(&crate::MAM_WRITE)
            .ok_or(Denial::Forbidden)?;
        Ok(Self { actor, target })
    }
}

/// Digests cover validated, command-bound evidence, never a free-form report.
/// ConfirmExecution must reference the first accepted acknowledgement.
pub enum Event {
    Issue(Admin),
    Pending,
    Acknowledge {
        ack_sha256: [u8; 32],
    },
    ConfirmExecution {
        ack_sha256: [u8; 32],
        execution_sha256: [u8; 32],
    },
    Cancel(Admin),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Issued,
    Pending,
    Acked,
    Wiped,
    Cancelled,
}

/// Safe to log. Identities, operation IDs and evidence stay in protected storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditSummary {
    pub level: WipeLevel,
    pub state: State,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Appended(AuditSummary),
    /// No new audit, delivery or execution. Reports the current committed state.
    Replay(AuditSummary),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreError {
    Unavailable,
    Conflict,
    UnknownCommit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    WrongBinding,
    InvalidCommand,
    WrongGeneration,
    CommandConflict,
    InvalidTransition,
    InvalidEvidence,
    ConflictingReplay,
    InvalidClock,
    InvalidRecord,
    Storage(StoreError),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Receipt {
    pub sha256: [u8; 32],
    pub at: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Cancellation {
    pub by: ActorId,
    pub at: i64,
}

/// Fixed-size, cumulative durable row. All times are trusted Unix seconds.
/// Loading a head requires no scan or eviction of historical receipts.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Record {
    pub wipe: Wipe,
    pub issued_by: ActorId,
    pub issued_at: i64,
    pub pending_at: Option<i64>,
    pub ack: Option<Receipt>,
    pub execution: Option<Receipt>,
    pub cancellation: Option<Cancellation>,
}

/// Bound to the authenticated request. Read the latest committed head from
/// authoritative storage, never a stale replica. Reads must verify live ownership,
/// enrollment generation and authorization, even for a replay. Return None
/// only for a verified enrollment with no history. Never omit a terminal row.
pub trait LedgerStore {
    fn latest(&mut self, binding: Binding) -> Result<Option<Record>, StoreError>;

    /// In one reducer transaction repeat authorization, compare the entire
    /// current head (including absence), append the immutable next row and
    /// record its audit. Return Ok only after confirmed durable commit.
    /// Concurrent changes must return Conflict. Resolve uncertain commits by
    /// reading again and retrying the same command and evidence.
    fn compare_and_append(
        &mut self,
        expected: Option<&Record>,
        next: &Record,
        audit: AuditSummary,
    ) -> Result<(), StoreError>;
}

impl Record {
    fn issue(wipe: Wipe, admin: Admin, now: i64) -> Self {
        Self {
            wipe,
            issued_by: admin.actor,
            issued_at: now,
            pending_at: None,
            ack: None,
            execution: None,
            cancellation: None,
        }
    }

    // Derive state from evidence so a stored status cannot override an ack.
    fn inspect(&self) -> Result<(State, i64), Denial> {
        if !self.wipe.valid() || self.issued_at < 0 {
            return Err(Denial::InvalidRecord);
        }
        let mut state = State::Issued;
        let mut at = self.issued_at;
        if let Some(pending) = self.pending_at {
            if pending < at {
                return Err(Denial::InvalidRecord);
            }
            state = State::Pending;
            at = pending;
        }
        if let Some(cancel) = self.cancellation {
            if cancel.at < at || self.ack.is_some() || self.execution.is_some() {
                return Err(Denial::InvalidRecord);
            }
            return Ok((State::Cancelled, cancel.at));
        }
        if let Some(ack) = self.ack {
            if state != State::Pending || ack.at < at || ack.sha256 == [0; 32] {
                return Err(Denial::InvalidRecord);
            }
            state = State::Acked;
            at = ack.at;
        }
        if let Some(execution) = self.execution {
            if state != State::Acked
                || execution.at < at
                || execution.sha256 == [0; 32]
                || self.ack.is_some_and(|ack| ack.sha256 == execution.sha256)
            {
                return Err(Denial::InvalidRecord);
            }
            state = State::Wiped;
            at = execution.at;
        }
        Ok((state, at))
    }

    pub fn audit_summary(&self) -> Result<AuditSummary, Denial> {
        Ok(AuditSummary {
            level: self.wipe.level,
            state: self.inspect()?.0,
        })
    }

    fn advance(mut self, wipe: Wipe, event: Event, now: i64) -> Result<Self, Denial> {
        let (state, last_at) = self.inspect()?;
        if now < last_at {
            return Err(Denial::InvalidClock);
        }
        if self.wipe.generation != wipe.generation {
            let (State::Cancelled, Event::Issue(admin)) = (state, event) else {
                return Err(Denial::WrongGeneration);
            };
            if self.wipe.generation.checked_add(1) != Some(wipe.generation) {
                return Err(Denial::WrongGeneration);
            }
            if self.wipe.operation == wipe.operation {
                return Err(Denial::CommandConflict);
            }
            return Ok(Self::issue(wipe, admin, now));
        }
        if self.wipe != wipe {
            return Err(Denial::CommandConflict);
        }
        match (state, event) {
            (State::Cancelled, Event::Cancel(admin))
                if self.cancellation.is_some_and(|c| c.by == admin.actor) => {}
            (State::Issued | State::Pending, Event::Cancel(admin)) => {
                self.cancellation = Some(Cancellation {
                    by: admin.actor,
                    at: now,
                });
            }
            (State::Cancelled, _) => return Err(Denial::InvalidTransition),
            (_, Event::Issue(admin)) if admin.actor == self.issued_by => {}
            (State::Issued, Event::Pending) => self.pending_at = Some(now),
            (State::Pending, Event::Pending) => {}
            (State::Pending, Event::Acknowledge { ack_sha256 }) => {
                self.ack = Some(receipt(ack_sha256, now)?);
            }
            (State::Acked | State::Wiped, Event::Acknowledge { ack_sha256 }) => {
                self.check_ack(ack_sha256)?;
            }
            (
                State::Acked | State::Wiped,
                Event::ConfirmExecution {
                    ack_sha256,
                    execution_sha256,
                },
            ) => {
                self.check_ack(ack_sha256)?;
                if ack_sha256 == execution_sha256 {
                    return Err(Denial::InvalidEvidence);
                }
                match self.execution {
                    Some(r) if r.sha256 != execution_sha256 => {
                        return Err(Denial::ConflictingReplay)
                    }
                    Some(_) => {}
                    None => self.execution = Some(receipt(execution_sha256, now)?),
                }
            }
            _ => return Err(Denial::InvalidTransition),
        }
        Ok(self)
    }

    fn check_ack(&self, digest: [u8; 32]) -> Result<(), Denial> {
        if self.ack.is_some_and(|r| r.sha256 == digest) {
            Ok(())
        } else {
            Err(Denial::ConflictingReplay)
        }
    }
}

fn receipt(sha256: [u8; 32], at: i64) -> Result<Receipt, Denial> {
    if sha256 == [0; 32] {
        return Err(Denial::InvalidEvidence);
    }
    Ok(Receipt { sha256, at })
}

/// Compare the independently resolved live binding with both the command and
/// the durable head. No cached state survives a failed or ambiguous write.
pub fn apply(
    store: &mut impl LedgerStore,
    live: Binding,
    wipe: Wipe,
    event: Event,
    now: i64,
) -> Result<Outcome, Denial> {
    if !wipe.valid() {
        return Err(Denial::InvalidCommand);
    }
    if live != wipe.binding {
        return Err(Denial::WrongBinding);
    }
    if let Event::Issue(admin) | Event::Cancel(admin) = &event {
        if admin.target != wipe {
            return Err(Denial::Forbidden);
        }
    }
    if now < 0 {
        return Err(Denial::InvalidClock);
    }
    let head = store.latest(live).map_err(Denial::Storage)?;
    let next = match (head, event) {
        (None, Event::Issue(admin)) if wipe.generation == 1 => Record::issue(wipe, admin, now),
        (None, Event::Issue(_)) => return Err(Denial::WrongGeneration),
        (None, _) => return Err(Denial::InvalidTransition),
        (Some(record), _) if record.wipe.binding != live => return Err(Denial::WrongBinding),
        (Some(record), event) => record.advance(wipe, event, now)?,
    };
    let audit = next.audit_summary()?;
    if head == Some(next) {
        return Ok(Outcome::Replay(audit));
    }
    store
        .compare_and_append(head.as_ref(), &next, audit)
        .map_err(Denial::Storage)?;
    Ok(Outcome::Appended(audit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Store {
        rows: Vec<(Record, AuditSummary)>,
        stale_read: Option<Record>,
        unavailable: bool,
        lose_commit_reply: bool,
    }

    impl LedgerStore for Store {
        fn latest(&mut self, _: Binding) -> Result<Option<Record>, StoreError> {
            if self.unavailable {
                return Err(StoreError::Unavailable);
            }
            Ok(self
                .stale_read
                .take()
                .or_else(|| self.rows.last().map(|row| row.0)))
        }

        fn compare_and_append(
            &mut self,
            expected: Option<&Record>,
            next: &Record,
            audit: AuditSummary,
        ) -> Result<(), StoreError> {
            if self.rows.last().map(|row| &row.0) != expected {
                return Err(StoreError::Conflict);
            }
            self.rows.push((*next, audit));
            if std::mem::take(&mut self.lose_commit_reply) {
                return Err(StoreError::UnknownCommit);
            }
            Ok(())
        }
    }

    fn enrollment(owner: i64, device: i64, generation: u64) -> Enrollment {
        Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap()
    }

    fn command() -> Wipe {
        Wipe {
            binding: Binding {
                tenant_id: 11,
                enrollment: enrollment(21, 31, 41),
            },
            generation: 1,
            operation: OperationId([5; 16]),
            level: WipeLevel::Device,
        }
    }

    // Live principals require a database. Supply domain and grant facts
    // independently so a global grant cannot mask an enforced restriction.
    struct Principal {
        domain: Option<i64>,
        grants: &'static [(&'static str, Option<&'static str>)],
    }

    impl sealed::Principal for Principal {
        fn domain_scope(&self) -> Option<i64> {
            self.domain
        }

        fn global_actor(&self, required: &[&str]) -> Option<ActorId> {
            self.grants
                .iter()
                .any(|(permission, ou)| ou.is_none() && required.contains(permission))
                .then(|| ActorId::new(51).unwrap())
        }
    }

    const GLOBAL: Principal = Principal {
        domain: None,
        grants: &[("mam.write", None)],
    };

    #[test]
    fn for_target_requires_mam_write() {
        let reader = Principal {
            grants: &[("mam.read", None)],
            ..GLOBAL
        };
        assert_eq!(
            Admin::for_target(&reader, command()).err(),
            Some(Denial::Forbidden)
        );
    }

    #[test]
    fn for_target_rejects_foreign_and_matching_domain_restrictions() {
        let target = command();
        for domain in [12, target.binding.tenant_id] {
            let scoped = Principal {
                domain: Some(domain),
                ..GLOBAL
            };
            assert_eq!(
                Admin::for_target(&scoped, target).err(),
                Some(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn for_target_rejects_ou_only_write_even_with_global_read() {
        const WRITE: (&str, Option<&str>) = ("mam.write", Some("sales"));
        for grants in [[WRITE].as_slice(), [WRITE, ("mam.read", None)].as_slice()] {
            let confined = Principal { grants, ..GLOBAL };
            assert_eq!(
                Admin::for_target(&confined, command()).err(),
                Some(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn for_target_binds_global_writer_to_exact_command() {
        let target = command();
        let admin = Admin::for_target(&GLOBAL, target).unwrap();
        assert_eq!(admin.actor, ActorId::new(51).unwrap());
        assert!(admin.target == target);
    }

    fn admin() -> Admin {
        Admin::for_target(&GLOBAL, command()).unwrap()
    }

    fn issue(store: &mut Store, target: Wipe, now: i64) -> Result<Outcome, Denial> {
        let event = Event::Issue(Admin::for_target(&GLOBAL, target)?);
        apply(store, target.binding, target, event, now)
    }

    const ACK: Event = Event::Acknowledge {
        ack_sha256: [6; 32],
    };
    const DONE: Event = Event::ConfirmExecution {
        ack_sha256: [6; 32],
        execution_sha256: [7; 32],
    };

    fn summary(state: State) -> AuditSummary {
        AuditSummary {
            level: WipeLevel::Device,
            state,
        }
    }

    fn send(store: &mut Store, event: Event, now: i64) -> Result<Outcome, Denial> {
        let wipe = command();
        apply(store, wipe.binding, wipe, event, now)
    }

    fn pending() -> Store {
        let mut store = Store::default();
        send(&mut store, Event::Issue(admin()), 10).unwrap();
        send(&mut store, Event::Pending, 11).unwrap();
        store
    }

    #[test]
    fn first_receipts_survive_retries_and_execution() {
        let mut store = Store::default();
        for (event, retry, state, now) in [
            (
                Event::Issue(admin()),
                Event::Issue(admin()),
                State::Issued,
                10,
            ),
            (Event::Pending, Event::Pending, State::Pending, 11),
            (ACK, ACK, State::Acked, 12),
            (DONE, DONE, State::Wiped, 13),
        ] {
            assert_eq!(
                send(&mut store, event, now),
                Ok(Outcome::Appended(summary(state)))
            );
            assert_eq!(
                send(&mut store, retry, now + 1),
                Ok(Outcome::Replay(summary(state)))
            );
        }
        assert_eq!(
            send(&mut store, ACK, 20),
            Ok(Outcome::Replay(summary(State::Wiped)))
        );
        assert_eq!(store.rows.len(), 4);
        let (last, audit) = store.rows.last().unwrap();
        assert_eq!(last.issued_at, 10);
        assert_eq!(last.pending_at, Some(11));
        assert!(
            last.ack
                == Some(Receipt {
                    sha256: [6; 32],
                    at: 12
                })
        );
        assert!(
            last.execution
                == Some(Receipt {
                    sha256: [7; 32],
                    at: 13
                })
        );
        assert!(store.rows[2].0.ack == last.ack);
        assert_eq!(
            format!("{audit:?}"),
            "AuditSummary { level: Device, state: Wiped }"
        );
    }

    #[test]
    fn no_skips_regressions_or_post_ack_cancellation() {
        let mut store = Store::default();
        for event in [Event::Pending, ACK, DONE, Event::Cancel(admin())] {
            assert_eq!(send(&mut store, event, 10), Err(Denial::InvalidTransition));
        }
        send(&mut store, Event::Issue(admin()), 10).unwrap();
        for event in [ACK, DONE] {
            assert_eq!(send(&mut store, event, 10), Err(Denial::InvalidTransition));
        }
        send(&mut store, Event::Pending, 10).unwrap();
        assert_eq!(send(&mut store, DONE, 10), Err(Denial::InvalidTransition));
        for event in [ACK, DONE] {
            send(&mut store, event, 10).unwrap();
            for invalid in [Event::Cancel(admin()), Event::Pending] {
                assert_eq!(
                    send(&mut store, invalid, 10),
                    Err(Denial::InvalidTransition)
                );
            }
            let new = Wipe {
                generation: 2,
                operation: OperationId([8; 16]),
                ..command()
            };
            assert_eq!(issue(&mut store, new, 10), Err(Denial::WrongGeneration));
        }
        assert_eq!(store.rows.len(), 4);
    }

    #[test]
    fn only_explicit_cancellation_permits_a_fresh_generation() {
        let old = command();
        let next = Wipe {
            generation: 2,
            operation: OperationId([8; 16]),
            level: WipeLevel::Account,
            ..old
        };
        for delivered in [false, true] {
            let mut store = Store::default();
            send(&mut store, Event::Issue(admin()), 10).unwrap();
            if delivered {
                send(&mut store, Event::Pending, 11).unwrap();
            }
            assert_eq!(
                send(&mut store, Event::Cancel(admin()), 12),
                Ok(Outcome::Appended(summary(State::Cancelled)))
            );
            assert_eq!(
                send(&mut store, Event::Cancel(admin()), 13),
                Ok(Outcome::Replay(summary(State::Cancelled)))
            );
            for event in [Event::Issue(admin()), Event::Pending, ACK, DONE] {
                assert_eq!(send(&mut store, event, 13), Err(Denial::InvalidTransition));
            }
            for bad in [
                Wipe {
                    generation: 3,
                    ..next
                },
                Wipe {
                    operation: old.operation,
                    ..next
                },
            ] {
                assert!(issue(&mut store, bad, 13).is_err());
            }
            assert_eq!(
                issue(&mut store, next, 13),
                Ok(Outcome::Appended(AuditSummary {
                    state: State::Issued,
                    level: WipeLevel::Account
                }))
            );
            apply(&mut store, next.binding, next, Event::Pending, 14).unwrap();
            assert_eq!(
                apply(&mut store, next.binding, next, Event::Cancel(admin()), 15),
                Err(Denial::Forbidden)
            );
            for event in [ACK, Event::Cancel(admin()), Event::Issue(admin())] {
                assert_eq!(send(&mut store, event, 15), Err(Denial::WrongGeneration));
            }
        }
    }

    #[test]
    fn wrong_binding_denied_before_even_an_exact_replay() {
        let mut store = pending();
        send(&mut store, ACK, 12).unwrap();
        let wipe = command();
        let live = wipe.binding;
        for other in [
            Binding {
                tenant_id: 12,
                ..live
            },
            Binding {
                enrollment: enrollment(22, 31, 41),
                ..live
            },
            Binding {
                enrollment: enrollment(21, 32, 41),
                ..live
            },
            Binding {
                enrollment: enrollment(21, 31, 40),
                ..live
            },
            Binding {
                enrollment: enrollment(21, 31, 42),
                ..live
            },
        ] {
            assert_eq!(
                apply(&mut store, other, wipe, ACK, 13),
                Err(Denial::WrongBinding)
            );
            let foreign = Wipe {
                binding: other,
                ..wipe
            };
            assert_eq!(
                apply(&mut store, other, foreign, ACK, 13),
                Err(Denial::WrongBinding)
            );
            let foreign_admin = Admin {
                target: foreign,
                ..admin()
            };
            assert_eq!(
                send(&mut store, Event::Cancel(foreign_admin), 13),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(store.rows.len(), 3);
    }

    #[test]
    fn invalid_or_retargeted_commands_fail_closed() {
        let mut store = pending();
        let wipe = command();
        for bad in [
            Wipe {
                binding: Binding {
                    tenant_id: 0,
                    ..wipe.binding
                },
                ..wipe
            },
            Wipe {
                generation: 0,
                ..wipe
            },
            Wipe {
                operation: OperationId([0; 16]),
                ..wipe
            },
        ] {
            assert_eq!(
                Admin::for_target(&GLOBAL, bad).err(),
                Some(Denial::InvalidCommand)
            );
            assert_eq!(
                apply(&mut store, bad.binding, bad, ACK, 12),
                Err(Denial::InvalidCommand)
            );
        }
        for other in [
            Wipe {
                level: WipeLevel::Account,
                ..wipe
            },
            Wipe {
                operation: OperationId([9; 16]),
                ..wipe
            },
        ] {
            assert_eq!(
                apply(&mut store, wipe.binding, other, ACK, 12),
                Err(Denial::CommandConflict)
            );
        }
        for now in [-1, 10] {
            assert_eq!(send(&mut store, ACK, now), Err(Denial::InvalidClock));
        }
        assert_eq!(store.rows.len(), 2);
    }

    #[test]
    fn conflicting_evidence_cannot_replace_an_ack_or_execution() {
        let mut store = pending();
        let empty = Event::Acknowledge {
            ack_sha256: [0; 32],
        };
        assert_eq!(send(&mut store, empty, 12), Err(Denial::InvalidEvidence));
        send(&mut store, ACK, 12).unwrap();
        for execution_sha256 in [[0; 32], [6; 32]] {
            let event = Event::ConfirmExecution {
                ack_sha256: [6; 32],
                execution_sha256,
            };
            assert_eq!(send(&mut store, event, 13), Err(Denial::InvalidEvidence));
        }
        for event in [
            Event::Acknowledge {
                ack_sha256: [9; 32],
            },
            Event::ConfirmExecution {
                ack_sha256: [9; 32],
                execution_sha256: [7; 32],
            },
        ] {
            assert_eq!(send(&mut store, event, 13), Err(Denial::ConflictingReplay));
        }
        send(&mut store, DONE, 13).unwrap();
        let changed = Event::ConfirmExecution {
            ack_sha256: [6; 32],
            execution_sha256: [8; 32],
        };
        assert_eq!(
            send(&mut store, changed, 14),
            Err(Denial::ConflictingReplay)
        );
        assert_eq!(store.rows.len(), 4);
    }

    #[test]
    fn malformed_history_never_reopens_a_wipe() {
        let mut store = pending();
        send(&mut store, ACK, 12).unwrap();
        let good = store.rows.last().unwrap().0;
        for bad in [
            Record {
                pending_at: None,
                ..good
            },
            Record {
                issued_at: -1,
                ..good
            },
            Record {
                pending_at: Some(9),
                ..good
            },
            Record {
                pending_at: Some(13),
                ..good
            },
            Record {
                ack: Some(Receipt {
                    sha256: [0; 32],
                    at: 12,
                }),
                ..good
            },
            Record {
                cancellation: Some(Cancellation {
                    by: admin().actor,
                    at: 13,
                }),
                ..good
            },
            Record {
                execution: good.ack,
                ack: None,
                ..good
            },
        ] {
            store.stale_read = Some(bad);
            assert_eq!(send(&mut store, ACK, 15), Err(Denial::InvalidRecord));
        }
        assert_eq!(store.rows.len(), 3);
    }

    #[test]
    fn generation_exhaustion_never_wraps() {
        let mut store = pending();
        send(&mut store, Event::Cancel(admin()), i64::MAX).unwrap();
        store.rows.last_mut().unwrap().0.wipe.generation = u64::MAX;
        assert_eq!(
            send(&mut store, Event::Issue(admin()), i64::MAX),
            Err(Denial::WrongGeneration)
        );
        assert_eq!(store.rows.len(), 3);
    }

    #[test]
    fn competing_ack_and_cancel_cannot_both_commit() {
        for (winner, delayed) in [(ACK, Event::Cancel(admin())), (Event::Cancel(admin()), ACK)] {
            let mut store = pending();
            let old = store.rows.last().unwrap().0;
            send(&mut store, winner, 12).unwrap();
            store.stale_read = Some(old);
            assert_eq!(
                send(&mut store, delayed, 13),
                Err(Denial::Storage(StoreError::Conflict))
            );
            assert_eq!(store.rows.len(), 3);
        }
    }

    #[test]
    fn unavailable_reads_and_unknown_commits_never_report_success() {
        let mut store = pending();
        store.unavailable = true;
        assert_eq!(
            send(&mut store, ACK, 12),
            Err(Denial::Storage(StoreError::Unavailable))
        );
        store.unavailable = false;
        store.lose_commit_reply = true;
        assert_eq!(
            send(&mut store, ACK, 13),
            Err(Denial::Storage(StoreError::UnknownCommit))
        );
        assert_eq!(
            send(&mut store, Event::Cancel(admin()), 14),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(
            send(&mut store, ACK, 14),
            Ok(Outcome::Replay(summary(State::Acked)))
        );
        assert_eq!(store.rows.len(), 3);
        assert_eq!(store.rows.last().unwrap().0.ack.unwrap().at, 13);
    }
}
