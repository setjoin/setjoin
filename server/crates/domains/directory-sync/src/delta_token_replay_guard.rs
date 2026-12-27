//! Single-use SCIM and LDAP delta checkpoints. Keep one exclusive guard per
//! connector generation under the source lease. The owner must persist fences
//! and checkpoint changes atomically with sync effects. After loss of history,
//! require a full sync and a new generation before starting another guard.
//!
//! Supply the live binding and successor from the trusted source owner. Compute
//! the presented digest independently from the bounded, canonical cursor bytes.
//! Never accept a digest or source identity asserted by a client as proof.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_HISTORY: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Protocol {
    Scim,
    Ldap,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub connector_id: i64,
    /// Source generation, independent of the administrator's session generation.
    pub generation: Generation,
    pub protocol: Protocol,
}

type Digest = CtOutput<Sha256>;

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    scope: Scope,
    cursor_digest: Digest,
}

impl Binding {
    pub fn new(scope: Scope, cursor_digest: [u8; 32]) -> Result<Self, Denial> {
        let cursor_digest = Digest::new(cursor_digest.into());
        if scope.tenant_id <= 0
            || scope.connector_id <= 0
            || scope.generation == Generation(0)
            || cursor_digest == Digest::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            scope,
            cursor_digest,
        })
    }
}

#[derive(Clone)]
pub struct Checkpoint {
    pub binding: Binding,
    pub epoch: u64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Paused,
    Revoked,
    CorruptedCursor,
    Replay,
}

/// Independent, current evidence for the checkpoint being spent.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub state: State,
    /// Inclusive limit on spent digests in this generation, 1..=MAX_HISTORY.
    pub max_history: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidEpoch,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    Paused,
    Revoked,
    CorruptedCursor,
    Replay,
    HistoryFull,
    AllocationFailed,
}

// Private projection of the sealed principals, never a caller-supplied grant.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    enforced_classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        permitted: impl FnOnce(&[&str]) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self
                .enforced_classes
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
            || !permitted(&crate::IDENTITY_WRITE)
        {
            return Err(Denial::Forbidden);
        }
        // An unrelated unconfined role cannot lift an OU-only write grant.
        if (self.admin_scope.is_none() || self.roles != 1) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct DeltaTokenReplayGuard {
    current: Checkpoint,
    spent: Vec<Digest>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl DeltaTokenReplayGuard {
    /// Seed once from the first authenticated checkpoint of a fresh generation.
    pub fn new(current: Checkpoint) -> Result<Self, Denial> {
        if current.epoch == 0 {
            return Err(Denial::InvalidEpoch);
        }
        Ok(Self {
            current,
            spent: Vec::new(),
            last_now: 0,
            terminal: None,
        })
    }

    /// Record a trusted terminal observation even outside an advance attempt.
    /// Success here only indicates the absence of a terminal fence.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if *live.binding != self.current.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Revoked => Denial::Revoked,
            State::CorruptedCursor => Denial::CorruptedCursor,
            State::Replay => Denial::Replay,
            State::Active | State::Paused => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Spend the pinned token and install its authenticated successor together.
    /// Use fresh principals from one direct session and trusted Unix seconds.
    pub fn advance(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        presented: &Checkpoint,
        next: Checkpoint,
        now: i64,
    ) -> Result<(), Denial> {
        self.advance_with(live, presented, next, now, |tenant| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                enforced_classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .authorize(
                tenant,
                |keys| admin.require_any_permission(keys).is_ok(),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn advance_with(
        &mut self,
        live: Live<'_>,
        presented: &Checkpoint,
        next: Checkpoint,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        let scope = self.current.binding.scope;
        if presented.binding.scope != scope || next.binding.scope != scope {
            return Err(Denial::InvalidBinding);
        }
        if presented.epoch == 0 || next.epoch == 0 {
            return Err(Denial::InvalidEpoch);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        if !(1..=MAX_HISTORY).contains(&live.max_history) {
            return Err(Denial::InvalidPolicy);
        }
        if matches!(live.state, State::Paused) {
            return Err(Denial::Paused);
        }
        authorize(scope.tenant_id)?;

        // Check every slot, including old digests relabelled with fresh epochs.
        let mut spent_token = false;
        let mut repeated_next = next.binding.cursor_digest == self.current.binding.cursor_digest;
        for digest in &self.spent {
            spent_token |= *digest == presented.binding.cursor_digest;
            repeated_next |= *digest == next.binding.cursor_digest;
        }
        // An unknown presentation cannot turn a bad successor into a fence.
        if !spent_token && presented.binding != self.current.binding {
            return Err(Denial::InvalidBinding);
        }
        if spent_token || repeated_next {
            self.terminal = Some(Denial::Replay);
            return Err(Denial::Replay);
        }
        if presented.epoch != self.current.epoch || next.epoch <= self.current.epoch {
            return Err(Denial::InvalidEpoch);
        }
        // Never evict a spent digest to make space for a new one.
        if self.spent.len() >= live.max_history {
            return Err(Denial::HistoryFull);
        }
        self.spent
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        let previous = std::mem::replace(&mut self.current, next);
        self.spent.push(previous.binding.cursor_digest);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        connector_id: 19,
        generation: Generation(5),
        protocol: Protocol::Scim,
    };

    fn checkpoint(epoch: u64, byte: u8) -> Checkpoint {
        Checkpoint {
            binding: Binding::new(SCOPE, [byte; 32]).unwrap(),
            epoch,
        }
    }

    fn live(current: &Checkpoint) -> Live<'_> {
        Live {
            binding: &current.binding,
            state: State::Active,
            max_history: MAX_HISTORY,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, SCOPE.tenant_id);
        Ok(())
    }

    #[test]
    fn invalid_bindings_and_zero_epochs_are_rejected() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                connector_id: -1,
                ..SCOPE
            },
            Scope {
                generation: Generation(0),
                ..SCOPE
            },
        ] {
            assert!(matches!(Binding::new(scope, [1; 32]), Err(InvalidBinding)));
        }
        assert!(matches!(Binding::new(SCOPE, [0; 32]), Err(InvalidBinding)));
        assert!(matches!(
            DeltaTokenReplayGuard::new(checkpoint(0, 1)),
            Err(InvalidEpoch)
        ));
    }

    #[test]
    fn binding_precedes_terminal_state_and_foreign_evidence_cannot_close() {
        let current = checkpoint(1, 1);
        let mut guard = DeltaTokenReplayGuard::new(current.clone()).unwrap();
        let mut changed = [1; 32];
        changed[31] = 2;
        let foreign = [
            Binding::new(
                Scope {
                    tenant_id: 8,
                    ..SCOPE
                },
                [1; 32],
            )
            .unwrap(),
            Binding::new(
                Scope {
                    connector_id: 20,
                    ..SCOPE
                },
                [1; 32],
            )
            .unwrap(),
            Binding::new(
                Scope {
                    generation: Generation(6),
                    ..SCOPE
                },
                [1; 32],
            )
            .unwrap(),
            Binding::new(
                Scope {
                    protocol: Protocol::Ldap,
                    ..SCOPE
                },
                [1; 32],
            )
            .unwrap(),
            Binding::new(SCOPE, changed).unwrap(),
        ];
        for binding in &foreign {
            assert_eq!(
                guard.observe(Live {
                    binding,
                    state: State::CorruptedCursor,
                    max_history: 0,
                }),
                Err(InvalidBinding)
            );
        }
        let stop = Live {
            state: State::Revoked,
            ..live(&current)
        };
        assert_eq!(guard.observe(stop), Err(Revoked));
        for binding in &foreign {
            assert_eq!(guard.observe(Live { binding, ..stop }), Err(InvalidBinding));
        }
        assert_eq!(guard.observe(live(&current)), Err(Revoked));
    }

    #[test]
    fn matching_terminal_evidence_is_unconditional_and_first_reason_wins() {
        let current = checkpoint(1, 1);
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::CorruptedCursor, CorruptedCursor),
            (State::Replay, Replay),
        ] {
            let mut guard = DeltaTokenReplayGuard::new(current.clone()).unwrap();
            let stop = Live {
                state,
                max_history: usize::MAX,
                ..live(&current)
            };
            assert_eq!(
                guard.advance_with(stop, &current, checkpoint(0, 2), -1, |_| unreachable!()),
                Err(reason)
            );
            for later in [
                State::Paused,
                State::CorruptedCursor,
                State::Revoked,
                State::Active,
            ] {
                let live = Live {
                    state: later,
                    ..live(&current)
                };
                assert_eq!(
                    guard.advance_with(live, &current, checkpoint(2, 2), -1, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(
                    guard.advance_with(live, &current, checkpoint(2, 2), 5, allow),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn only_the_pinned_checkpoint_can_advance_to_the_same_source() {
        let current = checkpoint(2, 1);
        let mut guard = DeltaTokenReplayGuard::new(current.clone()).unwrap();
        let evidence = live(&current);
        let next = checkpoint(3, 2);
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                connector_id: 20,
                ..SCOPE
            },
            Scope {
                generation: Generation(6),
                ..SCOPE
            },
            Scope {
                protocol: Protocol::Ldap,
                ..SCOPE
            },
        ] {
            let foreign = Checkpoint {
                binding: Binding::new(scope, [1; 32]).unwrap(),
                epoch: 2,
            };
            assert_eq!(
                guard.advance_with(evidence, &foreign, next.clone(), 10, allow),
                Err(InvalidBinding)
            );
            assert_eq!(
                guard.advance_with(evidence, &current, foreign, 10, allow),
                Err(InvalidBinding)
            );
        }
        assert_eq!(
            guard.advance_with(evidence, &checkpoint(2, 9), next.clone(), 10, allow),
            Err(InvalidBinding)
        );
        for epoch in [0, 1, 3] {
            assert_eq!(
                guard.advance_with(evidence, &checkpoint(epoch, 1), next.clone(), 10, allow),
                Err(InvalidEpoch)
            );
        }
        for epoch in [0, 1, 2] {
            assert_eq!(
                guard.advance_with(evidence, &current, checkpoint(epoch, 2), 10, allow),
                Err(InvalidEpoch)
            );
        }
        let last = checkpoint(u64::MAX, 2);
        assert_eq!(
            guard.advance_with(evidence, &current, last.clone(), 1, allow),
            Ok(())
        );
        assert_eq!(guard.observe(evidence), Err(InvalidBinding));
        assert_eq!(
            guard.advance_with(live(&last), &last, checkpoint(1, 3), 1, allow),
            Err(InvalidEpoch)
        );
    }

    #[test]
    fn unknown_ldap_token_cannot_latch_a_repeated_successor() {
        let ldap = |epoch, byte| Checkpoint {
            binding: Binding::new(
                Scope {
                    protocol: Protocol::Ldap,
                    ..SCOPE
                },
                [byte; 32],
            )
            .unwrap(),
            epoch,
        };
        let current = ldap(1, 1);
        let mut guard = DeltaTokenReplayGuard::new(current.clone()).unwrap();
        assert_eq!(
            guard.advance_with(live(&current), &ldap(1, 9), ldap(2, 1), 10, allow),
            Err(InvalidBinding)
        );
        assert_eq!(
            guard.advance_with(live(&current), &current, ldap(2, 2), 1, allow),
            Ok(())
        );
    }

    #[test]
    fn neither_resubmission_nor_a_fresh_epoch_can_reuse_a_digest() {
        let a = checkpoint(1, 1);
        let b = checkpoint(2, 2);
        let c = checkpoint(3, 3);
        for (presented, next) in [
            (a.clone(), checkpoint(4, 4)),
            (checkpoint(3, 1), checkpoint(4, 4)),
            (c.clone(), checkpoint(4, 1)),
            (c.clone(), checkpoint(4, 3)),
        ] {
            let mut guard = DeltaTokenReplayGuard::new(a.clone()).unwrap();
            assert_eq!(
                guard.advance_with(live(&a), &a, b.clone(), 0, allow),
                Ok(())
            );
            assert_eq!(
                guard.advance_with(live(&b), &b, c.clone(), 0, allow),
                Ok(())
            );
            assert_eq!(
                guard.advance_with(live(&c), &presented, next, 0, allow),
                Err(Replay)
            );
            assert_eq!(guard.observe(live(&c)), Err(Replay));
            assert_eq!(guard.spent.len(), 2);
        }
    }

    #[test]
    fn invalid_policy_clock_pause_and_failed_auth_do_not_consume_or_move_time() {
        let a = checkpoint(1, 1);
        let b = checkpoint(2, 2);
        let c = checkpoint(3, 3);
        let mut guard = DeltaTokenReplayGuard::new(a.clone()).unwrap();
        let mut evidence = live(&a);
        for limit in [0, MAX_HISTORY + 1, usize::MAX] {
            evidence.max_history = limit;
            assert_eq!(
                guard.advance_with(evidence, &a, b.clone(), i64::MAX, allow),
                Err(InvalidPolicy)
            );
        }
        evidence.max_history = 1;
        evidence.state = State::Paused;
        assert_eq!(
            guard.advance_with(evidence, &a, b.clone(), 100, allow),
            Err(Paused)
        );
        evidence.state = State::Active;
        assert_eq!(
            guard.advance_with(evidence, &a, b.clone(), -1, allow),
            Err(InvalidClock)
        );
        assert_eq!(
            guard.advance_with(evidence, &a, b.clone(), 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            guard.advance_with(evidence, &a, b.clone(), 1, allow),
            Ok(())
        );
        let limited = Live {
            max_history: 1,
            ..live(&b)
        };
        assert_eq!(
            guard.advance_with(limited, &b, c.clone(), 0, allow),
            Err(InvalidClock)
        );
        assert_eq!(
            guard.advance_with(limited, &b, c.clone(), 100, allow),
            Err(HistoryFull)
        );
        assert_eq!(guard.spent.len(), 1);
        assert_eq!(guard.advance_with(live(&b), &b, c, 1, allow), Ok(()));
    }

    fn writer() -> Writer<'static> {
        let principal = (ActorId::new(1).unwrap(), Generation(3));
        Writer {
            user: principal,
            admin: principal,
            domain: Some(SCOPE.tenant_id),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(SCOPE.tenant_id),
            unconfined: true,
            roles: 1,
            enforced_classes: None,
        }
    }

    #[test]
    fn direct_same_tenant_session_is_required_before_any_permission_lookup() {
        let zero = (writer().user.0, Generation(0));
        for invalid in [
            Writer {
                guest: true,
                ..writer()
            },
            Writer {
                impersonated: true,
                ..writer()
            },
            Writer {
                agent: true,
                ..writer()
            },
            Writer {
                domain: None,
                ..writer()
            },
            Writer {
                domain: Some(8),
                ..writer()
            },
            Writer {
                admin_scope: Some(8),
                ..writer()
            },
            Writer {
                user: zero,
                admin: zero,
                ..writer()
            },
            Writer {
                admin: (writer().user.0, Generation(4)),
                ..writer()
            },
            Writer {
                admin: (ActorId::new(2).unwrap(), Generation(3)),
                ..writer()
            },
            Writer {
                unconfined: false,
                ..writer()
            },
            Writer {
                roles: 0,
                ..writer()
            },
        ] {
            assert_eq!(
                invalid.authorize(SCOPE.tenant_id, |_| unreachable!(), |_| unreachable!()),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn exact_security_class_and_unconfined_identity_write_on_the_same_grant() {
        let write = |keys: &[&str]| keys == ["identity.write"];
        let tenant = SCOPE.tenant_id;
        for classes in [
            vec![],
            vec!["audit"],
            vec!["system"],
            vec!["security", "audit"],
            vec!["Security"],
        ] {
            let classes = classes.into_iter().map(String::from).collect();
            let invalid = Writer {
                enforced_classes: Some(&classes),
                ..writer()
            };
            assert_eq!(invalid.authorize(tenant, write, write), Err(Forbidden));
        }
        let security = BTreeSet::from([String::from("security")]);
        let mut admin = Writer {
            enforced_classes: Some(&security),
            ..writer()
        };
        assert_eq!(admin.authorize(tenant, |_| false, write), Err(Forbidden));
        assert_eq!(admin.authorize(tenant, write, |_| false), Ok(()));
        for (roles, scope) in [(2, Some(tenant)), (1, None), (2, None)] {
            admin.roles = roles;
            admin.admin_scope = scope;
            assert_eq!(admin.authorize(tenant, write, |_| false), Err(Forbidden));
            assert_eq!(admin.authorize(tenant, write, write), Ok(()));
        }
    }
}
