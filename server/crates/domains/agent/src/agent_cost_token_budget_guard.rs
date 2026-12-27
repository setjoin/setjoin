//! Process-local pre-dispatch accounting. Serialize one guard per tenant across
//! users and sessions. Supply fresh server authority and monotonic milliseconds
//! under the same lock. Restore accounting and fences on restart or retire the
//! affected generations. This module does not dispatch or cancel work.
//!
//! One run covers a whole user turn. Reserve the worst-case incremental usage
//! before each dispatch, including retries, and enforce that bound downstream.
//! Never take the meter, turn number or policy from the agent. Finishing releases
//! concurrency only. Only denial codes are suitable for internal diagnostics.
#![forbid(unsafe_code)]

pub use crate::agent_oauth_consent_guard::Binding;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::VecDeque;

pub const MAX_TENANT_BINDINGS: usize = 256;
pub const MAX_WINDOW_MS: i64 = 86_400_000;
pub const MAX_CONCURRENT_RUNS: usize = 256;
pub const MAX_USER_EVENTS: usize = 512;
pub const MAX_TENANT_EVENTS: usize = 4_096;
const MAX_UNITS: u64 = i64::MAX as u64;

/// Both dimensions use nonnegative whole units in the server's bigint range.
#[derive(Clone, Copy)]
pub struct Budget {
    pub tokens: u64,
    pub cost_units: u64,
}

impl Budget {
    fn fits(self, limit: Self) -> bool {
        self.tokens <= limit.tokens && self.cost_units <= limit.cost_units
    }

    fn valid_limit(self, ceiling: Self) -> bool {
        self.tokens > 0 && self.cost_units > 0 && self.fits(ceiling)
    }

    fn add(self, other: Self) -> Result<Self, Denial> {
        Ok(Self {
            tokens: self
                .tokens
                .checked_add(other.tokens)
                .ok_or(Denial::Overflow)?,
            cost_units: self
                .cost_units
                .checked_add(other.cost_units)
                .ok_or(Denial::Overflow)?,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub per_window: Budget,
    pub max_concurrent_runs: usize,
}

impl Limits {
    fn valid(self, ceiling: Self) -> bool {
        self.per_window.valid_limit(ceiling.per_window)
            && (1..=ceiling.max_concurrent_runs).contains(&self.max_concurrent_runs)
    }
}

/// Positive ceilings must be nested from turn to user to tenant. Live limits
/// may tighten independently within that hierarchy and the pinned ceiling.
#[derive(Clone, Copy)]
pub struct Policy {
    pub per_turn: Budget,
    pub per_user: Limits,
    pub per_tenant: Limits,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !self.per_turn.valid_limit(ceiling.per_turn)
            || !self.per_user.valid(ceiling.per_user)
            || !self.per_tenant.valid(ceiling.per_tenant)
            || !self.per_turn.fits(self.per_user.per_window)
            || !self.per_user.valid(self.per_tenant)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Incremental reservation. Include all tool charges in the same cost unit.
/// No signed deltas, refunds or replacement totals are accepted.
#[derive(Clone, Copy)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_units: u64,
}

impl Usage {
    fn debit(self) -> Result<Budget, Denial> {
        let tokens = self
            .prompt_tokens
            .checked_add(self.completion_tokens)
            .ok_or(Denial::Overflow)?;
        if (tokens == 0 && self.cost_units == 0)
            || tokens > MAX_UNITS
            || self.cost_units > MAX_UNITS
        {
            return Err(Denial::InvalidUsage);
        }
        Ok(Budget {
            tokens,
            cost_units: self.cost_units,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub policy: Policy,
    pub eligible: bool,
    pub kill_switch: bool,
    pub revoked: bool,
    /// Starts at one per binding. Advance only after a successful Start.
    pub turn_id: u64,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Start(Usage),
    Charge(Usage),
    Finish,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    KillSwitch,
    Revoked,
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTurn,
    InvalidUsage,
    Overflow,
    TurnLimit,
    UserLimit,
    TenantLimit,
    ConcurrencyLimit,
    Capacity,
}

struct Caller {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent_backed: bool,
}

impl From<&UserPrincipal> for Caller {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent_backed: user.agent_grant_id().is_some(),
        }
    }
}

impl Caller {
    fn require_identity(self, live: Live<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(live.binding.tenant_id)
            || self.user_id != live.binding.user_id
            || self.generation == Generation(0)
            || self.generation != live.binding.generation
            || self.guest
            || self.impersonated
            || self.agent_backed
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Run {
    turn_id: u64,
    spent: Budget,
}

struct Slot<'a> {
    binding: Binding<'a>,
    terminal: Option<Denial>,
    last_turn: u64,
    runs: Vec<Run>,
}

impl Slot<'_> {
    fn matching<'s>(slots: &'s mut [Self], binding: Binding<'_>) -> Result<&'s mut Self, Denial> {
        slots
            .iter_mut()
            .find(|s| s.binding == binding)
            .ok_or(Denial::WrongBinding)
    }

    fn finish(&mut self, turn_id: u64) -> Result<(), Denial> {
        let before = self.runs.len();
        self.runs.retain(|r| r.turn_id != turn_id);
        if self.runs.len() == before {
            return Err(Denial::InvalidTurn);
        }
        Ok(())
    }
}

struct Event {
    user_id: ActorId,
    expires: i64,
    debit: Budget,
}

pub struct AgentCostTokenBudgetGuard<'a> {
    tenant_id: i64,
    ceiling: Policy,
    window_ms: i64,
    last_now: i64,
    slots: Vec<Slot<'a>>,
    events: VecDeque<Event>,
}

fn validate(binding: Binding<'_>, tenant_id: i64) -> Result<(), Denial> {
    if binding.tenant_id != tenant_id
        || binding.generation == Generation(0)
        || !(1..=512).contains(&binding.agent_id.len())
        || !binding
            .agent_id
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'*')
    {
        return Err(Denial::WrongBinding);
    }
    Ok(())
}

impl<'a> AgentCostTokenBudgetGuard<'a> {
    /// Pin one generation per agent/user pair. Fix the window duration so
    /// a temporary policy change cannot discard charges needed later.
    pub fn new(
        tenant_id: i64,
        roster: &[Binding<'a>],
        window_ms: i64,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        if !(1..=MAX_WINDOW_MS).contains(&window_ms) {
            return Err(Denial::InvalidPolicy);
        }
        let budget = Budget {
            tokens: MAX_UNITS,
            cost_units: MAX_UNITS,
        };
        let limits = Limits {
            per_window: budget,
            max_concurrent_runs: MAX_CONCURRENT_RUNS,
        };
        ceiling.validate(Policy {
            per_turn: budget,
            per_user: limits,
            per_tenant: limits,
        })?;

        let mut slots: Vec<Slot<'a>> = Vec::new();
        slots
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            validate(binding, tenant_id)?;
            if slots.iter().any(|s| {
                s.binding.user_id == binding.user_id && s.binding.agent_id == binding.agent_id
            }) {
                return Err(Denial::WrongBinding);
            }
            slots.push(Slot {
                binding,
                terminal: None,
                last_turn: 0,
                runs: Vec::new(),
            });
        }
        Ok(Self {
            tenant_id,
            ceiling,
            window_ms,
            last_now: 0,
            slots,
            events: VecDeque::new(),
        })
    }

    /// Deliver trusted stops even when no principal can be issued. The caller
    /// must cancel the affected runs under the lock before further dispatch.
    /// Their rolling debits survive cancellation. Success grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        validate(live.binding, self.tenant_id)?;
        let slot = Slot::matching(&mut self.slots, live.binding)?;
        if live.kill_switch {
            slot.terminal = Some(Denial::KillSwitch);
        } else if live.revoked {
            slot.terminal.get_or_insert(Denial::Revoked);
        }
        if let Some(reason) = slot.terminal {
            slot.runs.clear();
            return Err(reason);
        }
        Ok(())
    }

    /// Start and Charge authorize only the supplied increment. Finish closes
    /// one exact active turn and cannot reverse a debit or reopen a turn.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
        operation: Operation,
    ) -> Result<(), Denial> {
        self.apply_for(|| user.into(), live, now, operation)
    }

    fn apply_for(
        &mut self,
        caller: impl FnOnce() -> Caller,
        live: Live<'_>,
        now: i64,
        operation: Operation,
    ) -> Result<(), Denial> {
        let observed = self.observe(live);
        caller().require_identity(live)?;
        observed?;
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        live.policy.validate(self.ceiling)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now.checked_add(self.window_ms).ok_or(Denial::InvalidTime)?;
        let turn_id = live.turn_id;
        if turn_id == 0 {
            return Err(Denial::InvalidTurn);
        }
        let (starting, debit) = match operation {
            Operation::Start(usage) => (true, usage.debit()?),
            Operation::Charge(usage) => (false, usage.debit()?),
            Operation::Finish => {
                Slot::matching(&mut self.slots, live.binding)?.finish(turn_id)?;
                expire(&mut self.events, now);
                self.last_now = now;
                return Ok(());
            }
        };
        self.check_concurrency(live, starting)?;
        let slot = Slot::matching(&mut self.slots, live.binding)?;
        let existing = if starting {
            if slot.last_turn.checked_add(1) != Some(turn_id) {
                return Err(Denial::InvalidTurn);
            }
            slot.runs.try_reserve(1).map_err(|_| Denial::Capacity)?;
            None
        } else {
            Some(
                slot.runs
                    .iter_mut()
                    .find(|r| r.turn_id == turn_id)
                    .ok_or(Denial::InvalidTurn)?,
            )
        };
        let spent = match &existing {
            Some(run) => run.spent.add(debit)?,
            None => debit,
        };
        if !spent.fits(live.policy.per_turn) {
            return Err(Denial::TurnLimit);
        }
        reserve_window(&mut self.events, live, now, expires, debit)?;
        if let Some(run) = existing {
            run.spent = spent;
        } else {
            slot.runs.push(Run { turn_id, spent });
            slot.last_turn = turn_id;
        }
        self.last_now = now;
        Ok(())
    }

    fn check_concurrency(&self, live: Live<'_>, starting: bool) -> Result<(), Denial> {
        let mut tenant = usize::from(starting);
        let mut user = tenant;
        for slot in &self.slots {
            tenant = tenant
                .checked_add(slot.runs.len())
                .ok_or(Denial::Overflow)?;
            if slot.binding.user_id == live.binding.user_id {
                user = user.checked_add(slot.runs.len()).ok_or(Denial::Overflow)?;
            }
        }
        if user > live.policy.per_user.max_concurrent_runs
            || tenant > live.policy.per_tenant.max_concurrent_runs
        {
            return Err(Denial::ConcurrencyLimit);
        }
        Ok(())
    }
}

fn expire(events: &mut VecDeque<Event>, now: i64) {
    while events.front().is_some_and(|e| e.expires <= now) {
        events.pop_front();
    }
}

// One ordered log debits user and tenant atomically. Count only the half-open
// interval (now - window_ms, now]. A single user cannot fill the tenant log.
fn reserve_window(
    events: &mut VecDeque<Event>,
    live: Live<'_>,
    now: i64,
    expires: i64,
    debit: Budget,
) -> Result<(), Denial> {
    let user_id = live.binding.user_id;
    let (mut tenant, mut user) = (debit, debit);
    let mut user_events = 0usize;
    for event in events.iter().rev().take_while(|e| e.expires > now) {
        tenant = tenant.add(event.debit)?;
        if event.user_id == user_id {
            user = user.add(event.debit)?;
            user_events = user_events.checked_add(1).ok_or(Denial::Overflow)?;
        }
    }
    if !user.fits(live.policy.per_user.per_window) {
        return Err(Denial::UserLimit);
    }
    if !tenant.fits(live.policy.per_tenant.per_window) {
        return Err(Denial::TenantLimit);
    }
    if user_events >= MAX_USER_EVENTS {
        return Err(Denial::Capacity);
    }
    expire(events, now);
    if events.len() >= MAX_TENANT_EVENTS {
        return Err(Denial::Capacity);
    }
    events.try_reserve(1).map_err(|_| Denial::Capacity)?;
    events.push_back(Event {
        user_id,
        expires,
        debit,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Operation::*;

    const fn budget(n: u64) -> Budget {
        Budget {
            tokens: n,
            cost_units: n,
        }
    }

    const fn limits(n: u64, runs: usize) -> Limits {
        Limits {
            per_window: budget(n),
            max_concurrent_runs: runs,
        }
    }

    const POLICY: Policy = Policy {
        per_turn: budget(10),
        per_user: limits(15, 2),
        per_tenant: limits(20, 3),
    };

    const fn usage(tokens: u64, cost_units: u64) -> Usage {
        Usage {
            prompt_tokens: tokens,
            completion_tokens: 0,
            cost_units,
        }
    }

    const ONE: Usage = usage(1, 1);

    fn live(user: i64, agent_id: &'static str) -> Live<'static> {
        Live {
            binding: Binding {
                tenant_id: 7,
                agent_id,
                user_id: ActorId::new(user).unwrap(),
                generation: Generation(2),
            },
            policy: POLICY,
            eligible: true,
            kill_switch: false,
            revoked: false,
            turn_id: 1,
        }
    }

    fn first() -> Live<'static> {
        live(1, "a")
    }

    fn second() -> Live<'static> {
        live(1, "b")
    }

    fn other() -> Live<'static> {
        live(2, "a")
    }

    fn guard() -> AgentCostTokenBudgetGuard<'static> {
        AgentCostTokenBudgetGuard::new(
            7,
            &[first().binding, second().binding, other().binding],
            10,
            POLICY,
        )
        .unwrap()
    }

    fn caller(live: Live<'_>) -> Caller {
        Caller {
            domain_id: Some(live.binding.tenant_id),
            user_id: live.binding.user_id,
            generation: live.binding.generation,
            guest: false,
            impersonated: false,
            agent_backed: false,
        }
    }

    impl AgentCostTokenBudgetGuard<'_> {
        fn attempt(&mut self, live: Live<'_>, now: i64, op: Operation) -> Result<(), Denial> {
            self.apply_for(|| caller(live), live, now, op)
        }
    }

    #[test]
    fn bounded_roster_and_exact_binding_before_any_stop() {
        let key = first().binding;
        assert!(matches!(
            AgentCostTokenBudgetGuard::new(
                0,
                &[Binding {
                    tenant_id: 0,
                    ..key
                }],
                10,
                POLICY
            ),
            Err(WrongBinding)
        ));
        let new =
            |roster: &[Binding<'static>]| AgentCostTokenBudgetGuard::new(7, roster, 10, POLICY);
        assert!(matches!(new(&[]), Err(WrongBinding)));
        assert!(matches!(
            new(&[key; MAX_TENANT_BINDINGS + 1]),
            Err(Capacity)
        ));
        assert!(matches!(
            new(&[
                key,
                Binding {
                    generation: Generation(3),
                    ..key
                }
            ]),
            Err(WrongBinding)
        ));
        for id in [
            "",
            "*",
            "a b",
            "a\u{c}",
            "a\u{85}",
            "a\u{202e}",
            "a\u{115f}",
            "a\u{fe0f}",
            &"x".repeat(513),
        ] {
            assert!(matches!(
                AgentCostTokenBudgetGuard::new(
                    7,
                    &[Binding {
                        agent_id: id,
                        ..key
                    }],
                    10,
                    POLICY
                ),
                Err(WrongBinding)
            ));
        }
        let mut g = guard();
        for binding in [
            Binding {
                tenant_id: 8,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                generation: Generation(3),
                ..key
            },
            live(3, "a").binding,
            live(1, "A").binding,
        ] {
            let bad = Live {
                binding,
                kill_switch: true,
                ..first()
            };
            assert_eq!(g.observe(bad), Err(WrongBinding));
            assert_eq!(g.observe(first()), Ok(()));
        }
        assert!(matches!(
            new(&[Binding {
                generation: Generation(0),
                ..key
            }]),
            Err(WrongBinding)
        ));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..first()
            }),
            Err(Revoked)
        );
        assert_eq!(g.observe(live(1, "A")), Err(WrongBinding));
    }

    #[test]
    fn stops_precede_principal_policy_and_clock_and_stay_local() {
        let mut g = guard();
        let mut bad = first();
        bad.policy.per_turn.tokens = 0;
        bad.eligible = false;
        bad.turn_id = 0;
        bad.revoked = true;
        assert_eq!(g.attempt(first(), 1, Start(usage(10, 10))), Ok(()));
        assert_eq!(
            g.apply_for(|| caller(first()), bad, -1, Finish),
            Err(Revoked)
        );
        assert_eq!(
            g.apply_for(|| caller(other()), bad, -1, Finish),
            Err(Forbidden)
        );
        assert_eq!(
            g.apply_for(|| caller(other()), live(3, "missing"), -1, Finish),
            Err(Forbidden)
        );
        assert_eq!(g.attempt(first(), i64::MAX, Charge(ONE)), Err(Revoked));
        bad.kill_switch = true;
        assert_eq!(g.observe(bad), Err(KillSwitch));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..first()
            }),
            Err(KillSwitch)
        );
        assert_eq!(g.attempt(first(), 2, Start(ONE)), Err(KillSwitch));
        assert_eq!(g.last_now, 1);
        assert_eq!(g.attempt(second(), 2, Start(usage(6, 0))), Err(UserLimit));
        assert_eq!(g.attempt(other(), 2, Start(ONE)), Ok(()));
        assert_eq!(
            g.observe(Live {
                kill_switch: true,
                revoked: true,
                ..other()
            }),
            Err(KillSwitch)
        );
        assert_eq!(g.observe(other()), Err(KillSwitch));
        assert_eq!(g.attempt(second(), 11, Start(ONE)), Ok(()));
    }

    #[test]
    fn only_current_direct_owner_in_sealed_domain_can_spend_or_finish() {
        let mut g = guard();
        let a = first();
        for actor in [
            Caller {
                domain_id: None,
                ..caller(a)
            },
            Caller {
                domain_id: Some(8),
                ..caller(a)
            },
            Caller {
                generation: Generation(0),
                ..caller(a)
            },
            Caller {
                generation: Generation(3),
                ..caller(a)
            },
            Caller {
                guest: true,
                ..caller(a)
            },
            Caller {
                impersonated: true,
                ..caller(a)
            },
            Caller {
                agent_backed: true,
                ..caller(a)
            },
            caller(other()),
        ] {
            assert_eq!(g.apply_for(|| actor, a, 99, Start(ONE)), Err(Forbidden));
        }
        assert_eq!(
            g.attempt(
                Live {
                    eligible: false,
                    ..a
                },
                99,
                Start(ONE)
            ),
            Err(Forbidden)
        );
        assert_eq!(g.attempt(a, 0, Start(ONE)), Ok(()));
        assert_eq!(
            g.apply_for(|| caller(other()), a, 99, Finish),
            Err(Forbidden)
        );
        assert_eq!(g.attempt(a, 1, Charge(ONE)), Ok(()));
    }

    #[test]
    fn invalid_ceiling_or_live_policy_cannot_clamp_advance_or_evict() {
        let mut g = guard();
        let a = first();
        let new = |ms, policy| AgentCostTokenBudgetGuard::new(7, &[a.binding], ms, policy);
        for ms in [-1, 0, MAX_WINDOW_MS + 1] {
            assert!(matches!(new(ms, POLICY), Err(InvalidPolicy)));
        }
        for per_tenant in [
            limits(20, MAX_CONCURRENT_RUNS + 1),
            limits(u64::MAX, 3),
            limits(20, 0),
        ] {
            assert!(matches!(
                new(
                    10,
                    Policy {
                        per_tenant,
                        ..POLICY
                    }
                ),
                Err(InvalidPolicy)
            ));
        }
        assert_eq!(g.attempt(a, 2, Start(ONE)), Ok(()));
        for policy in [
            Policy {
                per_turn: budget(0),
                ..POLICY
            },
            Policy {
                per_turn: budget(11),
                ..POLICY
            },
            Policy {
                per_user: limits(16, 2),
                ..POLICY
            },
            Policy {
                per_user: limits(15, 0),
                ..POLICY
            },
            Policy {
                per_user: limits(15, 3),
                ..POLICY
            },
            Policy {
                per_tenant: limits(20, 4),
                ..POLICY
            },
            Policy {
                per_tenant: limits(21, 3),
                ..POLICY
            },
        ] {
            assert_eq!(
                g.attempt(Live { policy, ..a }, 100, Finish),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX - 9, i64::MAX] {
            assert_eq!(g.attempt(a, now, Charge(ONE)), Err(InvalidTime));
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.events.len(), 1);
        assert_eq!(g.attempt(a, 2, Charge(ONE)), Ok(()));
    }

    #[test]
    fn live_tightening_counts_prior_debits_and_finish_reclaims_only_expired_entries() {
        let mut g = guard();
        assert_eq!(g.attempt(first(), 1, Start(usage(7, 7))), Ok(()));
        let mut strict = second();
        strict.policy.per_user.per_window.cost_units = 10;
        assert_eq!(g.attempt(strict, 5, Start(usage(1, 4))), Err(UserLimit));
        assert_eq!(g.attempt(strict, 5, Start(usage(1, 3))), Ok(()));
        strict.policy.per_turn.tokens = 1;
        assert_eq!(g.attempt(strict, 6, Charge(ONE)), Err(TurnLimit));
        assert_eq!(g.attempt(first(), 11, Finish), Ok(()));
        assert_eq!(g.events.len(), 1);
        assert_eq!(g.attempt(strict, 15, Finish), Ok(()));
        assert!(g.events.is_empty());
    }

    #[test]
    fn checked_positive_increments_only_and_no_partial_charge() {
        let mut g = guard();
        let a = first();
        let overflow = Usage {
            prompt_tokens: u64::MAX,
            completion_tokens: 1,
            cost_units: 1,
        };
        assert_eq!(g.attempt(a, 50, Start(overflow)), Err(Overflow));
        for invalid in [usage(0, 0), usage(u64::MAX, 0), usage(0, u64::MAX)] {
            assert_eq!(g.attempt(a, 50, Start(invalid)), Err(InvalidUsage));
        }
        assert!(matches!(budget(u64::MAX).add(budget(1)), Err(Overflow)));
        assert!(matches!(
            Budget {
                tokens: 0,
                cost_units: u64::MAX
            }
            .add(budget(1)),
            Err(Overflow)
        ));
        let prompt = Usage {
            prompt_tokens: 3,
            completion_tokens: 5,
            cost_units: 4,
        };
        assert_eq!(g.attempt(a, 0, Start(prompt)), Ok(()));
        assert_eq!(g.attempt(a, 1, Charge(usage(3, 1))), Err(TurnLimit));
        assert_eq!(g.attempt(a, 1, Charge(usage(1, 7))), Err(TurnLimit));
        assert_eq!(g.attempt(a, 1, Charge(usage(0, 6))), Ok(()));
        assert_eq!(g.attempt(a, 1, Charge(usage(2, 0))), Ok(()));
        assert_eq!(g.attempt(a, 10, Charge(usage(1, 0))), Err(TurnLimit));
        assert_eq!(g.attempt(a, 11, Charge(usage(0, 1))), Err(TurnLimit));
        assert_eq!(g.events.len(), 3);
    }

    #[test]
    fn rolling_limits_cross_agents_and_users_without_refunds() {
        for cost_only in [true, false] {
            let units = |n| if cost_only { usage(0, n) } else { usage(n, 0) };
            let mut g = guard();
            assert_eq!(g.attempt(first(), 0, Start(units(10))), Ok(()));
            assert_eq!(g.attempt(first(), 1, Finish), Ok(()));
            assert_eq!(g.attempt(second(), 3, Start(units(6))), Err(UserLimit));
            assert_eq!(g.attempt(second(), 3, Start(units(5))), Ok(()));
            assert_eq!(g.attempt(other(), 4, Start(units(6))), Err(TenantLimit));
            assert_eq!(g.attempt(other(), 4, Start(units(5))), Ok(()));
            assert_eq!(g.attempt(other(), 9, Charge(units(1))), Err(TenantLimit));
            assert_eq!(g.attempt(other(), 10, Charge(units(5))), Ok(()));
            assert_eq!(g.events.len(), 3);
            assert_eq!(g.attempt(second(), 10, Charge(units(5))), Ok(()));
            let next = Live {
                turn_id: 2,
                ..first()
            };
            assert_eq!(g.attempt(next, 12, Start(units(1))), Err(TenantLimit));
            assert_eq!(g.attempt(next, 13, Start(units(5))), Ok(()));
        }
    }

    #[test]
    fn concurrent_turns_are_distinct_and_window_expiry_cannot_free_a_run() {
        let mut g = guard();
        let a = first();
        let next = Live { turn_id: 2, ..a };
        let other_next = Live {
            turn_id: 2,
            ..other()
        };
        assert_eq!(g.attempt(next, 0, Start(ONE)), Err(InvalidTurn));
        assert_eq!(
            g.attempt(Live { turn_id: 0, ..a }, 0, Start(ONE)),
            Err(InvalidTurn)
        );
        assert_eq!(g.attempt(a, 0, Start(ONE)), Ok(()));
        assert_eq!(g.attempt(a, 0, Start(ONE)), Err(InvalidTurn));
        assert_eq!(g.attempt(second(), 0, Finish), Err(InvalidTurn));
        assert_eq!(g.attempt(second(), 0, Start(ONE)), Ok(()));
        assert_eq!(g.attempt(next, 10, Start(ONE)), Err(ConcurrencyLimit));
        assert_eq!(g.attempt(other(), 10, Start(ONE)), Ok(()));
        assert_eq!(g.attempt(other_next, 11, Start(ONE)), Err(ConcurrencyLimit));
        let mut strict = a;
        strict.policy.per_user.max_concurrent_runs = 1;
        assert_eq!(g.attempt(strict, 11, Charge(ONE)), Err(ConcurrencyLimit));
        assert_eq!(g.attempt(strict, 11, Finish), Ok(()));
        assert_eq!(g.attempt(a, 11, Finish), Err(InvalidTurn));
        assert_eq!(g.attempt(a, 11, Charge(ONE)), Err(InvalidTurn));
        assert_eq!(g.attempt(a, 11, Start(ONE)), Err(InvalidTurn));
        assert_eq!(g.attempt(other_next, 11, Start(ONE)), Ok(()));
        assert_eq!(g.attempt(other(), 11, Finish), Ok(()));
        assert_eq!(g.attempt(other_next, 11, Charge(ONE)), Ok(()));
    }

    #[test]
    fn full_user_and_tenant_history_reclaims_on_exact_expiry() {
        let policy = Policy {
            per_turn: budget(10_000),
            per_user: limits(10_000, 2),
            per_tenant: limits(10_000, 16),
        };
        let users = MAX_TENANT_EVENTS / MAX_USER_EVENTS;
        let roster: Vec<_> = (1..=users + 1)
            .map(|id| live(i64::try_from(id).unwrap(), "a").binding)
            .collect();
        let mut g = AgentCostTokenBudgetGuard::new(7, &roster, 10, policy).unwrap();
        for &binding in roster.iter().take(users) {
            let a = Live {
                binding,
                policy,
                ..first()
            };
            assert_eq!(g.attempt(a, 0, Start(ONE)), Ok(()));
            for _ in 1..MAX_USER_EVENTS {
                assert_eq!(g.attempt(a, 0, Charge(ONE)), Ok(()));
            }
            assert_eq!(g.attempt(a, 0, Charge(ONE)), Err(Capacity));
        }
        let last = Live {
            binding: *roster.last().unwrap(),
            policy,
            ..first()
        };
        assert_eq!(g.events.len(), MAX_TENANT_EVENTS);
        assert_eq!(g.attempt(last, 9, Start(ONE)), Err(Capacity));
        assert_eq!(g.attempt(last, 10, Start(ONE)), Ok(()));
        assert_eq!(g.events.len(), 1);
        assert_eq!(
            g.attempt(Live { policy, ..first() }, 10, Charge(ONE)),
            Ok(())
        );
    }
}
