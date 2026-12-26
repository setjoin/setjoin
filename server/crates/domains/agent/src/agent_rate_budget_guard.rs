//! Process-local admission before agent dispatch. Share one guard per tenant
//! across all users, clients and sessions. Sample monotonic milliseconds under
//! the admission lock. The caller supplies current authority and reserves the
//! full cost of the operation before dispatch. A failed dispatch has no refund.
//!
//! Pin the trusted grant roster up front so recording a fence never allocates.
//! Unknown grants cannot enter this roster. Keep it alive across windows and
//! retain terminal decisions in the authority across restarts.
//! Only denial codes are suitable for diagnostics.
#![forbid(unsafe_code)]

use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::AgentPrincipal;
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Generation};
use std::collections::{BTreeSet, HashMap, VecDeque};

pub const MAX_TENANT_GRANTS: usize = 1_024;
pub const MAX_TENANT_EVENTS: usize = 4_096;
pub const MAX_WINDOW_MS: i64 = 86_400_000;
const MAX_AGENT_BYTES: usize = 512;

/// The agent identity is the exact verified client ID, including for personal
/// grants. The grant UUID distinguishes clients sharing the same identifier.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub agent_id: &'a str,
    pub grant_id: &'a str,
    pub generation: Generation,
}

impl Binding<'_> {
    fn valid(self, tenant_id: i64) -> bool {
        self.tenant_id == tenant_id
            && self.generation != Generation(0)
            && !self.agent_id.is_empty()
            && self.agent_id.len() <= MAX_AGENT_BYTES
            && self.agent_id.bytes().all(|b| b.is_ascii_graphic())
            && self.grant_id.len() == 36
            && parse_nonzero_uuid(self.grant_id).as_deref() == Some(self.grant_id)
    }
}

/// Trusted numeric metering only. Cost uses one common currency in millionths
/// of a unit. Each dimension must fit a nonnegative signed bigint.
#[derive(Clone, Copy, Default)]
pub struct Usage {
    pub tokens: u64,
    pub tool_calls: u64,
    pub cost_micros: u64,
}

impl Usage {
    fn bounded(self) -> bool {
        i64::try_from(self.tokens).is_ok()
            && i64::try_from(self.tool_calls).is_ok()
            && i64::try_from(self.cost_micros).is_ok()
    }

    fn valid_limit(self) -> bool {
        self.bounded() && self.tokens > 0 && self.tool_calls > 0 && self.cost_micros > 0
    }

    fn add(self, other: Self) -> Result<Self, Denial> {
        let sum = |a: u64, b| a.checked_add(b).ok_or(Denial::Overflow);
        Ok(Self {
            tokens: sum(self.tokens, other.tokens)?,
            tool_calls: sum(self.tool_calls, other.tool_calls)?,
            cost_micros: sum(self.cost_micros, other.cost_micros)?,
        })
    }

    fn exceeds(self, limit: Self) -> bool {
        self.tokens > limit.tokens
            || self.tool_calls > limit.tool_calls
            || self.cost_micros > limit.cost_micros
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub window_ms: i64,
    pub per_grant: Usage,
    pub per_user: Usage,
    pub per_tenant: Usage,
}

/// Terminal evidence from the authoritative snapshot for this exact binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    KillSwitch,
    Revoked,
    Expired,
    BudgetExhausted,
}

#[derive(Clone, Copy)]
pub struct LiveGrant<'a> {
    pub binding: Binding<'a>,
    pub fence: Option<Fence>,
    /// Current account and grant eligibility, independent of terminal evidence.
    pub eligible: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Fenced(Fence),
    Unauthorized,
    InvalidPolicy,
    InvalidTime,
    InvalidUsage,
    Overflow,
    AtCapacity,
}

struct Grant<'a> {
    binding: Binding<'a>,
    fence: Option<Fence>,
}

struct Event<'a> {
    user_id: ActorId,
    grant_id: &'a str,
    expires_ms: i64,
    usage: Usage,
}

pub struct AgentRateBudgetGuard<'a> {
    tenant_id: i64,
    policy: Policy,
    grants: HashMap<&'a str, Grant<'a>>,
    events: VecDeque<Event<'a>>,
    last_ms: i64,
}

impl<'a> AgentRateBudgetGuard<'a> {
    /// The policy and bindings are immutable. A UUID cannot acquire a second
    /// owner, client or generation, even after its last charge rolls off.
    pub fn new(tenant_id: i64, policy: Policy, bindings: &[Binding<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || bindings.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if !(1..=MAX_WINDOW_MS).contains(&policy.window_ms)
            || !policy.per_grant.valid_limit()
            || !policy.per_user.valid_limit()
            || !policy.per_tenant.valid_limit()
        {
            return Err(Denial::InvalidPolicy);
        }
        if bindings.len() > MAX_TENANT_GRANTS {
            return Err(Denial::AtCapacity);
        }
        let mut grants = HashMap::new();
        grants
            .try_reserve(bindings.len())
            .map_err(|_| Denial::AtCapacity)?;
        for &binding in bindings {
            if !binding.valid(tenant_id) || grants.contains_key(binding.grant_id) {
                return Err(Denial::WrongBinding);
            }
            grants.insert(
                binding.grant_id,
                Grant {
                    binding,
                    fence: None,
                },
            );
        }
        Ok(Self {
            tenant_id,
            policy,
            grants,
            events: VecDeque::new(),
            last_ms: 0,
        })
    }

    fn matching(&mut self, binding: Binding<'_>) -> Result<&mut Grant<'a>, Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.generation == Generation(0)
            || binding.grant_id.len() != 36
            || binding.agent_id.len() > MAX_AGENT_BYTES
        {
            return Err(Denial::WrongBinding);
        }
        self.grants
            .get_mut(binding.grant_id)
            .filter(|grant| grant.binding == binding)
            .ok_or(Denial::WrongBinding)
    }

    /// Record trusted evidence even when authorization has already stopped
    /// issuing principals. The first terminal reason always wins.
    pub fn latch(&mut self, binding: Binding<'_>, fence: Fence) -> Result<Fence, Denial> {
        Ok(*self.matching(binding)?.fence.get_or_insert(fence))
    }

    /// Supply the server-selected scope and a fresh PolicyGate principal.
    /// Guest and disabled accounts cannot obtain this principal. The window
    /// includes charges in (now_ms - window_ms, now_ms]. An exact fit succeeds.
    /// Exceeding any limit permanently fences only the requesting binding.
    pub fn admit(
        &mut self,
        agent: &AgentPrincipal,
        live: LiveGrant<'_>,
        required_scope: &str,
        usage: Usage,
        now_ms: i64,
    ) -> Result<(), Denial> {
        let actor = Binding {
            tenant_id: agent.domain_id().ok_or(Denial::WrongBinding)?,
            user_id: agent.user(),
            agent_id: agent.client_id(),
            grant_id: agent.grant_id(),
            generation: agent.generation(),
        };
        self.check(actor, agent.scopes(), live, required_scope, usage, now_ms)
    }

    fn check(
        &mut self,
        actor: Binding<'_>,
        scopes: &BTreeSet<String>,
        live: LiveGrant<'_>,
        required_scope: &str,
        usage: Usage,
        now_ms: i64,
    ) -> Result<(), Denial> {
        if actor.grant_id.len() != 36
            || actor.agent_id.len() > MAX_AGENT_BYTES
            || actor != live.binding
        {
            return Err(Denial::WrongBinding);
        }
        // The only lookup before authorization and time validation is the
        // pinned identity and its terminal state. No usage is inspected here.
        let grant = self.matching(actor)?;
        if let Some(reason) = live.fence {
            grant.fence.get_or_insert(reason);
        }
        if let Some(reason) = grant.fence {
            return Err(Denial::Fenced(reason));
        }
        let binding = grant.binding;
        if !live.eligible
            || !ALL_SUPPORTED_SCOPES.contains(&required_scope)
            || !scopes.contains(required_scope)
        {
            return Err(Denial::Unauthorized);
        }
        if !usage.bounded()
            || (usage.tokens == 0 && usage.tool_calls == 0 && usage.cost_micros == 0)
        {
            return Err(Denial::InvalidUsage);
        }
        if now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let expires_ms = now_ms
            .checked_add(self.policy.window_ms)
            .ok_or(Denial::InvalidTime)?;
        // One log avoids partial debits across scopes. A fixed duration and
        // monotonic clock order the queue by expiration. Check every sum
        // before moving the clock or changing the log.
        let (mut grant, mut user, mut tenant) = (usage, usage, usage);
        for event in self
            .events
            .iter()
            .rev()
            .take_while(|e| e.expires_ms > now_ms)
        {
            tenant = tenant.add(event.usage)?;
            if event.user_id == binding.user_id {
                user = user.add(event.usage)?;
                // The immutable roster binds each UUID to exactly one tuple.
                if event.grant_id == binding.grant_id {
                    grant = grant.add(event.usage)?;
                }
            }
        }
        self.last_ms = now_ms;
        if grant.exceeds(self.policy.per_grant)
            || user.exceeds(self.policy.per_user)
            || tenant.exceeds(self.policy.per_tenant)
        {
            return Err(Denial::Fenced(self.latch(binding, Fence::BudgetExhausted)?));
        }
        while self.events.front().is_some_and(|e| e.expires_ms <= now_ms) {
            self.events.pop_front();
        }
        if self.events.len() >= MAX_TENANT_EVENTS {
            return Err(Denial::AtCapacity);
        }
        self.events.try_reserve(1).map_err(|_| Denial::AtCapacity)?;
        self.events.push_back(Event {
            user_id: binding.user_id,
            grant_id: binding.grant_id,
            expires_ms,
            usage,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const READ: &str = "mail:read";
    const ONE: Usage = units(1);
    const EXHAUSTED: Denial = Fenced(Fence::BudgetExhausted);

    const fn units(n: u64) -> Usage {
        Usage {
            tokens: n,
            tool_calls: n,
            cost_micros: n,
        }
    }

    fn policy() -> Policy {
        Policy {
            window_ms: 10,
            per_grant: units(5),
            per_user: units(7),
            per_tenant: units(9),
        }
    }

    fn first() -> Binding<'static> {
        Binding {
            tenant_id: 1,
            user_id: ActorId::new(2).unwrap(),
            agent_id: "personal_token",
            grant_id: "00000000-0000-0000-0000-000000000001",
            generation: Generation(3),
        }
    }

    fn second() -> Binding<'static> {
        Binding {
            grant_id: "00000000-0000-0000-0000-000000000002",
            ..first()
        }
    }

    fn other_user() -> Binding<'static> {
        Binding {
            user_id: ActorId::new(4).unwrap(),
            agent_id: "client",
            grant_id: "00000000-0000-0000-0000-000000000003",
            ..first()
        }
    }

    fn guard() -> AgentRateBudgetGuard<'static> {
        AgentRateBudgetGuard::new(1, policy(), &[first(), second(), other_user()]).unwrap()
    }

    fn live(binding: Binding<'_>) -> LiveGrant<'_> {
        LiveGrant {
            binding,
            fence: None,
            eligible: true,
        }
    }

    fn charge(
        guard: &mut AgentRateBudgetGuard<'_>,
        actor: Binding<'_>,
        usage: Usage,
        now_ms: i64,
    ) -> Result<(), Denial> {
        guard.check(
            actor,
            &BTreeSet::from([READ.to_owned()]),
            live(actor),
            READ,
            usage,
            now_ms,
        )
    }

    #[test]
    fn invalid_or_ambiguous_rosters_are_refused() {
        let key = first();
        for invalid in [
            Binding {
                tenant_id: 2,
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-000000000000",
                ..key
            },
            Binding {
                grant_id: "00000000-0000-0000-0000-00000000000A",
                ..key
            },
            Binding {
                agent_id: "",
                ..key
            },
            Binding {
                agent_id: &"a".repeat(MAX_AGENT_BYTES + 1),
                ..key
            },
        ] {
            assert!(matches!(
                AgentRateBudgetGuard::new(1, policy(), &[invalid]),
                Err(WrongBinding)
            ));
        }
        for ch in [
            ' ',
            '\t',
            '\u{85}',
            '\u{202e}',
            '\u{200b}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let invalid = Binding {
                agent_id: &format!("client{ch}"),
                ..key
            };
            assert!(matches!(
                AgentRateBudgetGuard::new(1, policy(), &[invalid]),
                Err(WrongBinding)
            ));
        }
        assert!(matches!(
            AgentRateBudgetGuard::new(
                1,
                policy(),
                &[
                    key,
                    Binding {
                        generation: Generation(4),
                        ..key
                    }
                ]
            ),
            Err(WrongBinding)
        ));
        assert!(matches!(
            AgentRateBudgetGuard::new(1, policy(), &vec![key; MAX_TENANT_GRANTS + 1]),
            Err(AtCapacity)
        ));
        assert!(matches!(
            AgentRateBudgetGuard::new(
                0,
                policy(),
                &[Binding {
                    tenant_id: 0,
                    ..key
                }]
            ),
            Err(WrongBinding)
        ));
    }

    #[test]
    fn neither_a_foreign_actor_nor_mismatched_evidence_can_poison_a_grant() {
        let mut g = guard();
        let key = first();
        for foreign in [
            Binding {
                tenant_id: 2,
                ..key
            },
            Binding {
                user_id: other_user().user_id,
                ..key
            },
            Binding {
                agent_id: "other",
                ..key
            },
            second(),
            Binding {
                generation: Generation(4),
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
        ] {
            for (actor, binding) in [(key, foreign), (foreign, key)] {
                let evidence = LiveGrant {
                    binding,
                    fence: Some(Fence::Revoked),
                    eligible: true,
                };
                assert_eq!(
                    g.check(actor, &BTreeSet::new(), evidence, READ, ONE, 20),
                    Err(WrongBinding)
                );
            }
            if foreign != second() {
                assert_eq!(g.latch(foreign, Fence::KillSwitch), Err(WrongBinding));
                assert_eq!(charge(&mut g, foreign, ONE, 20), Err(WrongBinding));
            }
        }
        assert_eq!(charge(&mut g, key, ONE, 0), Ok(()));
        assert_eq!(charge(&mut g, second(), ONE, 0), Ok(()));
    }

    #[test]
    fn terminal_evidence_preempts_time_authorization_and_charge_checks() {
        for reason in [
            Fence::KillSwitch,
            Fence::Revoked,
            Fence::Expired,
            Fence::BudgetExhausted,
        ] {
            for now in [-1, 0, i64::MAX] {
                let mut g = guard();
                let key = first();
                charge(&mut g, key, ONE, 1).unwrap();
                let evidence = LiveGrant {
                    binding: key,
                    fence: Some(reason),
                    eligible: false,
                };
                assert_eq!(
                    g.check(key, &BTreeSet::new(), evidence, "", units(u64::MAX), now),
                    Err(Fenced(reason))
                );
                assert_eq!(g.latch(key, Fence::KillSwitch), Ok(reason));
                assert_eq!(charge(&mut g, key, ONE, -1), Err(Fenced(reason)));
                assert_eq!(charge(&mut g, key, ONE, 100), Err(Fenced(reason)));
                assert_eq!(charge(&mut g, second(), ONE, 1), Ok(()));
                assert_eq!(g.events.len(), 2);
            }
        }
    }

    #[test]
    fn rejects_bad_policy_clock_scope_and_usage_without_advancing_time() {
        for invalid in [
            Policy {
                window_ms: 0,
                ..policy()
            },
            Policy {
                window_ms: MAX_WINDOW_MS + 1,
                ..policy()
            },
            Policy {
                per_grant: Usage { tokens: 0, ..ONE },
                ..policy()
            },
            Policy {
                per_user: Usage {
                    tool_calls: 0,
                    ..ONE
                },
                ..policy()
            },
            Policy {
                per_tenant: Usage {
                    cost_micros: u64::MAX,
                    ..ONE
                },
                ..policy()
            },
        ] {
            assert!(matches!(
                AgentRateBudgetGuard::new(1, invalid, &[first()]),
                Err(InvalidPolicy)
            ));
        }
        let mut g = guard();
        let key = first();
        let scopes = BTreeSet::from([READ.to_owned(), "admin".to_owned()]);
        let inactive = LiveGrant {
            eligible: false,
            ..live(key)
        };
        assert_eq!(
            g.check(key, &scopes, inactive, READ, ONE, 50),
            Err(Unauthorized)
        );
        for scope in ["mail:act", "admin", "MAIL:READ"] {
            assert_eq!(
                g.check(key, &scopes, live(key), scope, ONE, 50),
                Err(Unauthorized)
            );
        }
        for usage in [units(0), units(u64::MAX)] {
            assert_eq!(charge(&mut g, key, usage, 50), Err(InvalidUsage));
        }
        assert_eq!(charge(&mut g, key, ONE, -1), Err(InvalidTime));
        assert_eq!(charge(&mut g, key, ONE, i64::MAX), Err(InvalidTime));
        assert!(g.events.is_empty());
        charge(&mut g, key, ONE, 2).unwrap();
        assert_eq!(charge(&mut g, other_user(), ONE, 1), Err(InvalidTime));
        assert_eq!(charge(&mut g, key, ONE, i64::MAX - 10), Ok(()));
        assert_eq!(g.events.len(), 1);
    }

    #[test]
    fn rolling_window_expires_individual_charges_at_the_exact_boundary() {
        let mut g = guard();
        let key = first();
        charge(&mut g, key, units(3), 0).unwrap();
        charge(&mut g, key, units(2), 9).unwrap();
        charge(&mut g, key, units(3), 10).unwrap();
        assert_eq!(g.events.len(), 2);
        assert_eq!(charge(&mut g, key, ONE, 18), Err(EXHAUSTED));
        assert_eq!(charge(&mut g, key, ONE, 100), Err(EXHAUSTED));
        assert_eq!(charge(&mut g, second(), ONE, 17), Err(InvalidTime));
        assert_eq!(charge(&mut g, second(), units(5), 20), Ok(()));
    }

    #[test]
    fn each_dimension_is_independent_and_failed_charges_spend_nothing() {
        for extra in [
            Usage {
                tokens: 1,
                ..Usage::default()
            },
            Usage {
                tool_calls: 1,
                ..Usage::default()
            },
            Usage {
                cost_micros: 1,
                ..Usage::default()
            },
        ] {
            let mut g = guard();
            charge(&mut g, first(), units(5), 0).unwrap();
            assert_eq!(charge(&mut g, first(), extra, 0), Err(EXHAUSTED));
            charge(&mut g, second(), units(2), 0).unwrap();
            assert_eq!(charge(&mut g, second(), extra, 0), Err(EXHAUSTED));
            charge(&mut g, other_user(), units(2), 0).unwrap();
            assert_eq!(charge(&mut g, other_user(), extra, 0), Err(EXHAUSTED));
            assert_eq!(g.events.len(), 3);
        }
    }

    #[test]
    fn micro_cost_is_exact_at_the_bigint_boundary() {
        let max = units(i64::MAX as u64);
        let policy = Policy {
            per_grant: max,
            per_user: max,
            per_tenant: max,
            ..policy()
        };
        let mut g = AgentRateBudgetGuard::new(1, policy, &[first()]).unwrap();
        let almost = Usage {
            cost_micros: max.cost_micros - 1,
            ..ONE
        };
        charge(&mut g, first(), almost, 0).unwrap();
        charge(&mut g, first(), ONE, 0).unwrap();
        assert_eq!(charge(&mut g, first(), ONE, 0), Err(EXHAUSTED));
        assert_eq!(g.events.len(), 2);
        let invalid = Usage {
            cost_micros: u64::MAX,
            ..ONE
        };
        assert!(matches!(invalid.add(ONE), Err(Overflow)));
    }

    #[test]
    fn exhausted_storage_preserves_debt_and_accepts_terminal_evidence() {
        let high = units(10_000);
        let p = Policy {
            per_grant: high,
            per_user: high,
            per_tenant: high,
            ..policy()
        };
        let mut g = AgentRateBudgetGuard::new(1, p, &[first(), second()]).unwrap();
        for _ in 0..MAX_TENANT_EVENTS {
            charge(&mut g, first(), ONE, 0).unwrap();
        }
        assert_eq!(charge(&mut g, second(), ONE, 9), Err(AtCapacity));
        assert_eq!(g.events.len(), MAX_TENANT_EVENTS);
        assert_eq!(g.latch(first(), Fence::Revoked), Ok(Fence::Revoked));
        assert_eq!(charge(&mut g, second(), ONE, 10), Ok(()));
        assert_eq!(
            charge(&mut g, first(), ONE, 10),
            Err(Fenced(Fence::Revoked))
        );
    }
}
