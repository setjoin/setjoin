//! Preflight a complete server-resolved delegation path for one root generation.
//! Serialize checks and authority events through the same guard. Restore durable
//! fences before reuse after a restart. Never take hops, eligibility, policy or
//! binding evidence from an agent. Tool authorization and approvals still apply.
//! Times are trusted Unix seconds with exclusive expiry. No runtime wiring.
#![forbid(unsafe_code)]

use crate::agent_grant_scope_cap_guard::MAX_TTL_SECONDS;
use crate::oauth::ALL_SUPPORTED_SCOPES;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};

/// Count the direct user-to-agent edge as the first hop.
pub const MAX_DEPTH: usize = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub root_user_id: ActorId,
    pub root_generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_depth: usize,
    /// Per-hop lifetime in addition to the inherited absolute expiry.
    pub max_ttl_seconds: i64,
    /// Effective delegable scopes of the direct user.
    pub root_scopes: &'a [&'a str],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Ineligible,
    Killed,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy<'a>,
}

/// One verified edge. Use stable tenant-local actor IDs in a shared namespace.
/// Eligibility includes current agent status and authority for the entire edge.
#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub binding: Binding,
    pub parent_id: ActorId,
    pub agent_id: ActorId,
    pub eligible: bool,
    pub scopes: &'a [&'a str],
    pub issued_at: i64,
    pub ttl_seconds: i64,
}

/// Independently resolved destination and exact scopes required by this use.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub tenant_id: i64,
    pub agent_id: ActorId,
    pub scopes: &'a [&'a str],
}

/// Internal codes only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Forbidden,
    Killed,
    Revoked,
    InvalidPolicy,
    InvalidTime,
    Expired,
    DepthLimit,
    Cycle,
    InvalidScope,
    Capacity,
}

fn valid_scopes(mut scopes: &[&str]) -> bool {
    if scopes.is_empty() || scopes.len() > ALL_SUPPORTED_SCOPES.len() {
        return false;
    }
    while let Some((scope, rest)) = scopes.split_first() {
        if scope.len() > 32 || !ALL_SUPPORTED_SCOPES.contains(scope) || rest.contains(scope) {
            return false;
        }
        scopes = rest;
    }
    true
}

// An operation can use the entire grant. Only delegation requires a strict drop.
fn covers(granted: &[&str], requested: &[&str]) -> bool {
    if requested.len() > granted.len() || !valid_scopes(requested) {
        return false;
    }
    requested.iter().all(|scope| granted.contains(scope))
}

fn attenuates(parent_scopes: &[&str], child_scopes: &[&str]) -> bool {
    parent_scopes.len() > child_scopes.len() && covers(parent_scopes, child_scopes)
}

impl Policy<'_> {
    const HARD_LIMITS: Self = Self {
        max_depth: MAX_DEPTH,
        max_ttl_seconds: MAX_TTL_SECONDS,
        root_scopes: ALL_SUPPORTED_SCOPES,
    };

    fn validate_against(self, ceiling: Policy<'_>) -> Result<(), Denial> {
        if !(1..=ceiling.max_depth).contains(&self.max_depth)
            || !(1..=ceiling.max_ttl_seconds).contains(&self.max_ttl_seconds)
            || !covers(ceiling.root_scopes, self.root_scopes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

// Private projection of the sealed principal. No caller-supplied identity.
struct Caller {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonating: bool,
    agent_backed: bool,
}

impl Caller {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.root_user_id
            || self.generation != binding.root_generation
            || self.guest
            || self.impersonating
            || self.agent_backed
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct AgentDelegationDepthGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    issued_at: i64,
    expires_at: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a> AgentDelegationDepthGuard<'a> {
    /// Pin the original root grant lifetime and policy at issuance.
    pub fn new(
        binding: Binding,
        ceiling: Policy<'a>,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.root_generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        ceiling.validate_against(Policy::HARD_LIMITS)?;
        let ttl = expires_at
            .checked_sub(issued_at)
            .ok_or(Denial::InvalidTime)?;
        if issued_at < 0 || !(1..=MAX_TTL_SECONDS).contains(&ttl) {
            return Err(Denial::InvalidTime);
        }
        Ok(Self {
            binding,
            ceiling,
            issued_at,
            expires_at,
            last_now: issued_at,
            terminal: None,
        })
    }

    /// Deliver authoritative events even when a principal cannot be minted.
    /// The first matching terminal reason survives all subsequent observations.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Ineligible => return Err(Denial::Forbidden),
            State::Killed => Denial::Killed,
            State::Revoked => Denial::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Recheck the entire chain against fresh authority before each use.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        chain: &[Hop<'_>],
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let caller = Caller {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonating: user.impersonator().is_some(),
            agent_backed: user.agent_grant_id().is_some(),
        };
        self.check(caller, live, chain, request, now)
    }

    fn check(
        &mut self,
        caller: Caller,
        live: Live<'_>,
        chain: &[Hop<'_>],
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        caller.require_direct_user(self.binding)?;
        if request.tenant_id != self.binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        live.policy.validate_against(self.ceiling)?;
        if now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidTime);
        }
        if chain.is_empty() || chain.len() > live.policy.max_depth {
            return Err(Denial::DepthLimit);
        }

        let mut parent_id = self.binding.root_user_id;
        let mut parent_scopes = live.policy.root_scopes;
        let mut issued_at = self.issued_at;
        let mut expires_at = self.expires_at;
        for hop in chain {
            if hop.binding != self.binding || hop.parent_id != parent_id {
                return Err(Denial::WrongBinding);
            }
            if !hop.eligible {
                return Err(Denial::Forbidden);
            }
            if !attenuates(parent_scopes, hop.scopes) {
                return Err(Denial::InvalidScope);
            }
            if hop.issued_at < issued_at
                || hop.issued_at > now
                || !(1..=live.policy.max_ttl_seconds).contains(&hop.ttl_seconds)
            {
                return Err(Denial::InvalidTime);
            }
            let end = hop
                .issued_at
                .checked_add(hop.ttl_seconds)
                .ok_or(Denial::InvalidTime)?;
            if end > expires_at {
                return Err(Denial::InvalidTime);
            }
            parent_id = hop.agent_id;
            parent_scopes = hop.scopes;
            issued_at = hop.issued_at;
            expires_at = end;
        }
        if request.agent_id != parent_id {
            return Err(Denial::WrongBinding);
        }
        if !covers(parent_scopes, request.scopes) {
            return Err(Denial::InvalidScope);
        }

        // At most four IDs. Check every ancestor, including the direct user.
        let mut seen = Vec::new();
        seen.try_reserve(chain.len())
            .map_err(|_| Denial::Capacity)?;
        for hop in chain {
            if hop.agent_id == self.binding.root_user_id || seen.contains(&hop.agent_id) {
                return Err(Denial::Cycle);
            }
            seen.push(hop.agent_id);
        }

        // The leaf expires first. A clock rollback must not revive an expired path.
        self.last_now = now;
        if now >= expires_at {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIL: &str = "mail:read";
    const DRIVE: &str = "drive:read";
    const CHAT: &str = "chat:read";
    const CAL: &str = "calendar:read";
    const POLICY: Policy<'_> = Policy {
        max_depth: 4,
        max_ttl_seconds: 100,
        root_scopes: &[MAIL, DRIVE, CHAT, CAL, "mail:act"],
    };

    fn id(value: i64) -> ActorId {
        ActorId::new(value).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            root_user_id: id(1),
            root_generation: Generation(2),
        }
    }

    fn guard() -> AgentDelegationDepthGuard<'static> {
        AgentDelegationDepthGuard::new(binding(), POLICY, 0, 100).unwrap()
    }

    fn caller() -> Caller {
        Caller {
            domain_id: Some(7),
            user_id: id(1),
            generation: Generation(2),
            guest: false,
            impersonating: false,
            agent_backed: false,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            state: State::Active,
            policy: POLICY,
        }
    }

    fn path() -> [Hop<'static>; 4] {
        let edge = |from, to, scopes: &'static [&'static str], issued_at, ttl_seconds| Hop {
            binding: binding(),
            parent_id: id(from),
            agent_id: id(to),
            eligible: true,
            scopes,
            issued_at,
            ttl_seconds,
        };
        [
            edge(1, 2, &[MAIL, DRIVE, CHAT, CAL], 0, 100),
            edge(2, 3, &[CHAT, DRIVE, MAIL], 1, 90),
            edge(3, 4, &[DRIVE, MAIL], 2, 80),
            edge(4, 5, &[MAIL], 3, 79),
        ]
    }

    fn request() -> Request<'static> {
        Request {
            tenant_id: 7,
            agent_id: id(5),
            scopes: &[MAIL],
        }
    }

    #[test]
    fn depth_counts_edges_and_honors_live_reductions() {
        let mut g = guard();
        let path = path();
        for depth in 1..=4 {
            let chain = &path[..depth];
            let leaf = chain.last().unwrap();
            let req = Request {
                agent_id: leaf.agent_id,
                scopes: leaf.scopes,
                ..request()
            };
            assert_eq!(g.check(caller(), live(), chain, req, 3), Ok(()));
        }
        let mut five = path.to_vec();
        five.push(path[3]);
        for chain in [&[][..], &five] {
            assert_eq!(
                g.check(caller(), live(), chain, request(), 8),
                Err(Denial::DepthLimit)
            );
        }
        let mut lower = live();
        lower.policy.max_depth = 3;
        assert_eq!(
            g.check(caller(), lower, &path, request(), 8),
            Err(Denial::DepthLimit)
        );
        assert_eq!(g.last_now, 3);
    }

    #[test]
    fn cycles_include_root_self_and_non_adjacent_repeats() {
        for repeated in 1..=4 {
            let mut chain = path();
            chain[3].agent_id = id(repeated);
            let req = Request {
                agent_id: id(repeated),
                ..request()
            };
            assert_eq!(
                guard().check(caller(), live(), &chain, req, 4),
                Err(Denial::Cycle)
            );
        }
        let mut chain = path();
        chain[2].agent_id = id(2);
        chain[3].parent_id = id(2);
        assert_eq!(
            guard().check(caller(), live(), &chain, request(), 4),
            Err(Denial::Cycle)
        );
    }

    #[test]
    fn every_edge_must_be_eligible_linked_and_bound_to_the_same_root() {
        for index in 0..4 {
            let mut chain = path();
            chain[index].eligible = false;
            assert_eq!(
                guard().check(caller(), live(), &chain, request(), 4),
                Err(Denial::Forbidden)
            );
            let mut chain = path();
            chain[index].parent_id = id(99);
            assert_eq!(
                guard().check(caller(), live(), &chain, request(), 4),
                Err(Denial::WrongBinding)
            );
            for foreign in other_bindings() {
                let mut chain = path();
                chain[index].binding = foreign;
                assert_eq!(
                    guard().check(caller(), live(), &chain, request(), 4),
                    Err(Denial::WrongBinding)
                );
            }
        }
        for req in [
            Request {
                agent_id: id(4),
                ..request()
            },
            Request {
                tenant_id: 8,
                ..request()
            },
        ] {
            assert_eq!(
                guard().check(caller(), live(), &path(), req, 4),
                Err(Denial::WrongBinding)
            );
        }
    }

    #[test]
    fn only_the_direct_root_user_in_the_sealed_domain_is_eligible() {
        let mut g = guard();
        for bad in [
            Caller {
                domain_id: None,
                ..caller()
            },
            Caller {
                domain_id: Some(8),
                ..caller()
            },
            Caller {
                user_id: id(2),
                ..caller()
            },
            Caller {
                generation: Generation(0),
                ..caller()
            },
            Caller {
                generation: Generation(3),
                ..caller()
            },
            Caller {
                guest: true,
                ..caller()
            },
            Caller {
                impersonating: true,
                ..caller()
            },
            Caller {
                agent_backed: true,
                ..caller()
            },
        ] {
            assert_eq!(
                g.check(bad, live(), &path(), request(), 4),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn smaller_sets_cannot_restore_a_dropped_scope_and_equality_is_only_for_use() {
        let mut g = guard();
        for scopes in [
            &[MAIL, DRIVE, CHAT, CAL][..],
            &[MAIL, DRIVE, CHAT, CAL, "mail:act"],
            &[MAIL, DRIVE, "mail:act"],
            &[MAIL, MAIL, DRIVE],
            &[],
        ] {
            let mut chain = path();
            chain[1].scopes = scopes;
            assert_eq!(
                g.check(caller(), live(), &chain, request(), 4),
                Err(Denial::InvalidScope)
            );
        }
        let mut narrowed = live();
        narrowed.policy.root_scopes = &[MAIL, DRIVE, CHAT, "mail:act"];
        assert_eq!(
            g.check(caller(), narrowed, &path(), request(), 4),
            Err(Denial::InvalidScope)
        );
        for scopes in [&[MAIL, DRIVE][..], &[DRIVE], &[]] {
            let req = Request {
                scopes,
                ..request()
            };
            assert_eq!(
                g.check(caller(), live(), &path(), req, 4),
                Err(Denial::InvalidScope)
            );
        }
        assert_eq!(g.check(caller(), live(), &path(), request(), 3), Ok(()));
    }

    #[test]
    fn wildcard_unknown_and_malformed_scopes_never_reach_diagnostics() {
        for bad in [
            "*",
            "mail:*",
            "*:read",
            "users.impersonate",
            "MAIL:READ",
            "mail:read ",
            "mail:read\u{c}",
            "mail:read\u{115f}",
            "mail:read\u{fe00}",
            "mail:read\u{e0100}",
            "sensitive-unrecognized-value",
            "an-oversized-unknown-scope-longer-than-thirty-two-bytes",
        ] {
            let policy = Policy {
                root_scopes: &[MAIL, bad],
                ..POLICY
            };
            assert!(matches!(
                AgentDelegationDepthGuard::new(binding(), policy, 0, 100),
                Err(Denial::InvalidPolicy)
            ));
            let scopes = &[bad];
            let mut chain = path();
            chain[3].scopes = scopes;
            let req = Request {
                scopes,
                ..request()
            };
            for candidate in [chain, path()] {
                let result = guard().check(caller(), live(), &candidate, req, 4);
                assert_eq!(result, Err(Denial::InvalidScope));
                assert_eq!(format!("{result:?}"), "Err(InvalidScope)");
            }
        }
    }

    #[test]
    fn invalid_or_expanded_policy_cannot_move_the_clock() {
        let ceiling = Policy {
            max_depth: 3,
            max_ttl_seconds: 99,
            ..POLICY
        };
        let mut g = AgentDelegationDepthGuard::new(binding(), ceiling, 0, 100).unwrap();
        for policy in [
            Policy {
                max_depth: 0,
                ..ceiling
            },
            Policy {
                max_depth: 5,
                ..ceiling
            },
            Policy {
                max_ttl_seconds: 0,
                ..ceiling
            },
            Policy {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..ceiling
            },
            Policy {
                root_scopes: &[],
                ..ceiling
            },
            Policy {
                root_scopes: &[MAIL, MAIL],
                ..ceiling
            },
        ] {
            assert!(matches!(
                AgentDelegationDepthGuard::new(binding(), policy, 0, 100),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(
                g.check(caller(), Live { policy, ..live() }, &path(), request(), 70),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                max_depth: 4,
                ..ceiling
            },
            Policy {
                max_ttl_seconds: 100,
                ..ceiling
            },
            Policy {
                root_scopes: &[MAIL, "drive:act"],
                ..ceiling
            },
        ] {
            assert_eq!(
                g.check(caller(), Live { policy, ..live() }, &path(), request(), 70),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn tighter_live_ttl_does_not_silently_shorten_a_grant() {
        let mut g = guard();
        let mut current = live();
        current.policy.max_ttl_seconds = 99;
        let mut chain = path();
        assert_eq!(
            g.check(caller(), current, &chain, request(), 60),
            Err(Denial::InvalidTime)
        );
        chain[0].ttl_seconds = 99;
        assert_eq!(g.check(caller(), current, &chain, request(), 3), Ok(()));
    }

    #[test]
    fn lifetime_is_checked_at_every_edge_and_expiry_is_exclusive() {
        for (index, issued_at, ttl_seconds) in [
            (0, -1, 1),
            (0, 1, 100),
            (1, 1, 101),
            (2, 0, 80),
            (2, 2, 90),
            (3, 3, 0),
            (3, 3, -1),
            (3, 3, 80),
            (3, 5, 1),
        ] {
            let mut chain = path();
            chain[index].issued_at = issued_at;
            chain[index].ttl_seconds = ttl_seconds;
            assert_eq!(
                guard().check(caller(), live(), &chain, request(), 4),
                Err(Denial::InvalidTime)
            );
        }
        let mut g = guard();
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check(caller(), live(), &path(), request(), now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.check(caller(), live(), &path(), request(), 81), Ok(()));
        assert_eq!(
            g.check(caller(), live(), &path(), request(), 82),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.check(caller(), live(), &path(), request(), 81),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn root_and_hop_time_overflow_fail_closed() {
        for (start, end) in [(-1, 1), (0, 0), (1, i64::MIN), (0, MAX_TTL_SECONDS + 1)] {
            assert!(matches!(
                AgentDelegationDepthGuard::new(binding(), POLICY, start, end),
                Err(Denial::InvalidTime)
            ));
        }
        let mut g =
            AgentDelegationDepthGuard::new(binding(), POLICY, i64::MAX - 10, i64::MAX).unwrap();
        let mut hop = path()[0];
        hop.issued_at = i64::MAX - 4;
        hop.ttl_seconds = 5;
        let req = Request {
            agent_id: hop.agent_id,
            ..request()
        };
        assert_eq!(
            g.check(caller(), live(), &[hop], req, i64::MAX - 1),
            Err(Denial::InvalidTime)
        );
        hop.ttl_seconds = 4;
        assert_eq!(g.check(caller(), live(), &[hop], req, i64::MAX - 4), Ok(()));
    }

    fn other_bindings() -> [Binding; 4] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                root_user_id: id(2),
                ..binding()
            },
            Binding {
                root_generation: Generation(3),
                ..binding()
            },
            Binding {
                root_generation: Generation(0),
                ..binding()
            },
        ]
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_existing_latches() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                root_generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                AgentDelegationDepthGuard::new(bad, POLICY, 0, 100),
                Err(Denial::WrongBinding)
            ));
        }
        let mut g = guard();
        for other in other_bindings() {
            assert_eq!(g.observe(other, State::Killed), Err(Denial::WrongBinding));
        }
        assert_eq!(
            g.observe(binding(), State::Ineligible),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.check(caller(), live(), &path(), request(), 3), Ok(()));
        assert_eq!(g.observe(binding(), State::Revoked), Err(Denial::Revoked));
        for other in other_bindings() {
            assert_eq!(g.observe(other, State::Active), Err(Denial::WrongBinding));
        }
        assert_eq!(g.observe(binding(), State::Killed), Err(Denial::Revoked));
    }

    #[test]
    fn terminal_events_win_even_with_bad_auth_time_policy_and_chain() {
        for (state, reason) in [
            (State::Killed, Denial::Killed),
            (State::Revoked, Denial::Revoked),
        ] {
            let mut g = guard();
            let mut event = Live { state, ..live() };
            event.policy.max_depth = usize::MAX;
            let bad = Caller {
                guest: true,
                ..caller()
            };
            assert_eq!(g.check(bad, event, &[], request(), -1), Err(reason));
            assert_eq!(g.observe(binding(), State::Ineligible), Err(reason));
            assert_eq!(
                g.check(caller(), live(), &path(), request(), i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.check(caller(), live(), &path(), request(), 3),
                Err(reason)
            );
            assert_eq!(g.last_now, 0);
        }
    }
}
