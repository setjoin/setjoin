//! Additional check for one server-authorized OAuth/agent delegation chain.
//! The issuer verifies each parent-child link and records the binding. At use,
//! supply fresh sealed principals in that order, ending with the authenticated
//! caller, and independent live evidence for the entire chain. A digest alone
//! cannot prove delegation. Route permissions and confirmation still apply.
//!
//! Serialize use and observations through one guard per binding. Persist terminal
//! decisions and clock continuity across restarts. Never reissue a binding or
//! rebuild a guard from a presented credential. Times are integer Unix seconds.
#![forbid(unsafe_code)]

use crate::principals::{AgentPrincipal, UserPrincipal};
use setjoin_contracts::ids::{parse_nonzero_uuid, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

/// Number of grants, excluding the direct user.
pub const MAX_DEPTH: usize = 8;

// Pin the OAuth agent vocabulary. Neither policy nor a new RBAC permission
// can implicitly introduce administrative authority into a delegation.
const SCOPES: &[&str] = &[
    "mail:read",
    "mail:write_local",
    "mail:act",
    "calendar:read",
    "calendar:write_local",
    "calendar:act",
    "drive:read",
    "drive:write_local",
    "drive:act",
    "chat:read",
    "chat:act",
];

/// Internal classifications only. Return a uniform refusal externally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    WrongBinding,
    Revoked,
    BrokenChain,
    Expired,
}

#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    root_user_id: i64,
    generation: Generation,
    chain_digest: CtOutput<Sha256>,
}

impl Binding {
    /// Load a trusted issuance record or authoritative observation.
    pub fn new(
        tenant_id: i64,
        root_user_id: i64,
        generation: Generation,
        chain_digest: [u8; 32],
    ) -> Result<Self, Denial> {
        let chain_digest = CtOutput::<Sha256>::new(chain_digest.into());
        if tenant_id <= 0
            || root_user_id <= 0
            || generation == Generation(0)
            || chain_digest == CtOutput::new([0; 32].into())
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            root_user_id,
            generation,
            chain_digest,
        })
    }
}

/// The current intersection of tenant policy and the root's delegable rights.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_depth: usize,
    pub delegable_scopes: &'a [&'a str],
    pub allow_delegated_mailboxes: bool,
}

/// Grant times come from the verified issuance record, never the request.
#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub agent: &'a AgentPrincipal,
    pub issued_at: i64,
    pub lifetime_secs: i64,
}

pub struct Chain<'a> {
    pub root: &'a UserPrincipal,
    pub hops: &'a [Hop<'a>],
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denial> {
    if tenant_id <= 0
        || user.domain_id() != Some(tenant_id)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn valid_scopes(mut scopes: &[&str]) -> bool {
    if scopes.is_empty() || scopes.len() > SCOPES.len() {
        return false;
    }
    while let Some((scope, rest)) = scopes.split_first() {
        if !SCOPES.contains(scope) || rest.contains(scope) {
            return false;
        }
        scopes = rest;
    }
    true
}

impl Hop<'_> {
    fn check_rights(
        &self,
        parent: Option<&AgentPrincipal>,
        policy: Policy<'_>,
    ) -> Result<(), Denial> {
        let scopes = self.agent.scopes();
        let allow_mailboxes = parent.map_or(
            policy.allow_delegated_mailboxes,
            AgentPrincipal::allow_delegated_mailboxes,
        );
        if scopes.is_empty()
            || scopes.len() > policy.delegable_scopes.len()
            || (self.agent.allow_delegated_mailboxes() && !allow_mailboxes)
        {
            return Err(Denial::Forbidden);
        }
        if let Some(previous) = parent {
            if scopes.len() > previous.scopes().len() || !scopes.is_subset(previous.scopes()) {
                return Err(Denial::Forbidden);
            }
        } else if !scopes
            .iter()
            .all(|s| policy.delegable_scopes.contains(&s.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    // NUL separates nonempty ASCII fields. The ordered set ends with an
    // empty field, followed by fixed-width rights and times.
    fn hash_into(&self, digest: &mut Sha256, expiry: i64) {
        let agent = self.agent;
        for field in [agent.client_id(), agent.grant_id(), agent.token_kind()] {
            digest.update(field.as_bytes());
            digest.update([0]);
        }
        for scope in agent.scopes() {
            digest.update(scope.as_bytes());
            digest.update([0]);
        }
        digest.update([0, u8::from(agent.allow_delegated_mailboxes())]);
        digest.update(self.issued_at.to_be_bytes());
        digest.update(expiry.to_be_bytes());
    }
}

impl Chain<'_> {
    /// Derive the binding at issuance from an independently verified chain.
    pub fn binding(&self, tenant_id: i64, policy: Policy<'_>) -> Result<Binding, Denial> {
        self.validate(tenant_id, policy)
            .map(|(binding, _, _)| binding)
    }

    // Child validity windows must nest. The last window then covers the
    // intersection, including the exclusive expiry of every ancestor.
    fn validate(&self, tenant_id: i64, policy: Policy<'_>) -> Result<(Binding, i64, i64), Denial> {
        require_direct_user(self.root, tenant_id)?;
        if !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=policy.max_depth).contains(&self.hops.len())
            || !valid_scopes(policy.delegable_scopes)
        {
            return Err(Denial::Forbidden);
        }

        let mut digest = Sha256::new();
        digest.update(b"setjoin/delegation-chain/v1\0");
        let mut parent: Option<&AgentPrincipal> = None;
        let mut start = 0;
        let mut end = i64::MAX;
        for (index, hop) in self.hops.iter().enumerate() {
            let agent = hop.agent;
            let client = agent.client_id();
            let grant = agent.grant_id();
            let expiry = hop
                .issued_at
                .checked_add(hop.lifetime_secs)
                .ok_or(Denial::Forbidden)?;
            if hop.issued_at < start
                || hop.lifetime_secs <= 0
                || expiry > end
                || agent.user() != self.root.user()
                || agent.domain_id() != Some(tenant_id)
                || agent.generation() != self.root.generation()
                || !(1..=512).contains(&client.len())
                || !client.bytes().all(|b| b.is_ascii_graphic())
                || !matches!(agent.token_kind(), "personal_token" | "oauth_client")
                || grant.len() != 36
                || parse_nonzero_uuid(grant).as_deref() != Some(grant)
            {
                return Err(Denial::Forbidden);
            }
            hop.check_rights(parent, policy)?;

            // Each agent's user is its owner. Client identity catches cycles
            // even across grant rotation, and grant reuse is independently denied.
            if self
                .hops
                .iter()
                .take(index)
                .any(|prior| prior.agent.client_id() == client || prior.agent.grant_id() == grant)
            {
                return Err(Denial::Forbidden);
            }
            hop.hash_into(&mut digest, expiry);
            parent = Some(agent);
            start = hop.issued_at;
            end = expiry;
        }
        let binding = Binding::new(
            tenant_id,
            self.root.user().get(),
            self.root.generation(),
            digest.finalize().into(),
        )?;
        Ok((binding, start, end))
    }
}

/// Aggregate authoritative evidence across the root and every link. Report
/// any known revocation or broken link even if other reads failed.
#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Unavailable,
    Revoked,
    BrokenChain,
}

pub struct DelegationChainCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl DelegationChainCapGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            last_now: 0,
        }
    }

    /// Observe without a request, principal, policy or clock. The first
    /// terminal reason wins even if subsequent snapshots report Active.
    pub fn observe(&mut self, live: &Binding, status: Status) -> Result<(), Denial> {
        if live != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Active => return Ok(()),
            Status::Unavailable => return Err(Denial::Forbidden),
            Status::Revoked => Denial::Revoked,
            Status::BrokenChain => Denial::BrokenChain,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Success covers only these route-required scopes for this call.
    pub fn authorize(
        &mut self,
        live: &Binding,
        status: Status,
        chain: &Chain<'_>,
        policy: Policy<'_>,
        requested_scopes: &[&str],
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(live, status)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::Forbidden);
        }
        let (presented, start, end) = chain.validate(live.tenant_id, policy)?;
        if presented != self.binding {
            return Err(Denial::WrongBinding);
        }
        if now >= end {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if !valid_scopes(requested_scopes) {
            return Err(Denial::Forbidden);
        }
        let leaf = chain.hops.last().ok_or(Denial::Forbidden)?.agent;
        if now < start
            || requested_scopes.len() > leaf.scopes().len()
            || !requested_scopes.iter().all(|s| leaf.has_scope(s))
        {
            return Err(Denial::Forbidden);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;

    const READ: &[&str] = &["mail:read"];
    const BOTH: &[&str] = &["mail:read", "drive:read"];
    const POLICY: Policy<'static> = Policy {
        max_depth: 3,
        delegable_scopes: BOTH,
        allow_delegated_mailboxes: false,
    };

    fn user(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        acting: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            acting.then(|| ActorId::new(99).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn root() -> UserPrincipal {
        user(23, Some(7), 4, false, false)
    }

    fn principal(
        owner: &UserPrincipal,
        grant: usize,
        client: &str,
        scopes: &[&str],
        mailboxes: bool,
    ) -> AgentPrincipal {
        AgentPrincipal::new(
            owner.user(),
            format!("00000000-0000-4000-8000-{grant:012}"),
            client.into(),
            "oauth_client".into(),
            scopes.iter().map(|s| (*s).to_owned()).collect(),
            mailboxes,
            owner.domain_id(),
            Default::default(),
            Default::default(),
            owner.generation(),
            AuditMeta::new("", ""),
        )
    }

    fn agent(id: usize, scopes: &[&str]) -> AgentPrincipal {
        principal(&root(), id, &format!("client-{id}"), scopes, false)
    }

    fn hop(agent: &AgentPrincipal) -> Hop<'_> {
        Hop {
            agent,
            issued_at: 100,
            lifetime_secs: 60,
        }
    }

    fn chain<'a>(root: &'a UserPrincipal, hops: &'a [Hop<'a>]) -> Chain<'a> {
        Chain { root, hops }
    }

    fn setup(chain: &Chain<'_>) -> (DelegationChainCapGuard, Binding) {
        let guard = DelegationChainCapGuard::new(chain.binding(7, POLICY).unwrap());
        (guard, chain.binding(7, POLICY).unwrap())
    }

    #[test]
    fn equality_at_every_boundary_and_strict_attenuation_both_work() {
        let first = agent(1, BOTH);
        let second = agent(2, BOTH);
        let third = agent(3, READ);
        let chain = Chain {
            root: &root(),
            hops: &[hop(&first), hop(&second), hop(&third)],
        };
        let (mut guard, live) = setup(&chain);
        assert_eq!(
            guard.authorize(&live, Status::Active, &chain, POLICY, READ, 100),
            Ok(())
        );
        assert_eq!(
            guard.authorize(&live, Status::Active, &chain, POLICY, BOTH, 159),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.authorize(&live, Status::Active, &chain, POLICY, READ, 101),
            Ok(())
        );

        let same = Chain {
            root: &root(),
            hops: &[hop(&first)],
        };
        let (mut guard, live) = setup(&same);
        assert_eq!(
            guard.authorize(
                &live,
                Status::Active,
                &same,
                POLICY,
                &["drive:read", "mail:read"],
                100
            ),
            Ok(())
        );
    }

    #[test]
    fn no_widening_replacement_or_recovery_even_if_the_leaf_is_narrow() {
        let first = agent(1, READ);
        let last = agent(3, READ);
        for middle in [
            agent(2, BOTH),
            agent(2, &["drive:read"]),
            agent(2, &["mail:act"]),
        ] {
            let hops = [hop(&first), hop(&middle), hop(&last)];
            assert!(chain(&root(), &hops).binding(7, POLICY).is_err());
        }
        let wide = agent(2, BOTH);
        assert!(chain(&root(), &[hop(&wide)])
            .binding(
                7,
                Policy {
                    delegable_scopes: READ,
                    ..POLICY
                }
            )
            .is_err());
        let elevated = principal(&root(), 2, "second", READ, true);
        let hops = [hop(&first), hop(&elevated)];
        let allowed = Policy {
            allow_delegated_mailboxes: true,
            ..POLICY
        };
        assert!(chain(&root(), &hops).binding(7, allowed).is_err());
        assert!(chain(&root(), &[hop(&elevated)])
            .binding(7, POLICY)
            .is_err());
        assert!(chain(&root(), &[hop(&elevated)])
            .binding(7, allowed)
            .is_ok());
    }

    #[test]
    fn invalid_scopes_never_advance_the_clock_or_grant_admin_rights() {
        let first = agent(1, BOTH);
        let valid = Chain {
            root: &root(),
            hops: &[hop(&first)],
        };
        let (mut guard, live) = setup(&valid);
        let cases: &[&[&str]] = &[
            &[],
            &[""],
            &["mail:read", "mail:read"],
            &["Mail:read"],
            &["*"],
            &["mail:*"],
            &["users.impersonate"],
            &["audit.export"],
            &["mail:read\u{fe0f}"],
            &["mail:read"; 12],
        ];
        for &bad in cases {
            let policy = Policy {
                delegable_scopes: bad,
                ..POLICY
            };
            assert!(valid.binding(7, policy).is_err());
            assert_eq!(
                guard.authorize(&live, Status::Active, &valid, POLICY, bad, i64::MAX),
                Err(Denial::Forbidden)
            );
        }
        for scopes in [
            &[][..],
            &["mail:read", "security.admin"][..],
            &["mail:*"][..],
        ] {
            assert!(chain(&root(), &[hop(&agent(1, scopes))])
                .binding(7, POLICY)
                .is_err());
        }
        assert_eq!(
            guard.authorize(&live, Status::Active, &valid, POLICY, BOTH, 100),
            Ok(())
        );
    }

    #[test]
    fn depth_is_the_actual_grant_count_and_policy_is_never_clamped() {
        let root = root();
        let agents: Vec<_> = (1..=MAX_DEPTH + 1).map(|id| agent(id, READ)).collect();
        let hops: Vec<_> = agents.iter().map(hop).collect();
        let policy = Policy {
            max_depth: MAX_DEPTH,
            ..POLICY
        };
        assert!(chain(&root, &[]).binding(7, policy).is_err());
        assert!(chain(&root, &hops).binding(7, policy).is_err());
        assert!(chain(&root, &hops[..MAX_DEPTH]).binding(7, policy).is_ok());
        let valid = chain(&root, &hops[..2]);
        let (mut guard, live) = setup(&valid);
        for max_depth in [0, 1, MAX_DEPTH + 1, usize::MAX] {
            let bad = Policy {
                max_depth,
                ..POLICY
            };
            assert_eq!(
                guard.authorize(&live, Status::Active, &valid, bad, READ, i64::MAX),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.authorize(&live, Status::Active, &valid, POLICY, READ, 100),
            Ok(())
        );
    }

    #[test]
    fn reject_cycles_duplicate_grants_and_invalid_client_identifiers() {
        let first = agent(1, READ);
        let second = agent(2, READ);
        for last in [
            agent(1, READ),
            agent(2, READ),
            principal(&root(), 3, "client-1", READ, false),
            principal(&root(), 1, "distinct", READ, false),
        ] {
            let hops = [hop(&first), hop(&second), hop(&last)];
            assert!(chain(&root(), &hops).binding(7, POLICY).is_err());
        }
        for client in [
            "",
            "a b",
            "a\r",
            "a\u{0085}",
            "a\u{202e}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{e0fff}",
            &"a".repeat(513),
        ] {
            let bad = principal(&root(), 1, client, READ, false);
            assert!(chain(&root(), &[hop(&bad)]).binding(7, POLICY).is_err());
        }
    }

    #[test]
    fn personal_grant_at_epoch_and_invalid_grant_metadata() {
        let make = |grant: &str, kind: &str| {
            AgentPrincipal::new(
                root().user(),
                grant.into(),
                "personal_token".into(),
                kind.into(),
                READ.iter().map(|s| (*s).to_owned()).collect(),
                false,
                Some(7),
                Default::default(),
                Default::default(),
                Generation(4),
                AuditMeta::new("", ""),
            )
        };
        let id = "00000000-0000-4000-8000-000000000001";
        let personal = make(id, "personal_token");
        let valid = Chain {
            root: &root(),
            hops: &[Hop {
                issued_at: 0,
                ..hop(&personal)
            }],
        };
        let (mut guard, live) = setup(&valid);
        assert_eq!(
            guard.authorize(&live, Status::Active, &valid, POLICY, READ, 0),
            Ok(())
        );
        for bad in [
            make(id, "unknown"),
            make("", "personal_token"),
            make("00000000-0000-0000-0000-000000000000", "personal_token"),
        ] {
            assert!(chain(&root(), &[hop(&bad)]).binding(7, POLICY).is_err());
        }
    }

    #[test]
    fn every_principal_must_have_the_same_sealed_owner_domain_and_generation() {
        let first = agent(1, READ);
        for other in [
            user(24, Some(7), 4, false, false),
            user(23, None, 4, false, false),
            user(23, Some(8), 4, false, false),
            user(23, Some(7), 0, false, false),
            user(23, Some(7), 5, false, false),
        ] {
            assert!(chain(&other, &[hop(&first)]).binding(7, POLICY).is_err());
            let second = principal(&other, 2, "second", READ, false);
            assert!(chain(&root(), &[hop(&first), hop(&second)])
                .binding(7, POLICY)
                .is_err());
        }
        for other in [
            user(23, Some(7), 4, true, false),
            user(23, Some(7), 4, false, true),
            root().with_agent_grant_id(Some("delegated".into())),
        ] {
            assert!(chain(&other, &[hop(&first)]).binding(7, POLICY).is_err());
        }
    }

    #[test]
    fn binding_requires_positive_ids_nonzero_generation_and_nonzero_digest() {
        for (tenant, owner, generation, digest) in [
            (0, 23, 4, [1; 32]),
            (7, -1, 4, [1; 32]),
            (7, 23, 0, [1; 32]),
            (7, 23, 4, [0; 32]),
        ] {
            assert!(Binding::new(tenant, owner, Generation(generation), digest).is_err());
        }
    }

    #[test]
    fn mismatched_evidence_neither_sets_nor_discloses_the_latch() {
        let binding = || Binding::new(7, 23, Generation(4), [1; 32]).unwrap();
        let mut guard = DelegationChainCapGuard::new(binding());
        let mut changed = [1; 32];
        changed[31] = 2;
        let others = [
            Binding::new(8, 23, Generation(4), [1; 32]).unwrap(),
            Binding::new(7, 24, Generation(4), [1; 32]).unwrap(),
            Binding::new(7, 23, Generation(5), [1; 32]).unwrap(),
            Binding::new(7, 23, Generation(4), changed).unwrap(),
        ];
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::BrokenChain),
                Err(Denial::WrongBinding)
            );
        }
        assert_eq!(guard.observe(&binding(), Status::Active), Ok(()));
        assert_eq!(
            guard.observe(&binding(), Status::Revoked),
            Err(Denial::Revoked)
        );
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Active),
                Err(Denial::WrongBinding)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_all_request_checks_and_is_write_once() {
        let first = agent(1, READ);
        let valid = Chain {
            root: &root(),
            hops: &[hop(&first)],
        };
        let bad_policy = Policy {
            max_depth: 0,
            ..POLICY
        };
        for (status, denial) in [
            (Status::BrokenChain, Denial::BrokenChain),
            (Status::Revoked, Denial::Revoked),
        ] {
            let (mut guard, live) = setup(&valid);
            assert_eq!(
                guard.authorize(&live, status, &chain(&root(), &[]), bad_policy, &[], -1),
                Err(denial)
            );
            for later in [
                Status::Unavailable,
                Status::Active,
                Status::Revoked,
                Status::BrokenChain,
            ] {
                assert_eq!(guard.observe(&live, later), Err(denial));
                assert_eq!(
                    guard.authorize(&live, later, &valid, POLICY, READ, -1),
                    Err(denial)
                );
            }
            assert_eq!(
                guard.authorize(&live, Status::Active, &valid, POLICY, READ, 100),
                Err(denial)
            );
        }
    }

    #[test]
    fn valid_but_different_chain_cannot_be_substituted_or_poison_time() {
        let root = root();
        let first = agent(1, BOTH);
        let second = agent(2, BOTH);
        let narrowed = agent(2, READ);
        let valid = Chain {
            root: &root,
            hops: &[hop(&first), hop(&second)],
        };
        let (mut guard, live) = setup(&valid);
        let shorter = Hop {
            lifetime_secs: 59,
            ..hop(&second)
        };
        for hops in [
            &[hop(&first)][..],
            &[hop(&second), hop(&first)],
            &[hop(&first), hop(&narrowed)],
            &[hop(&first), shorter],
        ] {
            let other = chain(&root, hops);
            assert_eq!(
                guard.authorize(&live, Status::Active, &other, POLICY, READ, i64::MAX),
                Err(Denial::WrongBinding)
            );
        }
        assert_eq!(
            guard.authorize(&live, Status::Unavailable, &valid, POLICY, READ, i64::MAX),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.authorize(&live, Status::Active, &valid, POLICY, READ, 100),
            Ok(())
        );
    }

    #[test]
    fn validity_intervals_must_be_checked_and_nested() {
        let first = agent(1, READ);
        let second = agent(2, READ);
        for (issued_at, lifetime_secs) in [(-1, 1), (100, 0), (100, -1), (1, i64::MAX)] {
            let bad = Hop {
                agent: &first,
                issued_at,
                lifetime_secs,
            };
            assert!(chain(&root(), &[bad]).binding(7, POLICY).is_err());
        }
        for (issued_at, lifetime_secs) in [(99, 1), (101, 60), (100, i64::MAX)] {
            let bad = Hop {
                agent: &second,
                issued_at,
                lifetime_secs,
            };
            assert!(chain(&root(), &[hop(&first), bad])
                .binding(7, POLICY)
                .is_err());
        }
    }

    #[test]
    fn exclusive_expiry_and_clock_rollback_cannot_revive_authority() {
        let first = agent(1, READ);
        let second = agent(2, READ);
        let child = Hop {
            agent: &second,
            issued_at: 110,
            lifetime_secs: 10,
        };
        let valid = Chain {
            root: &root(),
            hops: &[hop(&first), child],
        };
        let (mut guard, live) = setup(&valid);
        let mut check = |now| guard.authorize(&live, Status::Active, &valid, POLICY, READ, now);
        assert_eq!(check(-1), Err(Denial::Forbidden));
        assert_eq!(check(109), Err(Denial::Forbidden));
        assert_eq!(check(110), Ok(()));
        assert_eq!(check(119), Ok(()));
        assert_eq!(check(118), Err(Denial::Forbidden));
        assert_eq!(check(120), Err(Denial::Expired));
        assert_eq!(check(119), Err(Denial::Expired));
        assert_eq!(check(-1), Err(Denial::Expired));
    }
}
