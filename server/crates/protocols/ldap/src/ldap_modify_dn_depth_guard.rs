//! RFC 4511 ModifyDN preflight for one authenticated bind. The GAL remains
//! read-only. Serialize observations with admission and discard on rebind.
//! The writer must recheck the same names, grants, ancestry and occupancy,
//! consume approvals once and audit atomically with any eventual move.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::{validate_dn, DnError, MAX_DN_BYTES, MAX_RDNS};
pub use crate::ldap_bind_dn_syntax_guard::{Binding, State};
pub use crate::moddn_scope_acl_guard::{DirectoryState, Names, MAX_RDN_BYTES};
use crate::modify_dn_scope_guard::check_read_base;
use ldap3_proto::proto::LdapModifyDNRequest;
use setjoin_authz::address::equal_fold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use std::collections::BTreeSet;
use Denial::*;

/// Inclusive wire limits including the configured DC suffix. Any change of
/// parent (including a move up to the base) requires explicit cross-OU policy.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_dn_bytes: usize,
    pub max_rdn_depth: usize,
    pub allow_cross_ou: bool,
}

impl Policy {
    pub const RENAME_ONLY: Self = Self {
        max_dn_bytes: MAX_DN_BYTES,
        max_rdn_depth: MAX_RDNS,
        allow_cross_ou: false,
    };

    fn validate(self, ceiling: Self, base: &str) -> Result<(), Denial> {
        if self.max_dn_bytes > ceiling.max_dn_bytes
            || self.max_rdn_depth > ceiling.max_rdn_depth
            || (self.allow_cross_ou && !ceiling.allow_cross_ou)
            || base.split(',').count() >= self.max_rdn_depth
            || base
                .len()
                .checked_add("cn=x,".len())
                .is_none_or(|n| n > self.max_dn_bytes)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Fresh server-minted principals from the same direct session.
#[derive(Clone, Copy)]
pub struct Authority<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Affirmative server-verified decision for this exact operation, including
/// deleteOldRDN. Each signer uses their own live session and generation.
pub struct Approval<'a> {
    pub signer: Authority<'a>,
    pub decision: Decision<'a>,
}

#[derive(Clone, Copy)]
pub struct Decision<'a> {
    /// Identity and generation recorded when the signer approved this move.
    pub signer_id: i64,
    pub signer_generation: u64,
    pub binding: Binding,
    pub requester_id: i64,
    pub request: &'a LdapModifyDNRequest,
    pub approved_at: i64,
    pub expires_at: i64,
}

/// Resolve the exact supplied names without aliases in one tenant snapshot.
/// Apply directory matching rules, including Unicode normalization. Return
/// None on missing objects or incomplete evidence.
pub struct Snapshot {
    pub directory: DirectoryState,
    /// Include protected descendants, both paths and the proposed RDN.
    pub protected: bool,
    pub same_parent: bool,
}

/// Internal categories only. Keep the wire refusal uniform with empty matched DN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Aborted,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    InvalidDn,
    LimitExceeded,
    OutOfScope,
    Cycle,
    CrossOu,
    QuorumRequired,
    Unavailable,
    Immutable,
    Occupied,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// Include shared reads. The parity test catches drift across crate boundaries.
const WRITE: &str = "identity.write";
const APPROVE: &str = "approvals.manage";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    APPROVE,
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
struct Actor {
    id: i64,
    generation: u64,
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user().get(),
            generation: user.generation().0,
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if self.id <= 0 || self.generation == 0 || self.domain != Some(tenant) || !self.direct {
            return Err(Forbidden);
        }
        Ok(())
    }
}

struct Access<'a> {
    admin: (i64, u64),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn verify(
        &self,
        actor: Actor,
        tenant: i64,
        permission: &str,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        actor.require_direct_user(tenant)?;
        let expected = "security";
        if self.admin != (actor.id, actor.generation)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self
                .permissions
                .iter()
                .any(|key| !SECURITY_PERMISSIONS.contains(&key.as_str()))
        {
            return Err(Forbidden);
        }
        // An unrelated unconfined assignment cannot lift an OU-only grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

impl Authority<'_> {
    fn verify(self, actor: Actor, tenant: i64, permission: &str) -> Result<(), Denial> {
        let admin = self.admin;
        Access {
            admin: (admin.actor().get(), admin.generation().0),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .verify(actor, tenant, permission, |keys| admin.global_any(keys))
    }
}

pub struct LdapModifyDnDepthGuard<'a> {
    binding: Binding,
    requester_id: i64,
    base_dn: &'a str,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> LdapModifyDnDepthGuard<'a> {
    /// Pin the routed tenant's DC naming context independently of the request.
    pub fn new(
        binding: Binding,
        user: &UserPrincipal,
        base_dn: &'a str,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, user.into(), base_dn, ceiling)
    }

    fn bind(
        binding: Binding,
        actor: Actor,
        base_dn: &'a str,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == 0 {
            return Err(InvalidBinding);
        }
        actor.require_direct_user(binding.tenant_id)?;
        if actor.generation != binding.generation {
            return Err(Forbidden);
        }
        check_read_base(base_dn, base_dn).map_err(|_| InvalidPolicy)?;
        ceiling.validate(
            Policy {
                allow_cross_ou: true,
                ..Policy::RENAME_ONLY
            },
            base_dn,
        )?;
        Ok(Self {
            binding,
            requester_id: actor.id,
            base_dn,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Observe even without a clock, policy or principals. Only this exact
    /// binding can set or read its first terminal cause.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Revoked,
            State::Aborted => Aborted,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Only successful admissions advance the clock. A quorum cannot override
    /// the naming context, move policy, immutable objects or subtree budgets.
    pub fn admit(
        &mut self,
        live: Live,
        requester: Option<Authority<'_>>,
        request: &LdapModifyDNRequest,
        approvals: Option<[Approval<'_>; 2]>,
        now: i64,
        lookup: impl FnOnce(Names<'_>) -> Option<Snapshot>,
    ) -> Result<(), Denial> {
        self.admit_with(
            live,
            request,
            now,
            |guard| {
                let requester = requester.ok_or(Forbidden)?;
                let actor = Actor::from(requester.user);
                if actor.id != guard.requester_id || actor.generation != guard.binding.generation {
                    return Err(Forbidden);
                }
                requester.verify(actor, guard.binding.tenant_id, WRITE)?;
                let Some([first, second]) = approvals else {
                    return Ok(false);
                };
                let a = Actor::from(first.signer.user);
                let b = Actor::from(second.signer.user);
                guard.require_quorum(request, now, [(a, first.decision), (b, second.decision)])?;
                for (signer, identity) in [(first.signer, a), (second.signer, b)] {
                    signer.verify(identity, guard.binding.tenant_id, APPROVE)?;
                }
                Ok(true)
            },
            lookup,
        )
    }

    fn require_quorum(
        &self,
        request: &LdapModifyDNRequest,
        now: i64,
        decisions: [(Actor, Decision<'_>); 2],
    ) -> Result<(), Denial> {
        let [(a, _), (b, _)] = decisions;
        if a.id == b.id
            || decisions.iter().any(|(signer, d)| {
                signer.id == self.requester_id
                    || d.signer_id != signer.id
                    || d.signer_generation != signer.generation
                    || d.binding != self.binding
                    || d.requester_id != self.requester_id
                    || d.request != request
                    || d.approved_at < 0
                    || d.approved_at > now
                    || d.expires_at <= now
                    || d.expires_at == i64::MAX
            })
        {
            return Err(QuorumRequired);
        }
        Ok(())
    }

    fn admit_with(
        &mut self,
        live: Live,
        request: &LdapModifyDNRequest,
        now: i64,
        authorize: impl FnOnce(&Self) -> Result<bool, Denial>,
        lookup: impl FnOnce(Names<'_>) -> Option<Snapshot>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(InvalidClock);
        }
        let policy = live.policy;
        policy.validate(self.ceiling, self.base_dn)?;
        if request.dn.len() > policy.max_dn_bytes
            || request.newrdn.len() > MAX_RDN_BYTES
            || request
                .new_superior
                .as_ref()
                .is_some_and(|dn| dn.len() > policy.max_dn_bytes)
        {
            return Err(LimitExceeded);
        }
        let quorum = authorize(self)?;
        self.check_move(policy, request, quorum, lookup)?;
        self.last_now = now;
        Ok(())
    }

    fn check_move(
        &self,
        policy: Policy,
        request: &LdapModifyDNRequest,
        quorum: bool,
        lookup: impl FnOnce(Names<'_>) -> Option<Snapshot>,
    ) -> Result<(), Denial> {
        let source = Path::parse(&request.dn, self.base_dn, policy)?;
        let old_parent = source.parent.ok_or(OutOfScope)?;
        let parent = request.new_superior.as_deref().unwrap_or(old_parent);
        let len = request
            .newrdn
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(parent.len()))
            .filter(|&n| n <= policy.max_dn_bytes)
            .ok_or(LimitExceeded)?;
        let mut destination = String::new();
        destination
            .try_reserve_exact(len)
            .map_err(|_| LimitExceeded)?;
        destination.push_str(&request.newrdn);
        destination.push(',');
        destination.push_str(parent);

        // Validate the entire composed DN (including the shared escape budget).
        // The first real separator must be exactly the comma we inserted.
        let target = Path::parse(&destination, self.base_dn, policy)?;
        if target.parent != Some(parent) {
            return Err(InvalidDn);
        }
        let (_, from) = source.rdns.split_first().ok_or(OutOfScope)?;
        let (_, to) = target.rdns.split_first().ok_or(InvalidDn)?;
        if to.ends_with(&source.rdns) {
            return Err(Cycle);
        }
        if source.rdns == target.rdns {
            return Err(Occupied);
        }
        if from != to && !policy.allow_cross_ou {
            return Err(CrossOu);
        }
        if !quorum && source.rdns.iter().chain(&target.rdns).any(Rdn::protected) {
            return Err(QuorumRequired);
        }

        let tenant_id = self.binding.tenant_id;
        let snapshot = lookup(Names {
            tenant_id,
            source: &request.dn,
            parent,
            destination: &destination,
        })
        .ok_or(Unavailable)?;
        let state = snapshot.directory;
        if state.source_tenant_id != tenant_id || state.parent_tenant_id != tenant_id {
            return Err(OutOfScope);
        }
        if state.immutable_system {
            return Err(Immutable);
        }
        if state.parent_in_source_subtree {
            return Err(Cycle);
        }
        if !snapshot.same_parent && !policy.allow_cross_ou {
            return Err(CrossOu);
        }
        if snapshot.protected && !quorum {
            return Err(QuorumRequired);
        }
        if state.destination_exists {
            return Err(Occupied);
        }
        if target
            .depth
            .checked_add(state.descendant_rdns)
            .is_none_or(|n| n > policy.max_rdn_depth)
            || len
                .checked_add(state.descendant_bytes)
                .is_none_or(|n| n > policy.max_dn_bytes)
        {
            return Err(LimitExceeded);
        }
        // Even the shortest allowed descendant RDN costs "cn=x," on the wire.
        if (state.descendant_rdns == 0 && state.descendant_bytes != 0)
            || state
                .descendant_rdns
                .checked_mul("cn=x,".len())
                .is_none_or(|n| n > state.descendant_bytes)
            || (request.new_superior.is_none() && !snapshot.same_parent)
        {
            return Err(Unavailable);
        }
        Ok(())
    }
}

// Single-valued GAL write profile. Only CN, UID and OU can occur before
// the exact configured DC tail. Refuse numeric aliases and child domains.
struct Path<'a> {
    parent: Option<&'a str>,
    rdns: Vec<Rdn<'a>>,
    depth: usize,
}

impl<'a> Path<'a> {
    fn parse(mut dn: &'a str, base: &str, policy: Policy) -> Result<Self, Denial> {
        validate_dn(dn).map_err(|err| match err {
            DnError::TooLong
            | DnError::TooDeep
            | DnError::TooManyEscapes
            | DnError::TooManyAvas
            | DnError::AllocationFailed => LimitExceeded,
            _ => InvalidDn,
        })?;
        let mut depth = base.split(',').count();
        let mut rdns = Vec::new();
        rdns.try_reserve_exact(policy.max_rdn_depth)
            .map_err(|_| LimitExceeded)?;
        let mut parent = None;
        while !dn.eq_ignore_ascii_case(base) {
            depth = depth
                .checked_add(1)
                .filter(|&n| n <= policy.max_rdn_depth)
                .ok_or(LimitExceeded)?;
            let (rdn, rest) = Rdn::read(dn)?;
            rdns.push(rdn);
            parent.get_or_insert(rest);
            dn = rest;
        }
        Ok(Self {
            parent,
            rdns,
            depth,
        })
    }
}

struct Rdn<'a> {
    attr: &'a str,
    value: String,
}

// The shared parser checked the grammar and individual UTF-8 assertions.
// Decode once for comparisons. Never interpret escaped data as a boundary.
impl<'a> Rdn<'a> {
    fn read(dn: &'a str) -> Result<(Self, &'a str), Denial> {
        let (attr, rest) = dn.split_once('=').ok_or(InvalidDn)?;
        if !["cn", "ou", "uid"]
            .iter()
            .any(|key| attr.eq_ignore_ascii_case(key))
        {
            return Err(OutOfScope);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(MAX_RDN_BYTES)
            .map_err(|_| LimitExceeded)?;
        let mut input = rest.chars();
        loop {
            let ch = input.next().ok_or(OutOfScope)?;
            if ch == ',' {
                break;
            }
            if ch == '+' {
                return Err(InvalidDn);
            }
            let mut buf = [0; 4];
            let octet;
            let chunk = if ch == '\\' {
                let first = input.next().ok_or(InvalidDn)?;
                let code = if let Some(high) = first.to_digit(16) {
                    let low = input.next().and_then(|c| c.to_digit(16)).ok_or(InvalidDn)?;
                    (high << 4) | low
                } else {
                    u32::from(first)
                };
                octet = u8::try_from(code).map_err(|_| InvalidDn)?;
                std::slice::from_ref(&octet)
            } else {
                ch.encode_utf8(&mut buf).as_bytes()
            };
            if dn
                .len()
                .checked_sub(input.as_str().len())
                .is_none_or(|n| n > MAX_RDN_BYTES)
            {
                return Err(LimitExceeded);
            }
            bytes.extend_from_slice(chunk);
        }
        let value = String::from_utf8(bytes).map_err(|_| InvalidDn)?;
        if value.chars().any(forbidden) {
            return Err(InvalidDn);
        }
        Ok((Self { attr, value }, input.as_str()))
    }

    fn matches_value(&self, value: &str) -> bool {
        let mut words = value.split_ascii_whitespace();
        self.value
            .split_ascii_whitespace()
            .all(|word| words.next().is_some_and(|rhs| equal_fold(word, rhs)))
            && words.next().is_none()
    }

    fn protected(&self) -> bool {
        [
            "admin",
            "admins",
            "administrator",
            "administrators",
            "system",
            "root",
            "domain admins",
            "enterprise admins",
            "schema admins",
            "domain controllers",
            "builtin",
            "configuration",
            "schema",
        ]
        .iter()
        .any(|name| self.matches_value(name))
    }
}

impl PartialEq for Rdn<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.attr.eq_ignore_ascii_case(other.attr) && self.matches_value(&other.value)
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "dc=example,dc=test";
    const TEAM: &str = "ou=Team,dc=example,dc=test";
    const LEAF: &str = r"cn=a\,b,ou=Team,dc=example,dc=test";
    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 41,
        generation: 3,
    };
    const OWNER: Actor = Actor {
        id: 11,
        generation: 3,
        domain: Some(7),
        direct: true,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Policy {
            allow_cross_ou: true,
            ..Policy::RENAME_ONLY
        },
    };
    const CLEAR: Snapshot = Snapshot {
        directory: DirectoryState {
            source_tenant_id: 7,
            parent_tenant_id: 7,
            immutable_system: false,
            parent_in_source_subtree: false,
            destination_exists: false,
            descendant_rdns: 0,
            descendant_bytes: 0,
        },
        same_parent: true,
        protected: false,
    };

    fn guard() -> LdapModifyDnDepthGuard<'static> {
        LdapModifyDnDepthGuard::bind(BINDING, OWNER, BASE, LIVE.policy).unwrap()
    }

    fn rename(dn: &str, rdn: &str, parent: Option<&str>) -> LdapModifyDNRequest {
        LdapModifyDNRequest {
            dn: dn.into(),
            newrdn: rdn.into(),
            deleteoldrdn: true,
            new_superior: parent.map(str::to_owned),
        }
    }

    fn no_lookup(_: Names<'_>) -> Option<Snapshot> {
        panic!("unexpected lookup")
    }

    fn preflight(request: &LdapModifyDNRequest) -> Result<(), Denial> {
        guard().admit_with(LIVE, request, 0, |_| Ok(false), no_lookup)
    }

    #[test]
    fn rejects_invalid_bindings_direct_users_and_bases() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert!(matches!(
                LdapModifyDnDepthGuard::bind(bad, OWNER, BASE, LIVE.policy),
                Err(InvalidBinding)
            ));
        }
        for bad in [
            Actor {
                generation: 0,
                ..OWNER
            },
            Actor {
                generation: 4,
                ..OWNER
            },
            Actor { id: 0, ..OWNER },
            Actor {
                domain: None,
                ..OWNER
            },
            Actor {
                domain: Some(8),
                ..OWNER
            },
            Actor {
                direct: false,
                ..OWNER
            },
        ] {
            assert!(matches!(
                LdapModifyDnDepthGuard::bind(BINDING, bad, BASE, LIVE.policy),
                Err(Forbidden)
            ));
        }
        for base in [
            "",
            TEAM,
            "dc=*",
            "dc=-bad",
            "dc=x.y",
            "dc=a+dc=b",
            "dc=a\u{3164}",
        ] {
            assert!(matches!(
                LdapModifyDnDepthGuard::bind(BINDING, OWNER, base, LIVE.policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_auth_policy_and_clock() {
        let request = rename("", "", None);
        for (state, denial) in [(State::Revoked, Revoked), (State::Aborted, Aborted)] {
            for foreign in [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    conn_id: 42,
                    ..BINDING
                },
                Binding {
                    generation: 0,
                    ..BINDING
                },
                Binding {
                    generation: 4,
                    ..BINDING
                },
            ] {
                let mut g = guard();
                assert_eq!(g.observe(foreign, state), Err(BindingMismatch));
                assert_eq!(g.observe(BINDING, State::Active), Ok(()));
                let mut live = Live { state, ..LIVE };
                live.policy.max_dn_bytes = 0;
                assert_eq!(
                    g.admit(live, None, &request, None, -1, no_lookup),
                    Err(denial)
                );
                assert_eq!(g.observe(foreign, State::Active), Err(BindingMismatch));
                assert_eq!(g.observe(BINDING, State::Aborted), Err(denial));
                assert_eq!(
                    g.admit(LIVE, None, &request, None, i64::MAX, no_lookup),
                    Err(denial)
                );
            }
            let mut g = guard();
            assert_eq!(g.observe(BINDING, state), Err(denial));
            assert_eq!(g.observe(BINDING, State::Active), Err(denial));
        }
    }

    #[test]
    fn clock_and_policy_boundaries_never_poison_admission() {
        let policy = Policy {
            max_rdn_depth: 4,
            max_dn_bytes: 60,
            allow_cross_ou: false,
        };
        let live = Live { policy, ..LIVE };
        let mut g = LdapModifyDnDepthGuard::bind(BINDING, OWNER, BASE, policy).unwrap();
        let req = rename(LEAF, "cn=b", None);
        assert_eq!(
            g.admit(live, None, &req, None, 100, no_lookup),
            Err(Forbidden)
        );
        assert_eq!(
            g.admit_with(live, &req, 1, |_| Ok(false), |_| Some(CLEAR)),
            Ok(())
        );
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                g.admit_with(live, &req, now, |_| panic!(), no_lookup),
                Err(InvalidClock)
            );
        }
        for bad in [
            Policy {
                max_dn_bytes: 0,
                ..policy
            },
            Policy {
                max_dn_bytes: 61,
                ..policy
            },
            Policy {
                max_rdn_depth: 2,
                ..policy
            },
            Policy {
                max_rdn_depth: 5,
                ..policy
            },
            Policy {
                max_rdn_depth: usize::MAX,
                ..policy
            },
            Policy {
                allow_cross_ou: true,
                ..policy
            },
        ] {
            let invalid = Live {
                policy: bad,
                ..LIVE
            };
            assert_eq!(
                g.admit_with(invalid, &req, i64::MAX - 1, |_| panic!(), no_lookup),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.admit_with(live, &req, 1, |_| Ok(false), |_| Some(CLEAR)),
            Ok(())
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_exact_grants_under_enforced_security_class_and_matching_scope() {
        let security = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let permissions = BTreeSet::from([WRITE.into(), "users.read".into()]);
        let access = Access {
            admin: (11, 3),
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &permissions,
        };
        for bad in [
            Access {
                admin: (12, 3),
                ..access
            },
            Access {
                admin: (11, 0),
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                roles: 257,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&BTreeSet::new()),
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["system".into()])),
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
        ] {
            assert_eq!(bad.verify(OWNER, 7, WRITE, |_| panic!()), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "identity.write.extra",
            "users.create",
            "identity.*",
        ] {
            let grants = BTreeSet::from([WRITE.into(), key.into()]);
            let bad = Access {
                permissions: &grants,
                ..access
            };
            assert_eq!(bad.verify(OWNER, 7, WRITE, |_| true), Err(Forbidden));
        }
        assert_eq!(access.verify(OWNER, 7, WRITE, |_| false), Ok(()));
        assert_eq!(access.verify(OWNER, 7, APPROVE, |_| true), Err(Forbidden));
        for multi in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(multi.verify(OWNER, 7, WRITE, |_| false), Err(Forbidden));
            assert_eq!(
                multi.verify(OWNER, 7, WRITE, |keys| keys == [WRITE]),
                Ok(())
            );
        }
    }

    #[test]
    fn quorum_is_fresh_independent_and_bound_to_every_request_field() {
        let g = guard();
        let req = rename(TEAM, "ou=System", Some(BASE));
        let first = Actor { id: 12, ..OWNER };
        let second = Actor {
            id: 13,
            generation: 5,
            ..OWNER
        };
        let yes = Decision {
            signer_id: second.id,
            signer_generation: second.generation,
            binding: BINDING,
            requester_id: OWNER.id,
            request: &req,
            approved_at: 1,
            expires_at: 5,
        };
        let initial = (
            first,
            Decision {
                signer_id: first.id,
                signer_generation: first.generation,
                ..yes
            },
        );
        let check = |actor, other| g.require_quorum(&req, 1, [initial, (actor, other)]);
        assert_eq!(check(second, yes), Ok(()));
        for signer in [OWNER, first] {
            let decision = Decision {
                signer_id: signer.id,
                signer_generation: signer.generation,
                ..yes
            };
            assert_eq!(check(signer, decision), Err(QuorumRequired));
        }
        for bad in [
            Decision {
                signer_id: first.id,
                ..yes
            },
            Decision {
                signer_generation: 4,
                ..yes
            },
            Decision {
                binding: Binding {
                    conn_id: 8,
                    ..BINDING
                },
                ..yes
            },
            Decision {
                requester_id: 9,
                ..yes
            },
            Decision {
                approved_at: -1,
                ..yes
            },
            Decision {
                approved_at: 2,
                ..yes
            },
            Decision {
                expires_at: 1,
                ..yes
            },
            Decision {
                expires_at: i64::MAX,
                ..yes
            },
        ] {
            assert_eq!(check(second, bad), Err(QuorumRequired));
        }
        for different in [
            rename(LEAF, "ou=System", Some(BASE)),
            rename(TEAM, "ou=New", Some(BASE)),
            rename(TEAM, "ou=System", None),
            LdapModifyDNRequest {
                deleteoldrdn: false,
                ..req.clone()
            },
        ] {
            assert_eq!(
                g.require_quorum(
                    &req,
                    1,
                    [
                        initial,
                        (
                            second,
                            Decision {
                                request: &different,
                                ..yes
                            }
                        )
                    ]
                ),
                Err(QuorumRequired)
            );
        }
    }

    #[test]
    fn escaped_separators_do_not_change_parent_or_protection() {
        let req = rename(LEAF, r"cn=J\c3\b6rg\+a\,ou=admin", None);
        assert_eq!(
            guard().admit_with(
                LIVE,
                &req,
                0,
                |_| Ok(false),
                |names| {
                    assert_eq!(names.tenant_id, 7);
                    assert_eq!(names.source, LEAF);
                    assert_eq!(names.parent, TEAM);
                    assert_eq!(names.destination, format!("{},{TEAM}", req.newrdn));
                    Some(CLEAR)
                }
            ),
            Ok(())
        );
        for new in [
            r"cn=a\\",
            r"uid=\#a\=b",
            "cn=研发",
            r"ou=\5c41dmin",
            "ou=AdminTools",
        ] {
            let req = rename(LEAF, new, Some(r"OU=\54EAM,DC=EXAMPLE,dc=test"));
            assert_eq!(
                guard().admit_with(
                    Live {
                        policy: Policy::RENAME_ONLY,
                        ..LIVE
                    },
                    &req,
                    0,
                    |_| Ok(false),
                    |_| Some(CLEAR)
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn malformed_names_fail_before_directory_access() {
        for bad in [
            "",
            "cn",
            "=x",
            "cn=",
            "cn= x",
            "cn=x ",
            "cn=#040161",
            "cn=x+uid=y",
            "cn=a;b",
            "cn=a<b",
            r"cn=x\",
            r"cn=\0",
            r"cn=\zz",
            r"cn=\ff",
            r"cn=\c0\80",
            "ou=x,",
            "cn;binary=x",
            "2.5.4.11=System",
        ] {
            let dn = format!("{bad},{BASE}");
            for req in [
                rename(&dn, "cn=y", None),
                rename(LEAF, bad, None),
                rename(LEAF, "cn=y", Some(&dn)),
            ] {
                assert!(preflight(&req).is_err());
            }
        }
        assert_eq!(
            preflight(&rename(LEAF, "cn=x,ou=Other", None)),
            Err(InvalidDn)
        );
        assert_eq!(preflight(&rename(LEAF, "cn=y", Some(""))), Err(InvalidDn));
    }

    #[test]
    fn controls_and_invisibles_are_forbidden_raw_and_hex_escaped_everywhere() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{ad}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2067}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let hex: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02x}"))
                .collect();
            for text in [c.to_string(), hex] {
                let rdn = format!("ou=te{text}am");
                let dn = format!("{rdn},{BASE}");
                for req in [
                    rename(&dn, "ou=New", None),
                    rename(LEAF, &rdn, None),
                    rename(LEAF, "cn=y", Some(&dn)),
                ] {
                    assert_eq!(preflight(&req), Err(InvalidDn));
                }
            }
        }
    }

    #[test]
    fn whole_dc_suffix_and_both_tenants_are_required_even_with_quorum() {
        for foreign in [
            "ou=x,dc=other,dc=test",
            "dc=test",
            "dc=sub,dc=example,dc=test",
            "ou=x,dc=example,dc=test,dc=more",
            r"ou=x\,dc=example,dc=test",
            r"ou=x\2cdc=example,dc=test",
            "0.9.2342.19200300.100.1.25=sub,dc=example,dc=test",
        ] {
            for req in [
                rename(foreign, "cn=z", Some(BASE)),
                rename(LEAF, "cn=z", Some(foreign)),
            ] {
                assert_eq!(
                    guard().admit_with(LIVE, &req, 0, |_| Ok(true), no_lookup),
                    Err(OutOfScope)
                );
            }
        }
        assert_eq!(
            preflight(&rename(BASE, "ou=z", Some(BASE))),
            Err(OutOfScope)
        );
        assert_eq!(preflight(&rename(LEAF, "dc=z", None)), Err(OutOfScope));
        let req = rename(LEAF, "cn=z", None);
        for directory in [
            DirectoryState {
                source_tenant_id: 8,
                ..CLEAR.directory
            },
            DirectoryState {
                parent_tenant_id: 8,
                ..CLEAR.directory
            },
        ] {
            assert_eq!(
                guard().admit_with(
                    LIVE,
                    &req,
                    0,
                    |_| Ok(true),
                    |_| Some(Snapshot { directory, ..CLEAR })
                ),
                Err(OutOfScope)
            );
        }
    }

    #[test]
    fn cycles_and_equivalent_names_use_components_not_raw_suffixes() {
        for parent in [
            TEAM,
            "ou=sub,OU=TEAM,dc=Example,dc=test",
            r"ou=x,ou=\20\54eam\ ,dc=example,dc=test",
        ] {
            let req = rename(TEAM, "ou=New", Some(parent));
            assert_eq!(
                guard().admit_with(LIVE, &req, 0, |_| Ok(true), no_lookup),
                Err(Cycle)
            );
        }
        assert_eq!(preflight(&rename(LEAF, r"CN=A\2CB", None)), Err(Occupied));
        let req = rename(TEAM, "ou=New", Some(r"ou=x\,ou=Team,dc=example,dc=test"));
        let moved = Snapshot {
            same_parent: false,
            ..CLEAR
        };
        assert_eq!(
            guard().admit_with(LIVE, &req, 0, |_| Ok(false), |_| Some(moved)),
            Ok(())
        );
        let restricted = Live {
            policy: Policy::RENAME_ONLY,
            ..LIVE
        };
        assert_eq!(
            guard().admit_with(restricted, &req, 0, |_| Ok(true), no_lookup),
            Err(CrossOu)
        );
        let req = rename(LEAF, "cn=y", None);
        assert_eq!(
            guard().admit_with(
                restricted,
                &req,
                0,
                |_| Ok(true),
                |_| Some(Snapshot {
                    same_parent: false,
                    ..CLEAR
                })
            ),
            Err(CrossOu)
        );
    }

    #[test]
    fn protected_paths_and_descendants_need_quorum() {
        for mut req in [
            rename(r"OU=\41dmins,dc=example,dc=test", "ou=New", None),
            rename("cn=a,ou=System,dc=example,dc=test", "cn=b", Some(TEAM)),
            rename(LEAF, r"ou=\20Admini\73trators\20", None),
            rename(LEAF, "uid=Root", None),
            rename(LEAF, r"cn=\41dmin", None),
            rename(LEAF, "cn=b", Some(r"ou=Domain  Admins,dc=example,dc=test")),
            rename(
                LEAF,
                "cn=b",
                Some(r"ou=child,ou=\53Ystem,dc=example,dc=test"),
            ),
        ] {
            for delete in [false, true] {
                req.deleteoldrdn = delete;
                assert_eq!(preflight(&req), Err(QuorumRequired));
                assert_eq!(
                    guard().admit_with(LIVE, &req, 0, |_| Ok(true), |_| Some(CLEAR)),
                    Ok(())
                );
            }
        }
        let req = rename(TEAM, "ou=New", None);
        assert_eq!(
            guard().admit_with(
                LIVE,
                &req,
                0,
                |_| Ok(false),
                |_| Some(Snapshot {
                    protected: true,
                    ..CLEAR
                })
            ),
            Err(QuorumRequired)
        );
    }

    #[test]
    fn missing_or_adverse_directory_evidence_cannot_be_overridden() {
        let req = rename(TEAM, "ou=Admin", None);
        let mut g = guard();
        assert_eq!(
            g.admit_with(LIVE, &req, 1, |_| Ok(true), |_| None),
            Err(Unavailable)
        );
        for (directory, error) in [
            (
                DirectoryState {
                    immutable_system: true,
                    ..CLEAR.directory
                },
                Immutable,
            ),
            (
                DirectoryState {
                    parent_in_source_subtree: true,
                    ..CLEAR.directory
                },
                Cycle,
            ),
            (
                DirectoryState {
                    destination_exists: true,
                    ..CLEAR.directory
                },
                Occupied,
            ),
            (
                DirectoryState {
                    descendant_rdns: usize::MAX,
                    ..CLEAR.directory
                },
                LimitExceeded,
            ),
            (
                DirectoryState {
                    descendant_bytes: usize::MAX,
                    ..CLEAR.directory
                },
                LimitExceeded,
            ),
            (
                DirectoryState {
                    descendant_rdns: 1,
                    ..CLEAR.directory
                },
                Unavailable,
            ),
        ] {
            assert_eq!(
                g.admit_with(
                    LIVE,
                    &req,
                    1,
                    |_| Ok(true),
                    |_| Some(Snapshot { directory, ..CLEAR })
                ),
                Err(error)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn inclusive_wire_depth_and_width_cover_the_entire_destination_subtree() {
        let req = rename(TEAM, "ou=New", Some("ou=Parent,dc=example,dc=test"));
        let bytes = "cn=x,ou=New,ou=Parent,dc=example,dc=test".len();
        let check = |max_rdn_depth, max_dn_bytes| {
            let policy = Policy {
                max_rdn_depth,
                max_dn_bytes,
                ..LIVE.policy
            };
            let directory = DirectoryState {
                descendant_rdns: 1,
                descendant_bytes: 5,
                ..CLEAR.directory
            };
            guard().admit_with(
                Live { policy, ..LIVE },
                &req,
                0,
                |_| Ok(false),
                |_| {
                    Some(Snapshot {
                        directory,
                        same_parent: false,
                        ..CLEAR
                    })
                },
            )
        };
        assert_eq!(check(5, bytes), Ok(()));
        assert_eq!(check(4, bytes), Err(LimitExceeded));
        assert_eq!(check(5, bytes - 1), Err(LimitExceeded));
        let full = format!("cn={}", "x".repeat(MAX_RDN_BYTES - 3));
        assert_eq!(
            guard().admit_with(
                LIVE,
                &rename(LEAF, &full, None),
                0,
                |_| Ok(false),
                |_| Some(CLEAR)
            ),
            Ok(())
        );
        let large = format!("{full}x");
        let dn = format!("{large},{BASE}");
        for req in [
            rename(LEAF, &large, None),
            rename(&dn, "cn=y", None),
            rename(LEAF, "cn=y", Some(&dn)),
        ] {
            assert_eq!(preflight(&req), Err(LimitExceeded));
        }
        let wide = format!("{}{BASE}", format!("{full},").repeat(15));
        let deep = format!("{}{BASE}", "ou=x,".repeat(MAX_RDNS - 2));
        assert_eq!(
            preflight(&rename(LEAF, &full, Some(&wide))),
            Err(LimitExceeded)
        );
        assert_eq!(
            preflight(&rename(LEAF, "cn=x", Some(&deep))),
            Err(LimitExceeded)
        );
    }

    #[test]
    fn refusals_expose_only_categories() {
        let req = rename("cn=private,dc=other,dc=test", "cn=sensitive", None);
        assert_eq!(format!("{:?}", preflight(&req)), "Err(OutOfScope)");
        assert_eq!(
            format!("{:?}", guard().observe(BINDING, State::Revoked)),
            "Err(Revoked)"
        );
    }
}
