//! RFC 4511 ModifyDN preflight. Keep one guard per authenticated bind and
//! serialize observations with admission. Discard on rebind. The GAL stays
//! read-only. An eventual writer must recheck all evidence and record the
//! mutation audit in the same transaction as the move. The write profile
//! accepts a single CN, UID or OU under OU ancestors and the pinned DC base.
//! Both deleteOldRDN settings require identical authority and protection.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::{validate_dn, DnError};
pub use crate::ldap_deref_alias_cap_guard::DnDigest;
pub use crate::ldap_modify_dn_depth_guard::{
    Authority, DirectoryState, Names, Policy, Snapshot, MAX_RDN_BYTES,
};
use crate::modify_dn_scope_guard::check_read_base;
use ldap3_proto::proto::LdapModifyDNRequest;
use setjoin_authz::address::equal_fold;
use setjoin_authz::principals::UserPrincipal;
use std::collections::BTreeSet;
use Denial::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Generation(pub u64);

/// The host uses ldap_dn_digest! (SHA-256 CtOutput equality) on the
/// authenticated canonical bind DN. Never derive the pin from the move.
pub struct Binding<D: DnDigest> {
    pub tenant_id: i64,
    pub bind_dn_hash: D,
    pub generation: Generation,
}

impl<D: DnDigest> Binding<D> {
    fn matches(&self, other: &Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.generation == other.generation
            && self.bind_dn_hash == other.bind_dn_hash
    }
}

/// Trusted bind-wide observations in increasing priority order. A protected
/// directory object is a request refusal, never a bind-wide observation.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum State {
    Active,
    Disabled,
    Revoked,
    Aborted,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

pub struct Live<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub state: State,
    pub quarantined: bool,
    pub policy: Policy,
}

/// Capture the binding when the request enters the server queue.
pub struct Request<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub operation: &'a LdapModifyDNRequest,
}

/// Internal audit categories only. Keep wire errors uniform with an empty matched DN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Disabled,
    Revoked,
    Aborted,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    LimitExceeded,
    InvalidDn,
    OutOfScope,
    Protected,
    CrossOu,
    Cycle,
    Occupied,
    Unavailable,
    AuditUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Rename,
    Move,
}

pub type Decision = Result<Change, Denial>;

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including the shared reads. Checked against the catalog below.
const WRITE: &str = "identity.write";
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
    "approvals.manage",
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
    generation: Generation,
    domain: Option<i64>,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user().get(),
            generation: Generation(user.generation().0),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, tenant: i64, generation: Generation) -> Result<(), Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(tenant)
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

struct Access<'a> {
    user: Actor,
    admin: (i64, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> From<Authority<'a>> for Access<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let admin = authority.admin;
        Self {
            user: authority.user.into(),
            admin: (admin.actor().get(), Generation(admin.generation().0)),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            global: admin.global_any(&[WRITE]),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }
}

impl Access<'_> {
    fn authorize(&self, tenant: i64, generation: Generation, owner: i64) -> Result<(), Denial> {
        self.user.require_direct_user(tenant, generation)?;
        // Scope and identity.write must come from a single tenant-wide grant.
        if self.user.id != owner
            || self.admin != (owner, generation)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct LdapModifyDnMoveGuard<'a, D: DnDigest> {
    binding: Binding<D>,
    owner: i64,
    base: &'a str,
    ceiling: Policy,
    held_floor: Policy,
    state: State,
    last_now: i64,
}

impl<'a, D: DnDigest> LdapModifyDnMoveGuard<'a, D> {
    /// Supply the routed tenant's DC naming context independently of the request.
    /// Start with Policy::RENAME_ONLY unless this bind may move between OUs.
    pub fn new(
        binding: Binding<D>,
        user: &UserPrincipal,
        base: &'a str,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, user.into(), base, ceiling)
    }

    fn bind(
        binding: Binding<D>,
        user: Actor,
        base: &'a str,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || binding.bind_dn_hash == D::zero()
            || binding.bind_dn_hash == D::digest(b"")
        {
            return Err(InvalidBinding);
        }
        user.require_direct_user(binding.tenant_id, binding.generation)?;
        check_read_base(base, base).map_err(|_| InvalidPolicy)?;
        validate_policy(
            ceiling,
            Policy {
                allow_cross_ou: true,
                ..Policy::RENAME_ONLY
            },
            base,
        )?;
        Ok(Self {
            binding,
            owner: user.id,
            base,
            ceiling,
            held_floor: ceiling,
            state: State::Active,
            last_now: 0,
        })
    }

    /// Also apply on disconnect or loss of the clock, policy or principals.
    pub fn observe(&mut self, binding: &Binding<D>, state: State) -> Result<(), Denial> {
        if !self.binding.matches(binding) {
            return Err(BindingMismatch);
        }
        self.state = self.state.max(state);
        Err(match self.state {
            State::Active => return Ok(()),
            State::Disabled => Disabled,
            State::Revoked => Revoked,
            State::Aborted => Aborted,
            State::Compromised => Compromised,
            State::Locked => Locked,
            State::Immutable => Immutable,
            State::LegalHold => LegalHold,
        })
    }

    /// Resolve the exact names in one authoritative snapshot, without aliases.
    /// Include privilege and protection on both paths, the proposed name and
    /// all descendants under directory matching rules. Missing evidence is None.
    /// Sample monotonic seconds under the bind lock. Only an acknowledged
    /// admission advances the clock. The audit sink receives every preflight
    /// decision, including refusals, and returns true on durable acceptance.
    pub fn admit(
        &mut self,
        live: Live<'_, D>,
        request: Request<'_, D>,
        authority: Option<Authority<'_>>,
        now: i64,
        lookup: impl FnOnce(Names<'_>) -> Option<Snapshot>,
        audit: impl FnOnce(Decision) -> bool,
    ) -> Decision {
        self.admit_with(
            live,
            request,
            || authority.map(Access::from),
            now,
            lookup,
            audit,
        )
    }

    fn admit_with<'p>(
        &mut self,
        live: Live<'_, D>,
        request: Request<'_, D>,
        access: impl FnOnce() -> Option<Access<'p>>,
        now: i64,
        lookup: impl FnOnce(Names<'_>) -> Option<Snapshot>,
        audit: impl FnOnce(Decision) -> bool,
    ) -> Decision {
        let decision = (|| {
            if !self.binding.matches(request.binding) {
                return Err(BindingMismatch);
            }
            self.observe(live.binding, live.state)?;
            access().ok_or(Forbidden)?.authorize(
                self.binding.tenant_id,
                self.binding.generation,
                self.owner,
            )?;
            if live.quarantined {
                return Err(Quarantined);
            }
            validate_policy(live.policy, self.ceiling, self.base)?;
            if now < 0 || now == i64::MAX || now < self.last_now {
                return Err(InvalidClock);
            }
            self.held_floor.max_dn_bytes =
                self.held_floor.max_dn_bytes.min(live.policy.max_dn_bytes);
            self.held_floor.max_rdn_depth =
                self.held_floor.max_rdn_depth.min(live.policy.max_rdn_depth);
            self.held_floor.allow_cross_ou &= live.policy.allow_cross_ou;
            self.check_move(self.held_floor, request.operation, lookup)
        })();
        let recorded = audit(decision);
        let change = decision?;
        if !recorded {
            return Err(AuditUnavailable);
        }
        self.last_now = now;
        Ok(change)
    }

    fn check_move(
        &self,
        policy: Policy,
        op: &LdapModifyDNRequest,
        lookup: impl FnOnce(Names<'_>) -> Option<Snapshot>,
    ) -> Decision {
        if op.newrdn.len() > MAX_RDN_BYTES {
            return Err(LimitExceeded);
        }
        let source = Path::parse(&op.dn, self.base, policy)?;
        let parent = op.new_superior.as_deref().unwrap_or(source.parent);
        let len = op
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
        destination.push_str(&op.newrdn);
        destination.push(',');
        destination.push_str(parent);

        // The inserted comma must be the first real separator, even when
        // newrdn ends in a backslash or contains another naming component.
        let target = Path::parse(&destination, self.base, policy)?;
        if target.parent != parent {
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

        let tenant_id = self.binding.tenant_id;
        let snapshot = lookup(Names {
            tenant_id,
            source: &op.dn,
            parent,
            destination: &destination,
        })
        .ok_or(Unavailable)?;
        let directory = snapshot.directory;
        if directory.source_tenant_id != tenant_id || directory.parent_tenant_id != tenant_id {
            return Err(OutOfScope);
        }
        if directory.immutable_system {
            return Err(Immutable);
        }
        if snapshot.protected {
            return Err(Protected);
        }
        if directory.parent_in_source_subtree {
            return Err(Cycle);
        }
        if directory.destination_exists {
            return Err(Occupied);
        }
        if !snapshot.same_parent && !policy.allow_cross_ou {
            return Err(CrossOu);
        }
        if snapshot.same_parent != (from == to)
            || (directory.descendant_rdns == 0 && directory.descendant_bytes != 0)
            || directory
                .descendant_rdns
                .checked_mul("cn=x,".len())
                .is_none_or(|n| n > directory.descendant_bytes)
        {
            return Err(Unavailable);
        }
        if target
            .depth
            .checked_add(directory.descendant_rdns)
            .is_none_or(|n| n > policy.max_rdn_depth)
            || len
                .checked_add(directory.descendant_bytes)
                .is_none_or(|n| n > policy.max_dn_bytes)
        {
            return Err(LimitExceeded);
        }
        Ok(if snapshot.same_parent {
            Change::Rename
        } else {
            Change::Move
        })
    }
}

fn validate_policy(policy: Policy, ceiling: Policy, base: &str) -> Result<(), Denial> {
    if policy.max_dn_bytes > ceiling.max_dn_bytes
        || policy.max_rdn_depth > ceiling.max_rdn_depth
        || (policy.allow_cross_ou && !ceiling.allow_cross_ou)
        || base.split(',').count() >= policy.max_rdn_depth
        || base
            .len()
            .checked_add("cn=x,".len())
            .is_none_or(|n| n > policy.max_dn_bytes)
    {
        return Err(InvalidPolicy);
    }
    Ok(())
}

// Single-valued textual GAL profile. Never interpret decoded bytes as syntax.
struct Path<'a> {
    parent: &'a str,
    rdns: Vec<Rdn<'a>>,
    depth: usize,
}

impl<'a> Path<'a> {
    fn parse(mut dn: &'a str, base: &str, policy: Policy) -> Result<Self, Denial> {
        if dn.len() > policy.max_dn_bytes {
            return Err(LimitExceeded);
        }
        validate_dn(dn).map_err(|error| match error {
            DnError::TooLong
            | DnError::TooDeep
            | DnError::TooManyAvas
            | DnError::TooManyEscapes
            | DnError::AllocationFailed => LimitExceeded,
            _ => InvalidDn,
        })?;
        let mut rdns = Vec::new();
        rdns.try_reserve_exact(policy.max_rdn_depth)
            .map_err(|_| LimitExceeded)?;
        let mut depth = base.split(',').count();
        let mut parent = None;
        while !dn.eq_ignore_ascii_case(base) {
            depth = depth
                .checked_add(1)
                .filter(|&n| n <= policy.max_rdn_depth)
                .ok_or(LimitExceeded)?;
            let (rdn, rest) = Rdn::read(dn)?;
            if !rdns.is_empty() && !rdn.attr.eq_ignore_ascii_case("ou") {
                return Err(OutOfScope);
            }
            rdns.push(rdn);
            parent.get_or_insert(rest);
            dn = rest;
        }
        Ok(Self {
            parent: parent.ok_or(OutOfScope)?,
            rdns,
            depth,
        })
    }
}

struct Rdn<'a> {
    attr: &'a str,
    value: String,
}

impl<'a> Rdn<'a> {
    // validate_dn already checked escape grammar and UTF-8 per assertion.
    fn read(dn: &'a str) -> Result<(Self, &'a str), Denial> {
        let (attr, rest) = dn.split_once('=').ok_or(InvalidDn)?;
        if !["cn", "uid", "ou"]
            .iter()
            .any(|a| attr.eq_ignore_ascii_case(a))
        {
            return Err(OutOfScope);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(MAX_RDN_BYTES)
            .map_err(|_| LimitExceeded)?;
        let mut input = rest.bytes();
        loop {
            let octet = match input.next().ok_or(OutOfScope)? {
                b',' => break,
                b'+' => return Err(InvalidDn),
                b'\\' => {
                    let first = input.next().ok_or(InvalidDn)?;
                    if let Some(hi) = char::from(first).to_digit(16) {
                        let lo = input
                            .next()
                            .and_then(|b| char::from(b).to_digit(16))
                            .ok_or(InvalidDn)?;
                        u8::try_from((hi << 4) | lo).map_err(|_| InvalidDn)?
                    } else {
                        first
                    }
                }
                byte => byte,
            };
            if dn
                .len()
                .checked_sub(input.len())
                .is_none_or(|n| n > MAX_RDN_BYTES)
            {
                return Err(LimitExceeded);
            }
            bytes.push(octet);
        }
        let tail = dn
            .len()
            .checked_sub(input.len())
            .and_then(|n| dn.get(n..))
            .ok_or(InvalidDn)?;
        let value = String::from_utf8(bytes).map_err(|_| InvalidDn)?;
        if value.chars().any(forbidden) {
            return Err(InvalidDn);
        }
        let rdn = Self { attr, value };
        if [
            "admin",
            "admins",
            "administrator",
            "administrators",
            "domain admins",
            "privileged",
            "system",
            "root",
            "enterprise admins",
            "schema admins",
            "domain controllers",
            "builtin",
            "configuration",
            "schema",
        ]
        .iter()
        .any(|key| rdn.matches_value(key))
        {
            return Err(Protected);
        }
        Ok((rdn, tail))
    }

    fn matches_value(&self, other: &str) -> bool {
        let mut words = other.split_ascii_whitespace();
        self.value
            .split_ascii_whitespace()
            .all(|word| words.next().is_some_and(|rhs| equal_fold(word, rhs)))
            && words.next().is_none()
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
    use std::sync::LazyLock;
    use tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;

    #[derive(PartialEq, Eq)]
    struct Pin([u8; 32]);

    impl DnDigest for Pin {
        fn zero() -> Self {
            Self([0; 32])
        }

        fn digest(input: &[u8]) -> Self {
            let suite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
            Self(
                suite
                    .common
                    .hash_provider
                    .hash(input)
                    .as_ref()
                    .try_into()
                    .unwrap(),
            )
        }
    }

    type Guard = LdapModifyDnMoveGuard<'static, Pin>;
    const BASE: &str = "dc=example,dc=test";
    const TEAM: &str = "ou=Team,dc=example,dc=test";
    const OTHER: &str = "ou=Other,dc=example,dc=test";
    const LEAF: &str = r"cn=a\,b,ou=Team,dc=example,dc=test";
    const BINDING: Binding<Pin> = Binding {
        tenant_id: 7,
        bind_dn_hash: Pin([13; 32]),
        generation: Generation(3),
    };
    const ACTOR: Actor = Actor {
        id: 23,
        generation: Generation(3),
        domain: Some(7),
        direct: true,
    };
    const LIVE: Live<'static, Pin> = Live {
        binding: &BINDING,
        state: State::Active,
        quarantined: false,
        policy: Policy::RENAME_ONLY,
    };
    const MOVES: Policy = Policy {
        allow_cross_ou: true,
        ..Policy::RENAME_ONLY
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
        protected: false,
        same_parent: true,
    };

    fn guard() -> Guard {
        Guard::bind(BINDING, ACTOR, BASE, MOVES).unwrap()
    }

    fn access() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> =
            LazyLock::new(|| BTreeSet::from(["security".into()]));
        static PERMS: LazyLock<BTreeSet<String>> =
            LazyLock::new(|| BTreeSet::from([WRITE.into(), "users.read".into()]));
        Access {
            user: ACTOR,
            admin: (23, Generation(3)),
            admin_scope: Some(7),
            unconfined: true,
            global: false,
            roles: 1,
            classes: Some(&CLASSES),
            permissions: &PERMS,
        }
    }

    fn modify(dn: &str, newrdn: &str, parent: Option<&str>) -> LdapModifyDNRequest {
        LdapModifyDNRequest {
            dn: dn.into(),
            newrdn: newrdn.into(),
            new_superior: parent.map(str::to_owned),
            deleteoldrdn: true,
        }
    }

    fn queued(operation: &LdapModifyDNRequest) -> Request<'_, Pin> {
        Request {
            binding: &BINDING,
            operation,
        }
    }

    fn no_lookup(_: Names<'_>) -> Option<Snapshot> {
        panic!("unexpected directory access")
    }

    fn preflight(op: &LdapModifyDNRequest) -> Decision {
        guard().admit_with(LIVE, queued(op), || Some(access()), 0, no_lookup, |_| true)
    }

    #[test]
    fn bind_rejects_missing_pins_generations_and_non_dc_bases() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin::zero(),
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin::digest(b""),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::bind(binding, ACTOR, BASE, MOVES),
                Err(InvalidBinding)
            ));
        }
        for base in ["", TEAM, "dc=-a", "dc=x.y", "dc=x+dc=y", "dc=a\u{3164}"] {
            assert!(matches!(
                Guard::bind(BINDING, ACTOR, base, MOVES),
                Err(InvalidPolicy)
            ));
        }
        for actor in [
            Actor {
                generation: Generation(0),
                ..ACTOR
            },
            Actor {
                generation: Generation(4),
                ..ACTOR
            },
            Actor { id: 0, ..ACTOR },
            Actor {
                domain: None,
                ..ACTOR
            },
            Actor {
                domain: Some(8),
                ..ACTOR
            },
            Actor {
                direct: false,
                ..ACTOR
            },
        ] {
            assert!(matches!(
                Guard::bind(BINDING, actor, BASE, MOVES),
                Err(Forbidden)
            ));
            assert_eq!(
                Access {
                    user: actor,
                    ..access()
                }
                .authorize(7, Generation(3), 23),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn foreign_bindings_cannot_set_or_read_latches() {
        let op = modify("", "", None);
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin([14; 32]),
                ..BINDING
            },
        ] {
            let mut g = guard();
            for state in [State::Active, State::Revoked, State::Aborted] {
                let current = g.observe(&BINDING, state);
                assert_eq!(g.observe(&foreign, State::LegalHold), Err(BindingMismatch));
                for (binding, queued_binding) in [(&foreign, &BINDING), (&BINDING, &foreign)] {
                    let live = Live {
                        binding,
                        state: State::LegalHold,
                        quarantined: true,
                        ..LIVE
                    };
                    let request = Request {
                        binding: queued_binding,
                        operation: &op,
                    };
                    assert_eq!(
                        g.admit(live, request, None, -1, no_lookup, |event| {
                            assert_eq!(event, Err(BindingMismatch));
                            true
                        }),
                        Err(BindingMismatch)
                    );
                }
                assert_eq!(g.observe(&BINDING, State::Active), current);
            }
        }
    }

    #[test]
    fn clockless_terminal_priority_survives_missing_authority_and_bad_policy() {
        let mut g = guard();
        for (state, denial) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Aborted, Aborted),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let mut live = Live { state, ..LIVE };
            live.policy.max_rdn_depth = 0;
            assert_eq!(
                g.admit_with(
                    live,
                    queued(&modify("", "", None)),
                    || panic!("unexpected authorization"),
                    i64::MAX,
                    no_lookup,
                    |_| true
                ),
                Err(denial)
            );
            assert_eq!(g.observe(&BINDING, State::Active), Err(denial));
            assert_eq!(g.observe(&BINDING, State::Disabled), Err(denial));
        }
        let mut other = guard();
        assert_eq!(other.observe(&BINDING, State::Aborted), Err(Aborted));
        assert_eq!(other.observe(&BINDING, State::Revoked), Err(Aborted));
    }

    #[test]
    fn security_column_matches_perm_classes_exactly() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
        let all = security.into_iter().map(String::from).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..access()
            }
            .authorize(7, Generation(3), 23),
            Ok(())
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_size_and_lookup() {
        let op = modify("", &"x".repeat(MAX_RDN_BYTES + 1), None);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        let wrong = BTreeSet::from(["audit".into()]);
        let mut g = guard();
        for bad in [
            None,
            Some(Access {
                admin: (24, Generation(3)),
                ..access()
            }),
            Some(Access {
                admin: (23, Generation(0)),
                ..access()
            }),
            Some(Access {
                user: Actor { id: 24, ..ACTOR },
                admin: (24, Generation(3)),
                ..access()
            }),
            Some(Access {
                admin_scope: None,
                ..access()
            }),
            Some(Access {
                admin_scope: Some(8),
                ..access()
            }),
            Some(Access {
                roles: 0,
                ..access()
            }),
            Some(Access {
                roles: 2,
                ..access()
            }),
            Some(Access {
                global: true,
                ..access()
            }),
            Some(Access {
                unconfined: false,
                ..access()
            }),
            Some(Access {
                classes: None,
                ..access()
            }),
            Some(Access {
                classes: Some(&mixed),
                ..access()
            }),
            Some(Access {
                classes: Some(&wrong),
                ..access()
            }),
        ] {
            let mut live = Live {
                quarantined: true,
                ..LIVE
            };
            live.policy.max_dn_bytes = 0;
            assert_eq!(
                g.admit_with(live, queued(&op), || bad, -1, no_lookup, |_| true),
                Err(Forbidden)
            );
        }
        for keys in [
            ["users.read", "security.write"],
            [WRITE, "users.impersonate"],
            [WRITE, "audit.read"],
            [WRITE, "unknown"],
        ] {
            let permissions = BTreeSet::from(keys.map(String::from));
            let bad = Access {
                permissions: &permissions,
                ..access()
            };
            assert_eq!(
                g.admit_with(
                    LIVE,
                    queued(&op),
                    || Some(bad),
                    i64::MAX,
                    no_lookup,
                    |_| true
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.admit_with(
                Live {
                    quarantined: true,
                    ..LIVE
                },
                queued(&op),
                || Some(access()),
                -1,
                no_lookup,
                |_| true
            ),
            Err(Quarantined)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn only_audited_success_advances_the_clock() {
        let mut g = Guard::bind(BINDING, ACTOR, BASE, LIVE.policy).unwrap();
        let op = modify(LEAF, "cn=b", None);
        for policy in [
            MOVES,
            Policy {
                max_dn_bytes: usize::MAX,
                ..LIVE.policy
            },
            Policy {
                max_dn_bytes: BASE.len(),
                ..LIVE.policy
            },
            Policy {
                max_rdn_depth: 2,
                ..LIVE.policy
            },
        ] {
            assert_eq!(
                g.admit_with(
                    Live { policy, ..LIVE },
                    queued(&op),
                    || Some(access()),
                    999,
                    no_lookup,
                    |_| true
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.admit_with(
                    LIVE,
                    queued(&op),
                    || Some(access()),
                    now,
                    no_lookup,
                    |_| true
                ),
                Err(InvalidClock)
            );
        }
        let mut events = Vec::new();
        for (now, recorded, expected) in [
            (90, false, Err(AuditUnavailable)),
            (0, true, Ok(Change::Rename)),
            (5, true, Ok(Change::Rename)),
            (4, true, Err(InvalidClock)),
        ] {
            let got = g.admit_with(
                LIVE,
                queued(&op),
                || Some(access()),
                now,
                |_| Some(CLEAR),
                |event| {
                    events.push(event);
                    recorded
                },
            );
            assert_eq!(got, expected);
        }
        assert_eq!(g.last_now, 5);
        assert_eq!(
            format!("{events:?}"),
            "[Ok(Rename), Ok(Rename), Ok(Rename), Err(InvalidClock)]"
        );
    }

    #[test]
    fn escapes_are_data_and_only_real_parent_changes_require_move_policy() {
        let mut g = guard();
        for parent in [None, Some(r"OU=\54EAM,DC=EXAMPLE,dc=test")] {
            let op = modify(LEAF, r"cn=J\C3\B6rg\+x\,b\\", parent);
            assert_eq!(
                g.admit_with(
                    LIVE,
                    queued(&op),
                    || Some(access()),
                    1,
                    |names| {
                        assert_eq!(names.tenant_id, 7);
                        assert_eq!(names.source, LEAF);
                        assert_eq!(names.parent, parent.unwrap_or(TEAM));
                        assert_eq!(names.destination, format!("{},{}", op.newrdn, names.parent));
                        Some(CLEAR)
                    },
                    |_| true
                ),
                Ok(Change::Rename)
            );
        }
        let op = modify(LEAF, "cn=研发", Some(OTHER));
        assert_eq!(preflight(&op), Err(CrossOu));
        let mut mg = guard();
        let live = Live {
            policy: MOVES,
            ..LIVE
        };
        assert_eq!(
            mg.admit_with(
                live,
                queued(&op),
                || Some(access()),
                1,
                |_| Some(Snapshot {
                    same_parent: false,
                    ..CLEAR
                }),
                |event| event == Ok(Change::Move)
            ),
            Ok(Change::Move)
        );
        assert_eq!(preflight(&modify(LEAF, r"CN=A\2CB", None)), Err(Occupied));
        assert_eq!(
            preflight(&modify(
                TEAM,
                "ou=z",
                Some(r"ou=x,ou=\54eam,dc=example,dc=test")
            )),
            Err(Cycle)
        );
    }

    #[test]
    fn exact_tenant_suffix_and_protected_paths_cannot_be_overridden() {
        for dn in [
            "ou=Team,dc=other,dc=test",
            "ou=Team,dc=child,dc=example,dc=test",
            "ou=Team,dc=example,dc=test,dc=extra",
            r"ou=x\,dc=example,dc=test",
            r"ou=x\2cdc=example,dc=test",
            "ou=x,dc=test",
        ] {
            assert_eq!(preflight(&modify(dn, "ou=y", Some(BASE))), Err(OutOfScope));
            assert_eq!(preflight(&modify(LEAF, "cn=y", Some(dn))), Err(OutOfScope));
        }
        assert_eq!(preflight(&modify(BASE, "ou=y", None)), Err(OutOfScope));
        assert_eq!(preflight(&modify(LEAF, "dc=alt", None)), Err(OutOfScope));
        for rdn in [
            "ou=Domain Admins",
            r"OU=\20DoMain\20  \41dmins\20",
            "ou=Privileged",
            r"ou=Pr\69vileged",
            "ou=System",
            r"cn=\53yStem",
            "uid=Administrator",
        ] {
            let dn = format!("{rdn},{BASE}");
            let child = format!("ou=child,{dn}");
            for mut op in [
                modify(&dn, "ou=new", None),
                modify(&child, "ou=new", Some(TEAM)),
                modify(TEAM, rdn, None),
                modify(LEAF, "cn=x", Some(&child)),
            ] {
                for delete in [false, true] {
                    op.deleteoldrdn = delete;
                    assert_eq!(
                        guard().admit_with(
                            Live {
                                policy: MOVES,
                                ..LIVE
                            },
                            queued(&op),
                            || Some(access()),
                            1,
                            no_lookup,
                            |_| true
                        ),
                        Err(Protected)
                    );
                }
            }
        }
    }

    #[test]
    fn malformed_and_invisible_assertions_fail_in_all_positions() {
        let reject = |rdn: &str, expected| {
            let dn = format!("{rdn},{BASE}");
            for op in [
                modify(&dn, "ou=y", None),
                modify(TEAM, rdn, None),
                modify(LEAF, "cn=y", Some(&dn)),
            ] {
                assert_eq!(preflight(&op), Err(expected));
            }
        };
        for bad in [
            "",
            "ou=",
            "ou= a",
            "ou=a ",
            "ou=#1234",
            "ou=a+cn=b",
            "ou=a;b",
            "ou=x,",
            r"ou=\ff",
            r"ou=\zz",
            r"ou=\0",
            r"ou=\C0\80",
        ] {
            reject(bad, InvalidDn);
        }
        reject("2.5.4.11=Team", OutOfScope);
        // Absorbing the first DC breaks scope. Absorbing an OU preserves
        // the DC suffix but still violates the newrdn boundary.
        reject(r"ou=x\", OutOfScope);
        assert_eq!(
            preflight(&modify(LEAF, r"cn=a\", Some(OTHER))),
            Err(InvalidDn)
        );
        assert_eq!(preflight(&modify(LEAF, "cn=x,ou=y", None)), Err(InvalidDn));
        assert_eq!(preflight(&modify(LEAF, "cn=x", Some(""))), Err(InvalidDn));
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{200f}', '\u{202e}', '\u{2067}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let hex: String = c
                .encode_utf8(&mut [0; 4])
                .bytes()
                .map(|b| format!(r"\{b:02X}"))
                .collect();
            reject(&format!("ou=a{c}b"), InvalidDn);
            reject(&format!("ou=a{hex}b"), InvalidDn);
        }
    }

    #[test]
    fn authoritative_scope_occupancy_and_subtree_checks_fail_closed() {
        let op = modify(TEAM, "ou=new", None);
        let check = |snapshot| {
            guard().admit_with(
                LIVE,
                queued(&op),
                || Some(access()),
                1,
                |_| snapshot,
                |_| true,
            )
        };
        assert_eq!(check(None), Err(Unavailable));
        assert_eq!(
            check(Some(Snapshot {
                protected: true,
                ..CLEAR
            })),
            Err(Protected)
        );
        assert_eq!(
            check(Some(Snapshot {
                same_parent: false,
                ..CLEAR
            })),
            Err(CrossOu)
        );
        for (directory, error) in [
            (
                DirectoryState {
                    source_tenant_id: 8,
                    ..CLEAR.directory
                },
                OutOfScope,
            ),
            (
                DirectoryState {
                    parent_tenant_id: 8,
                    ..CLEAR.directory
                },
                OutOfScope,
            ),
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
                    descendant_rdns: 1,
                    ..CLEAR.directory
                },
                Unavailable,
            ),
            (
                DirectoryState {
                    descendant_rdns: 1,
                    descendant_bytes: usize::MAX,
                    ..CLEAR.directory
                },
                LimitExceeded,
            ),
            (
                DirectoryState {
                    descendant_rdns: 30,
                    descendant_bytes: 150,
                    ..CLEAR.directory
                },
                LimitExceeded,
            ),
        ] {
            assert_eq!(check(Some(Snapshot { directory, ..CLEAR })), Err(error));
        }
    }

    #[test]
    fn composed_dn_and_each_encoded_rdn_are_bounded() {
        let full = format!("cn={}", "x".repeat(MAX_RDN_BYTES - 3));
        let op = modify(LEAF, &full, None);
        let len = full.len() + 1 + TEAM.len();
        for (max_dn_bytes, expected) in [(len, Ok(Change::Rename)), (len - 1, Err(LimitExceeded))] {
            let policy = Policy {
                max_dn_bytes,
                ..LIVE.policy
            };
            assert_eq!(
                guard().admit_with(
                    Live { policy, ..LIVE },
                    queued(&op),
                    || Some(access()),
                    1,
                    |_| Some(CLEAR),
                    |_| true
                ),
                expected
            );
        }
        for op in [
            modify(LEAF, &format!("{full}x"), None),
            modify(&format!("{full}x,{TEAM}"), "cn=x", None),
            modify(LEAF, "cn=x", Some(&format!("{}{BASE}", "ou=x,".repeat(30)))),
        ] {
            assert_eq!(preflight(&op), Err(LimitExceeded));
        }
    }

    #[test]
    fn stale_looser_policy_cannot_roll_back_held_floor() {
        let mut g = guard();
        let tight = Policy {
            allow_cross_ou: false,
            max_dn_bytes: LEAF.len() + 20,
            max_rdn_depth: 5,
        };
        let rename = modify(LEAF, "cn=a", None);
        assert_eq!(
            g.admit_with(
                Live {
                    policy: tight,
                    ..LIVE
                },
                queued(&rename),
                || Some(access()),
                1,
                |_| Some(CLEAR),
                |_| true
            ),
            Ok(Change::Rename)
        );
        let cross_ou = modify(LEAF, "cn=b", Some(OTHER));
        assert_eq!(
            g.admit_with(
                Live {
                    policy: MOVES,
                    ..LIVE
                },
                queued(&cross_ou),
                || Some(access()),
                2,
                |_| Some(Snapshot {
                    same_parent: false,
                    ..CLEAR
                }),
                |_| true
            ),
            Err(CrossOu)
        );
        let too_long = modify(LEAF, &format!("cn={}", "x".repeat(40)), None);
        assert_eq!(
            g.admit_with(
                Live {
                    policy: MOVES,
                    ..LIVE
                },
                queued(&too_long),
                || Some(access()),
                2,
                |_| Some(CLEAR),
                |_| true
            ),
            Err(LimitExceeded)
        );
        let too_deep = modify(LEAF, "cn=c", Some(&format!("{}{BASE}", "ou=x,".repeat(6))));
        assert_eq!(
            g.admit_with(
                Live {
                    policy: MOVES,
                    ..LIVE
                },
                queued(&too_deep),
                || Some(access()),
                2,
                |_| Some(CLEAR),
                |_| true
            ),
            Err(LimitExceeded)
        );
    }
}
