//! RFC 4511 §4.5.1.3 search admission for one authenticated GAL bind.
//! Serialize observations and searches. Discard the guard on rebind. Supply
//! the authorized public OU independently of the request. Never enable
//! automatic alias or referral chasing in the directory.
//!
//! Use a single immutable, authorized snapshot per window. Apply filter and
//! attribute ACLs separately, suppress aliasedObjectName and never log names,
//! binding material or directory rows. This module does not wire the listener.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::{MAX_DN_BYTES, MAX_RDNS};
pub use crate::ldap_deref_alias_cap_guard::{
    DirectoryEntry, ObjectRef, Resolution, MAX_HOPS, MAX_SIZE_LIMIT, MAX_TIME_LIMIT_SECONDS,
};
pub use crate::ldap_filter_ast_depth_guard::{Authority, Binding, DnDigest, Evidence};
use crate::modify_dn_scope_guard::check_read_base;
use ldap3_proto::proto::{LdapDerefAliases, LdapSearchRequest, LdapSearchScope};
use std::collections::BTreeSet;
use Denial::*;

pub const BASE: u8 = 1;
pub const ONE_LEVEL: u8 = 2;
pub const SUBTREE: u8 = 4;
pub const ALL_SCOPES: u8 = BASE | ONE_LEVEL | SUBTREE;

/// Internal categories only. Use a uniform wire refusal with empty matched DN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Aborted,
    Revoked,
    AccessDenied,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    DerefDenied,
    OutOfScope,
    SizeLimitExceeded,
    TimeLimitExceeded,
    HopLimitExceeded,
    LoopDetected,
    Unavailable,
}

/// The DC naming context and public OU are fixed for the entire bind.
/// Scopes are independent grants, not an ordered range.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy<'a> {
    pub domain: &'a str,
    pub base_dn: &'a str,
    pub allowed_scopes: u8,
    pub allow_dereference: bool,
    pub max_hops: usize,
    pub max_entries: i32,
    pub max_seconds: i32,
}

impl<'a> Policy<'a> {
    pub const fn new(domain: &'a str, base_dn: &'a str) -> Self {
        Self {
            domain,
            base_dn,
            allowed_scopes: ALL_SCOPES,
            allow_dereference: false,
            max_hops: MAX_HOPS,
            max_entries: MAX_SIZE_LIMIT,
            max_seconds: 30,
        }
    }

    fn validate(self) -> Result<(), Denial> {
        if self.allowed_scopes == 0
            || self.allowed_scopes & !ALL_SCOPES != 0
            || !(1..=MAX_HOPS).contains(&self.max_hops)
            || !(1..=MAX_SIZE_LIMIT).contains(&self.max_entries)
            || !(1..=MAX_TIME_LIMIT_SECONDS).contains(&self.max_seconds)
            || check_read_base(self.domain, self.base_dn).is_err()
            || !self
                .base_dn
                .split_once('=')
                .is_some_and(|(key, _)| key.eq_ignore_ascii_case("ou"))
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Policy<'_>) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_scopes = self.allowed_scopes & live.allowed_scopes;
        if allowed_scopes == 0
            || !live.domain.eq_ignore_ascii_case(self.domain)
            || !live.base_dn.eq_ignore_ascii_case(self.base_dn)
        {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            allowed_scopes,
            allow_dereference: self.allow_dereference && live.allow_dereference,
            max_hops: self.max_hops.min(live.max_hops),
            max_entries: self.max_entries.min(live.max_entries),
            max_seconds: self.max_seconds.min(live.max_seconds),
            ..self
        })
    }

    // The shared validator proves only a CN/UID leaf may precede a literal
    // public OU. Compare from the DC end so escaped commas stay leaf data.
    fn leaf(self, dn: &str) -> Result<(), Denial> {
        check_read_base(self.domain, dn).map_err(|_| OutOfScope)?;
        let mut parts = dn.rsplit(',');
        if !self.base_dn.rsplit(',').all(|rdn| {
            parts
                .next()
                .is_some_and(|part| part.eq_ignore_ascii_case(rdn))
        }) || parts.next().is_none()
        {
            return Err(OutOfScope);
        }
        check_text(dn)
    }

    fn check_search(self, search: &LdapSearchRequest) -> Result<(), Denial> {
        if !self.allow_dereference && search.aliases != LdapDerefAliases::Never {
            return Err(DerefDenied);
        }
        let scope = match search.scope {
            LdapSearchScope::Base => BASE,
            LdapSearchScope::OneLevel => ONE_LEVEL,
            LdapSearchScope::Subtree => SUBTREE,
            LdapSearchScope::Children => return Err(OutOfScope),
        };
        if self.allowed_scopes & scope == 0 {
            return Err(OutOfScope);
        }
        if search.base.eq_ignore_ascii_case(self.base_dn) {
            if scope != BASE && self.base_dn.split(',').count() >= MAX_RDNS {
                return Err(OutOfScope);
            }
        } else if scope == BASE {
            self.leaf(&search.base)?;
        } else {
            return Err(OutOfScope);
        }
        Ok(())
    }
}

/// Server evidence for this bind. Quarantine is reversible.
pub struct Live<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub evidence: Evidence,
    pub quarantined: bool,
    pub policy: Policy<'a>,
}

pub struct Request<'a, D: DnDigest> {
    pub binding: &'a Binding<D>,
    pub search: &'a LdapSearchRequest,
}

// Private in admin-identity. The parity test checks every permission and class.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

#[derive(Clone, Copy)]
struct Admin<'a> {
    id: i64,
    generation: u64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct Actor<'a> {
    id: i64,
    generation: u64,
    domain: Option<i64>,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            generation: user.generation().0,
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: admin.generation().0,
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }
}

impl Actor<'_> {
    fn require_direct_user(self, tenant: i64, generation: u64) -> Result<(), Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(tenant)
            || self.generation == 0
            || self.generation != generation
        {
            return Err(AccessDenied);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, generation: u64) -> Result<(), Denial> {
        self.require_direct_user(tenant, generation)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        let classes = admin.classes.ok_or(AccessDenied)?;
        let class = classes.first().ok_or(AccessDenied)?;
        // Do not combine one role's unconfined reach with another role's read.
        if admin.id != self.id
            || admin.generation != generation
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global
            || classes.len() != 1
            || admin.permissions.len() > PERM_CLASSES.len()
            || !admin.permissions.contains("users.read")
            || admin.permissions.contains("users.impersonate")
            || !admin.permissions.iter().all(|key| {
                PERM_CLASSES
                    .iter()
                    .any(|&(name, allowed)| name == key && allowed.contains(&class.as_str()))
            })
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

/// Use the host's ldap_dn_digest! adapter (SHA-256 CtOutput equality) on
/// the server's canonical bind DN. Never accept a client-provided hash.
pub struct LdapDerefAliasBanGuard<'a, D: DnDigest> {
    binding: Binding<D>,
    user_id: i64,
    administrative: bool,
    held_floor: Policy<'a>,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a, D: DnDigest> LdapDerefAliasBanGuard<'a, D> {
    pub fn new(
        binding: Binding<D>,
        authority: Authority<'_>,
        initial: Policy<'a>,
    ) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), initial)
    }

    fn bind(binding: Binding<D>, actor: Actor<'_>, initial: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == 0 || binding.bind_dn_hash == D::zero() {
            return Err(InvalidBinding);
        }
        actor.authorize(binding.tenant_id, binding.generation)?;
        initial.validate()?;
        Ok(Self {
            binding,
            user_id: actor.id,
            administrative: actor.admin.is_some(),
            held_floor: initial,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless lifecycle updates. Abort supersedes even a prior revocation.
    pub fn observe(&mut self, binding: &Binding<D>, evidence: Evidence) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(BindingMismatch);
        }
        if evidence.aborted {
            self.terminal = Some(Aborted);
        } else if evidence.revoked && self.terminal.is_none() {
            self.terminal = Some(Revoked);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Admit before reading the directory. Use monotonic seconds and fresh
    /// sealed principals from the same session, including on every page.
    pub fn admit<'s>(
        &'s mut self,
        request: Request<'s, D>,
        live: Live<'_, D>,
        authority: Option<Authority<'_>>,
        now: i64,
    ) -> Result<SearchWindow<'s>, Denial> {
        self.admit_as(request, live, || authority.map(Actor::from), now)
    }

    fn admit_as<'s, 'u>(
        &'s mut self,
        request: Request<'s, D>,
        live: Live<'_, D>,
        actor: impl FnOnce() -> Option<Actor<'u>>,
        now: i64,
    ) -> Result<SearchWindow<'s>, Denial> {
        if request.binding != &self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.evidence)?;
        let actor = actor().ok_or(AccessDenied)?;
        actor.authorize(self.binding.tenant_id, self.binding.generation)?;
        if actor.id != self.user_id || actor.admin.is_some() != self.administrative {
            return Err(AccessDenied);
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(InvalidClock);
        }
        now.checked_add(i64::from(floor.max_seconds))
            .ok_or(InvalidClock)?;
        // A rejected request must not undo a valid policy tightening.
        self.held_floor = floor;
        if live.quarantined {
            return Err(Quarantined);
        }
        let search = request.search;
        floor.check_search(search)?;
        let entries = limit(search.sizelimit, floor.max_entries, SizeLimitExceeded)?;
        let seconds = limit(search.timelimit, floor.max_seconds, TimeLimitExceeded)?;
        let deadline = now.checked_add(i64::from(seconds)).ok_or(InvalidClock)?;
        self.last_now = now;
        Ok(SearchWindow {
            tenant_id: self.binding.tenant_id,
            policy: floor,
            last_now: &mut self.last_now,
            search,
            deadline,
            remaining: if search.scope == LdapSearchScope::Base {
                1
            } else {
                entries
            },
        })
    }
}

// Zero omits the client limit. The server cap always applies.
fn limit(value: i32, cap: i32, reason: Denial) -> Result<i32, Denial> {
    match value {
        0 => Ok(cap),
        n if (1..=cap).contains(&n) => Ok(n),
        _ => Err(reason),
    }
}

/// Confined to this admission. Enforce the exclusive deadline on directory
/// work too. Discard the window on a lifecycle change or snapshot change.
#[must_use]
pub struct SearchWindow<'s> {
    tenant_id: i64,
    policy: Policy<'s>,
    search: &'s LdapSearchRequest,
    last_now: &'s mut i64,
    deadline: i64,
    remaining: i32,
}

impl SearchWindow<'_> {
    pub fn deadline(&self) -> i64 {
        self.deadline
    }

    pub fn remaining(&self) -> i32 {
        self.remaining
    }

    fn check_object(&self, object: ObjectRef<'_>) -> Result<(), Denial> {
        if object.tenant_id != self.tenant_id || object.object_id <= 0 {
            return Err(OutOfScope);
        }
        self.policy.leaf(object.dn)
    }

    // The root OU itself cannot be an alias. A named leaf is only
    // searchable as Base. OneLevel never includes the OU.
    fn follow(&self, entry: DirectoryEntry<'_>) -> Result<bool, Denial> {
        let object = entry.object;
        if !entry.visible || object.tenant_id != self.tenant_id || object.object_id <= 0 {
            return Err(OutOfScope);
        }
        let finding = self.search.scope == LdapSearchScope::Base;
        if finding && !object.dn.eq_ignore_ascii_case(&self.search.base) {
            return Err(OutOfScope);
        }
        if object.dn.eq_ignore_ascii_case(self.policy.base_dn) {
            if entry.target.is_some() || self.search.scope == LdapSearchScope::OneLevel {
                return Err(OutOfScope);
            }
            return Ok(false);
        }
        self.policy.leaf(object.dn)?;
        Ok(match self.search.aliases {
            LdapDerefAliases::Never => false,
            LdapDerefAliases::FindingBaseObj => finding,
            LdapDerefAliases::InSearching => !finding,
            LdapDerefAliases::Always => true,
        })
    }

    /// Check one candidate before projection. Lookup must be a local,
    /// single-row read from the same snapshot, without implicit traversal.
    /// Never fall back to a different entry on failure.
    pub fn resolve<'d>(
        &mut self,
        mut entry: DirectoryEntry<'d>,
        now: i64,
        mut lookup: impl FnMut(ObjectRef<'d>) -> Option<DirectoryEntry<'d>>,
    ) -> Result<Resolution, Denial> {
        if now < 0 || now < *self.last_now || now == i64::MAX {
            return Err(InvalidClock);
        }
        // An expired window cannot reopen or push the bind clock past its deadline.
        *self.last_now = now.min(self.deadline);
        if now >= self.deadline {
            return Err(TimeLimitExceeded);
        }
        if self.remaining <= 0 {
            return Err(SizeLimitExceeded);
        }
        if self.follow(entry)? && entry.target.is_some() {
            let mut seen = Vec::new();
            seen.try_reserve_exact(self.policy.max_hops)
                .map_err(|_| Unavailable)?;
            while let Some(target) = entry.target {
                if seen.len() >= self.policy.max_hops {
                    return Err(HopLimitExceeded);
                }
                self.check_object(target)?;
                seen.push(entry.object);
                if seen.iter().any(|prior| {
                    prior.object_id == target.object_id || prior.dn.eq_ignore_ascii_case(target.dn)
                }) {
                    return Err(LoopDetected);
                }
                entry = lookup(target).ok_or(OutOfScope)?;
                if !entry.visible
                    || entry.object.tenant_id != target.tenant_id
                    || entry.object.object_id != target.object_id
                    || !entry.object.dn.eq_ignore_ascii_case(target.dn)
                {
                    return Err(OutOfScope);
                }
            }
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(SizeLimitExceeded)?;
        Ok(if entry.target.is_some() {
            Resolution::KeepAlias
        } else {
            Resolution::Object {
                object_id: entry.object.object_id,
            }
        })
    }
}

// check_read_base already validated RFC 4514 syntax, per-value UTF-8,
// controls and bidi marks. Decode once for additional invisible characters.
// Never use decoded bytes for RDN boundaries or directory lookups.
fn check_text(dn: &str) -> Result<(), Denial> {
    if dn.len() > MAX_DN_BYTES {
        return Err(OutOfScope);
    }
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(dn.len())
        .map_err(|_| Unavailable)?;
    let mut input = dn.bytes();
    while let Some(byte) = input.next() {
        let value = if byte == b'\\' {
            let first = input.next().ok_or(OutOfScope)?;
            if first.is_ascii_hexdigit() {
                let pair = [first, input.next().ok_or(OutOfScope)?];
                let hex = std::str::from_utf8(&pair).map_err(|_| OutOfScope)?;
                u8::from_str_radix(hex, 16).map_err(|_| OutOfScope)?
            } else {
                first
            }
        } else {
            byte
        };
        decoded.push(value);
    }
    if std::str::from_utf8(&decoded)
        .map_err(|_| OutOfScope)?
        .chars()
        .any(|c| {
            (c.is_whitespace() && c != ' ')
                || matches!(c,
                    '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}'
                    | '\u{08e2}' | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
                    | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                    | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                    | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
                )
        })
    {
        return Err(OutOfScope);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::{LdapDerefAliases::*, LdapFilter, LdapSearchScope::*};

    #[derive(Eq, PartialEq)]
    struct Pin([u8; 32]);

    impl DnDigest for Pin {
        fn digest(bytes: &[u8]) -> Self {
            Self(bytes.try_into().unwrap())
        }

        fn zero() -> Self {
            Self([0; 32])
        }
    }

    type Guard = LdapDerefAliasBanGuard<'static, Pin>;
    const BINDING: Binding<Pin> = Binding {
        tenant_id: 7,
        generation: 3,
        bind_dn_hash: Pin([11; 32]),
    };
    const USER: Actor<'static> = Actor {
        id: 12,
        generation: 3,
        domain: Some(7),
        direct: true,
        admin: None,
    };
    const DOMAIN: &str = "dc=example,dc=test";
    const OU: &str = "ou=People,dc=example,dc=test";
    const OTHER: &str = "ou=Groups,dc=example,dc=test";
    const POLICY: Policy<'static> = Policy::new(DOMAIN, OU);
    const ENABLED: Policy<'static> = Policy {
        allow_dereference: true,
        ..POLICY
    };
    const A: ObjectRef<'static> = ObjectRef {
        tenant_id: 7,
        object_id: 1,
        dn: r"cn=first\, leaf,ou=People,dc=example,dc=test",
    };
    const B: ObjectRef<'static> = ObjectRef {
        object_id: 2,
        dn: "uid=next,OU=People,DC=example,dc=test",
        ..A
    };
    const ALIAS: DirectoryEntry<'static> = DirectoryEntry {
        object: A,
        visible: true,
        target: Some(B),
    };

    fn plain(object: ObjectRef<'_>) -> DirectoryEntry<'_> {
        DirectoryEntry {
            object,
            visible: true,
            target: None,
        }
    }

    fn guard() -> Guard {
        Guard::bind(BINDING, USER, ENABLED).unwrap()
    }

    fn live(policy: Policy<'_>) -> Live<'_, Pin> {
        Live {
            binding: &BINDING,
            evidence: Evidence::default(),
            quarantined: false,
            policy,
        }
    }

    fn search() -> LdapSearchRequest {
        LdapSearchRequest {
            base: OU.into(),
            scope: Subtree,
            aliases: Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("cn".into()),
            attrs: vec![],
        }
    }

    fn request(search: &LdapSearchRequest) -> Request<'_, Pin> {
        Request {
            binding: &BINDING,
            search,
        }
    }

    fn admit<'s>(
        g: &'s mut Guard,
        search: &'s LdapSearchRequest,
        policy: Policy<'_>,
        now: i64,
    ) -> Result<SearchWindow<'s>, Denial> {
        g.admit_as(request(search), live(policy), || Some(USER), now)
    }

    #[test]
    fn binding_precedes_every_latch_and_abort_upgrades_revocation() {
        let revoked = Evidence {
            revoked: true,
            aborted: false,
        };
        let both = Evidence {
            aborted: true,
            ..revoked
        };
        let bad = Policy {
            allowed_scopes: 0,
            ..POLICY
        };
        let s = search();
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin::zero(),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::bind(binding, USER, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
            Binding {
                bind_dn_hash: Pin([12; 32]),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let terminal = || Live {
                evidence: both,
                quarantined: true,
                ..live(bad)
            };
            let wrong = || Request {
                binding: &foreign,
                search: &s,
            };
            assert_eq!(
                g.admit(wrong(), terminal(), None, -1).err(),
                Some(BindingMismatch)
            );
            assert_eq!(
                g.admit(
                    request(&s),
                    Live {
                        binding: &foreign,
                        ..terminal()
                    },
                    None,
                    -1
                )
                .err(),
                Some(BindingMismatch)
            );
            assert_eq!(g.observe(&BINDING, Evidence::default()), Ok(()));
            assert_eq!(
                g.admit(
                    request(&s),
                    Live {
                        evidence: revoked,
                        ..terminal()
                    },
                    None,
                    i64::MAX
                )
                .err(),
                Some(Revoked)
            );
            assert_eq!(
                g.admit(wrong(), terminal(), None, -1).err(),
                Some(BindingMismatch)
            );
            assert_eq!(g.observe(&foreign, both), Err(BindingMismatch));
            assert_eq!(g.observe(&BINDING, Evidence::default()), Err(Revoked));
            assert_eq!(g.observe(&BINDING, both), Err(Aborted));
            assert_eq!(g.observe(&BINDING, revoked), Err(Aborted));
            assert_eq!(
                g.admit(request(&s), live(POLICY), None, -1).err(),
                Some(Aborted)
            );
            assert_eq!(guard().observe(&BINDING, both), Err(Aborted));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_request_checks() {
        let mut g = guard();
        let s = LdapSearchRequest {
            sizelimit: -1,
            ..search()
        };
        for actor in [
            None,
            Some(Actor { id: 0, ..USER }),
            Some(Actor { id: 13, ..USER }),
            Some(Actor {
                direct: false,
                ..USER
            }),
            Some(Actor {
                domain: None,
                ..USER
            }),
            Some(Actor {
                domain: Some(8),
                ..USER
            }),
            Some(Actor {
                generation: 0,
                ..USER
            }),
            Some(Actor {
                generation: 4,
                ..USER
            }),
        ] {
            let invalid = Live {
                quarantined: true,
                ..live(Policy {
                    max_hops: 0,
                    ..POLICY
                })
            };
            assert_eq!(
                g.admit_as(request(&s), invalid, || actor, -1).err(),
                Some(AccessDenied)
            );
        }
        assert!(g.held_floor == ENABLED);
        let quarantined = Live {
            quarantined: true,
            ..live(POLICY)
        };
        assert_eq!(
            g.admit_as(request(&s), quarantined, || Some(USER), 1).err(),
            Some(Quarantined)
        );
        assert!(admit(&mut g, &search(), ENABLED, 2).is_ok());
        assert!(!g.held_floor.allow_dereference);
    }

    #[test]
    fn permission_catalog_matches_admin_identity() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (_, entries) = table.split_once("= &[").unwrap();
        let (entries, _) = entries.split_once("];").unwrap();
        let expected: Vec<_> = PERM_CLASSES
            .iter()
            .map(|(name, classes)| format!("({name:?}, &{classes:?}),"))
            .collect();
        assert_eq!(
            entries.trim().lines().map(str::trim).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn admin_requires_one_tenant_role_and_exact_enforced_class() {
        let security = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        let permissions = BTreeSet::from(["users.read".into(), "compliance.read".into()]);
        let grant = Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        fn actor(admin: Admin<'_>) -> Actor<'_> {
            Actor {
                admin: Some(admin),
                ..USER
            }
        }
        let mut g = Guard::bind(BINDING, actor(grant), POLICY).unwrap();
        let s = search();
        assert!(g
            .admit_as(request(&s), live(POLICY), || Some(actor(grant)), 1)
            .is_ok());
        assert_eq!(admit(&mut g, &s, POLICY, 1).err(), Some(AccessDenied));
        assert_eq!(
            guard()
                .admit_as(request(&s), live(POLICY), || Some(actor(grant)), 1)
                .err(),
            Some(AccessDenied)
        );
        for admin in [
            Admin { id: 13, ..grant },
            Admin {
                generation: 4,
                ..grant
            },
            Admin {
                admin_scope: None,
                ..grant
            },
            Admin {
                admin_scope: Some(8),
                ..grant
            },
            Admin { roles: 0, ..grant },
            Admin { roles: 2, ..grant },
            Admin {
                unconfined: false,
                ..grant
            },
            Admin {
                global: true,
                ..grant
            },
            Admin {
                classes: None,
                ..grant
            },
            Admin {
                classes: Some(&mixed),
                ..grant
            },
        ] {
            assert_eq!(
                g.admit_as(request(&s), live(POLICY), || Some(actor(admin)), -1)
                    .err(),
                Some(AccessDenied)
            );
        }
        for extra in [
            "users.impersonate",
            "users.read.more",
            "users.*",
            "audit.read",
            "system.config",
        ] {
            let permissions = BTreeSet::from(["users.read".into(), extra.into()]);
            let bad = Admin {
                permissions: &permissions,
                ..grant
            };
            assert_eq!(actor(bad).authorize(7, 3), Err(AccessDenied));
        }
        let missing = BTreeSet::from(["compliance.read".into()]);
        assert_eq!(
            actor(Admin {
                permissions: &missing,
                ..grant
            })
            .authorize(7, 3),
            Err(AccessDenied)
        );
    }

    #[test]
    fn restrictive_floor_survives_rejected_request_and_stale_looser_policy() {
        let mut g = guard();
        let tight = Policy {
            allowed_scopes: ONE_LEVEL | SUBTREE,
            max_entries: 2,
            max_seconds: 3,
            max_hops: 1,
            ..POLICY
        };
        let mut s = search();
        s.aliases = Always;
        assert_eq!(admit(&mut g, &s, tight, 1).err(), Some(DerefDenied));
        for aliases in [FindingBaseObj, InSearching, Always] {
            s.aliases = aliases;
            assert_eq!(admit(&mut g, &s, ENABLED, 2).err(), Some(DerefDenied));
        }
        s.aliases = Never;
        s.scope = Base;
        assert_eq!(admit(&mut g, &s, ENABLED, 2).err(), Some(OutOfScope));
        s.scope = Subtree;
        s.sizelimit = 3;
        assert_eq!(admit(&mut g, &s, ENABLED, 2).err(), Some(SizeLimitExceeded));
        s.sizelimit = 2;
        s.timelimit = 4;
        assert_eq!(admit(&mut g, &s, ENABLED, 2).err(), Some(TimeLimitExceeded));
        s.timelimit = 0;
        let window = admit(&mut g, &s, ENABLED, 2).unwrap();
        assert_eq!((window.remaining(), window.deadline()), (2, 5));
        assert!(g.held_floor == tight);
        let narrower = Policy {
            allowed_scopes: BASE | SUBTREE,
            ..ENABLED
        };
        assert!(admit(&mut g, &s, narrower, 3).is_ok());
        assert!(
            g.held_floor
                == Policy {
                    allowed_scopes: SUBTREE,
                    ..tight
                }
        );
    }

    #[test]
    fn disjoint_scopes_reject_atomically_before_clock_or_floor_changes() {
        let mut g = guard();
        let s = search();
        let first = Policy {
            allowed_scopes: SUBTREE,
            ..ENABLED
        };
        assert!(admit(&mut g, &s, first, 5).is_ok());
        let disjoint = Policy {
            allowed_scopes: BASE | ONE_LEVEL,
            max_entries: 1,
            max_seconds: 1,
            max_hops: 1,
            ..POLICY
        };
        assert!(disjoint.validate().is_ok());
        assert_eq!(admit(&mut g, &s, disjoint, 900).err(), Some(InvalidPolicy));
        assert_eq!(g.last_now, 5);
        assert!(g.held_floor == first);
        let s = LdapSearchRequest {
            aliases: Always,
            ..s
        };
        assert!(admit(&mut g, &s, ENABLED, 6).is_ok());
    }

    #[test]
    fn bad_policy_or_clock_cannot_poison_the_bind() {
        let mut g = guard();
        let s = search();
        assert!(admit(&mut g, &s, ENABLED, 0).is_ok());
        assert!(admit(&mut g, &s, ENABLED, 4).is_ok());
        for policy in [
            Policy {
                allowed_scopes: 0,
                ..POLICY
            },
            Policy {
                allowed_scopes: 8 | SUBTREE,
                ..POLICY
            },
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: usize::MAX,
                ..POLICY
            },
            Policy {
                max_seconds: 0,
                ..POLICY
            },
            Policy {
                max_seconds: i32::MAX,
                ..POLICY
            },
            Policy {
                max_entries: -1,
                ..POLICY
            },
            Policy {
                max_entries: i32::MAX,
                ..POLICY
            },
            Policy {
                base_dn: DOMAIN,
                ..POLICY
            },
            Policy {
                base_dn: A.dn,
                ..POLICY
            },
            Policy {
                base_dn: OTHER,
                ..POLICY
            },
            Policy {
                domain: "dc=other,dc=test",
                ..POLICY
            },
        ] {
            assert_eq!(admit(&mut g, &s, policy, 500).err(), Some(InvalidPolicy));
        }
        for now in [-1, 3, i64::MAX, i64::MAX - 1] {
            assert_eq!(admit(&mut g, &s, POLICY, now).err(), Some(InvalidClock));
        }
        assert!(g.held_floor == ENABLED);
        assert_eq!(g.last_now, 4);
        assert!(admit(&mut g, &s, ENABLED, 4).is_ok());
    }

    #[test]
    fn ban_applies_even_when_the_mode_would_not_follow_in_this_phase() {
        for (base, scope) in [(A.dn, Base), (OU, Base), (OU, OneLevel), (OU, Subtree)] {
            for aliases in [Always, InSearching, FindingBaseObj] {
                let mut g = Guard::bind(BINDING, USER, POLICY).unwrap();
                let s = LdapSearchRequest {
                    base: base.into(),
                    scope: scope.clone(),
                    aliases,
                    ..search()
                };
                assert_eq!(admit(&mut g, &s, ENABLED, 0).err(), Some(DerefDenied));
            }
        }
        let mut g = guard();
        let s = search();
        let mut window = admit(&mut g, &s, POLICY, 0).unwrap();
        let alias = DirectoryEntry {
            target: Some(ObjectRef { tenant_id: 8, ..B }),
            ..ALIAS
        };
        assert_eq!(
            window.resolve(alias, 1, |_| panic!("unexpected lookup")),
            Ok(Resolution::KeepAlias)
        );
    }

    #[test]
    fn explicitly_allowed_modes_only_follow_in_their_own_phase() {
        for (aliases, finding, searching) in [
            (Never, false, false),
            (InSearching, false, true),
            (FindingBaseObj, true, false),
            (Always, true, true),
        ] {
            for (base, scope, follow) in [
                (A.dn, Base, finding),
                (OU, OneLevel, searching),
                (OU, Subtree, searching),
            ] {
                let s = LdapSearchRequest {
                    base: base.into(),
                    scope,
                    aliases: aliases.clone(),
                    ..search()
                };
                let mut g = guard();
                let mut window = admit(&mut g, &s, ENABLED, 1).unwrap();
                let mut calls = 0;
                let result = window.resolve(ALIAS, 1, |obj| {
                    calls += 1;
                    Some(plain(obj))
                });
                assert_eq!(calls, usize::from(follow));
                assert_eq!(
                    result,
                    Ok(if follow {
                        Resolution::Object { object_id: 2 }
                    } else {
                        Resolution::KeepAlias
                    })
                );
                assert_eq!(
                    format!("{result:?}"),
                    if follow {
                        "Ok(Object(..))"
                    } else {
                        "Ok(KeepAlias)"
                    }
                );
            }
        }
    }

    #[test]
    fn subtree_fence_checks_both_wire_name_and_directory_rows() {
        let mut g = guard();
        for (base, scope) in [
            ("", Base),
            (DOMAIN, Subtree),
            (OTHER, OneLevel),
            ("cn=x,ou=Groups,dc=example,dc=test", Base),
            (r"cn=x\,ou=People,ou=Groups,dc=example,dc=test", Base),
            ("cn=x,ou=People,dc=other,dc=test", Base),
            ("cn=x,ou=nested,ou=People,dc=example,dc=test", Base),
            (OU, Children),
            (A.dn, Subtree),
            (A.dn, OneLevel),
        ] {
            let s = LdapSearchRequest {
                base: base.into(),
                scope,
                ..search()
            };
            assert_eq!(admit(&mut g, &s, POLICY, 1).err(), Some(OutOfScope));
        }
        let root = ObjectRef { dn: OU, ..A };
        for (base, scope, outside) in [(OU, OneLevel, root), (OU, Base, A), (A.dn, Base, B)] {
            let s = LdapSearchRequest {
                base: base.into(),
                scope,
                ..search()
            };
            let mut w = admit(&mut g, &s, POLICY, 1).unwrap();
            assert_eq!(w.resolve(plain(outside), 1, |_| None), Err(OutOfScope));
        }
        let s = search();
        let mut w = admit(&mut g, &s, POLICY, 1).unwrap();
        assert!(w.resolve(plain(root), 1, |_| None).is_ok());
        for entry in [
            DirectoryEntry {
                object: root,
                ..ALIAS
            },
            DirectoryEntry {
                visible: false,
                ..ALIAS
            },
            plain(ObjectRef { tenant_id: 8, ..A }),
            plain(ObjectRef { object_id: 0, ..A }),
            plain(ObjectRef { dn: OTHER, ..A }),
        ] {
            assert_eq!(w.resolve(entry, 1, |_| None), Err(OutOfScope));
        }
    }

    #[test]
    fn invalid_targets_never_trigger_lookup_and_rows_cannot_be_swapped() {
        let mut g = guard();
        let s = LdapSearchRequest {
            aliases: Always,
            ..search()
        };
        let mut w = admit(&mut g, &s, ENABLED, 1).unwrap();
        for target in [
            ObjectRef { tenant_id: 8, ..B },
            ObjectRef { object_id: 0, ..B },
            ObjectRef {
                dn: "cn=next,ou=Groups,dc=example,dc=test",
                ..B
            },
            ObjectRef {
                dn: "cn=next,ou=People,dc=other,dc=test",
                ..B
            },
            ObjectRef { dn: OU, ..B },
        ] {
            let alias = DirectoryEntry {
                target: Some(target),
                ..ALIAS
            };
            assert_eq!(
                w.resolve(alias, 1, |_| panic!("unexpected lookup")),
                Err(OutOfScope)
            );
        }
        for row in [
            None,
            Some(DirectoryEntry {
                visible: false,
                ..plain(B)
            }),
            Some(plain(ObjectRef { tenant_id: 8, ..B })),
            Some(plain(ObjectRef { object_id: 3, ..B })),
            Some(plain(ObjectRef { dn: A.dn, ..B })),
        ] {
            assert_eq!(w.resolve(ALIAS, 1, |_| row), Err(OutOfScope));
        }
        assert_eq!(
            w.resolve(ALIAS, 1, |_| Some(DirectoryEntry {
                object: B,
                target: Some(A),
                visible: true
            })),
            Err(LoopDetected)
        );
        assert_eq!(w.remaining(), MAX_SIZE_LIMIT);
        let tight = Policy {
            max_hops: 1,
            ..ENABLED
        };
        assert!(admit(&mut g, &s, tight, 1).is_ok());
        let mut w = admit(&mut g, &s, ENABLED, 1).unwrap();
        assert_eq!(
            w.resolve(ALIAS, 1, |_| Some(DirectoryEntry { object: B, ..ALIAS })),
            Err(HopLimitExceeded)
        );
    }

    #[test]
    fn raw_and_hex_escaped_invisible_values_fail_for_bases_and_links() {
        let mut g = guard();
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{3000}',
        ] {
            let escaped: String = c
                .to_string()
                .bytes()
                .map(|b| format!("\\{b:02X}"))
                .collect();
            for text in [c.to_string(), escaped] {
                let dn = format!("cn=x{text}y,{OU}");
                let s = LdapSearchRequest {
                    base: dn.clone(),
                    scope: Base,
                    ..search()
                };
                assert_eq!(admit(&mut g, &s, ENABLED, 1).err(), Some(OutOfScope));
                let s = LdapSearchRequest {
                    aliases: Always,
                    ..search()
                };
                let mut w = admit(&mut g, &s, ENABLED, 1).unwrap();
                let entry = DirectoryEntry {
                    target: Some(ObjectRef { dn: &dn, ..B }),
                    ..ALIAS
                };
                assert_eq!(
                    w.resolve(entry, 1, |_| panic!("unexpected lookup")),
                    Err(OutOfScope)
                );
            }
        }
    }

    #[test]
    fn client_caps_and_exclusive_deadline_are_enforced() {
        let mut g = guard();
        let mut s = search();
        s.sizelimit = -1;
        assert_eq!(admit(&mut g, &s, POLICY, 1).err(), Some(SizeLimitExceeded));
        s.sizelimit = 1;
        s.timelimit = -1;
        assert_eq!(admit(&mut g, &s, POLICY, 1).err(), Some(TimeLimitExceeded));
        s.timelimit = 2;
        let mut w = admit(&mut g, &s, POLICY, 5).unwrap();
        assert_eq!((w.remaining(), w.deadline()), (1, 7));
        for now in [-1, 4, i64::MAX] {
            assert_eq!(w.resolve(plain(A), now, |_| None), Err(InvalidClock));
        }
        assert!(w.resolve(plain(A), 6, |_| None).is_ok());
        assert_eq!(w.resolve(plain(B), 6, |_| None), Err(SizeLimitExceeded));
        assert_eq!(w.resolve(plain(B), 7, |_| None), Err(TimeLimitExceeded));
        assert_eq!(admit(&mut g, &s, POLICY, 6).err(), Some(InvalidClock));
    }
}
