//! RFC 4511 search guard for one authenticated GAL search in one public OU.
//! Serialize observations and reads. Use a single authorized snapshot, a
//! bounded tenant admission permit and a fresh guard per search. Drop it on
//! rebind, disconnect or error. The listener remains unwired.
//!
//! The directory supplies canonical names, stable IDs and visibility. Apply
//! filter and attribute ACLs separately. Never project aliasedObjectName,
//! retry a failed chain as a plain entry, or log directory or binding data.
#![forbid(unsafe_code)]

pub use crate::deref_alias_policy_guard::{DirectoryEntry, ObjectRef, Resolution};
use crate::dn_depth_guard::MAX_DN_BYTES;
pub use crate::ldap_filter_depth_cap_guard::{Binding, State};
use crate::modify_dn_scope_guard::check_read_base;
pub use crate::search_timeout_guard::{MAX_SIZE_LIMIT, MAX_TIME_LIMIT_SECONDS};
use ldap3_proto::proto::{LdapDerefAliases, LdapSearchRequest, LdapSearchScope};
use setjoin_authz::principals::UserPrincipal;
use Denial::*;

pub const MAX_HOPS: usize = 4;

/// Internal reasons only. Return generic wire errors with an empty matched DN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    AccessDenied,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidClock,
    OutOfScope,
    DerefDenied,
    LoopDetected,
    HopLimitExceeded,
    SizeLimitExceeded,
    TimeLimitExceeded,
    Unavailable,
}

/// The host supplies SHA-256 with constant-time equality. Define a digest
/// type with ldap_dn_digest! in the host (sha2 0.10 with digest/mac enabled).
pub trait DnDigest: Eq {
    fn digest(canonical: &[u8]) -> Self;
    fn zero() -> Self;
}

#[macro_export]
macro_rules! ldap_dn_digest {
    ($name:ident) => {
        #[derive(PartialEq, Eq)]
        struct $name(::sha2::digest::CtOutput<::sha2::Sha256>);

        impl $crate::ldap_deref_alias_cap_guard::DnDigest for $name {
            fn digest(canonical: &[u8]) -> Self {
                use ::sha2::{digest::CtOutput, Digest as _, Sha256};
                Self(CtOutput::new(Sha256::digest(canonical)))
            }

            fn zero() -> Self {
                Self(::sha2::digest::CtOutput::new([0; 32].into()))
            }
        }
    };
}

/// Independently authorized DC naming context and full public OU base.
/// Each alias mode requires its own explicit grant.
#[derive(Clone)]
pub struct Policy<'a> {
    pub domain: &'a str,
    pub base_dn: &'a str,
    pub max_scope: LdapSearchScope,
    pub allow_in_searching: bool,
    pub allow_finding_base_obj: bool,
    pub allow_always: bool,
    pub max_hops: usize,
    pub max_entries: i32,
    pub max_seconds: i32,
}

impl<'a> Policy<'a> {
    pub fn new(domain: &'a str, base_dn: &'a str) -> Self {
        Self {
            domain,
            base_dn,
            max_scope: LdapSearchScope::Subtree,
            allow_in_searching: false,
            allow_finding_base_obj: false,
            allow_always: false,
            max_hops: MAX_HOPS,
            max_entries: MAX_SIZE_LIMIT,
            max_seconds: 30,
        }
    }

    fn validate(&self, ceiling: &Self) -> Result<(), Denial> {
        if self.domain.len() > MAX_DN_BYTES
            || self.base_dn.len() > MAX_DN_BYTES
            || !(1..=ceiling.max_hops).contains(&self.max_hops)
            || !(1..=ceiling.max_entries).contains(&self.max_entries)
            || !(1..=ceiling.max_seconds).contains(&self.max_seconds)
            || self.max_scope > ceiling.max_scope
            || (self.allow_in_searching && !ceiling.allow_in_searching)
            || (self.allow_finding_base_obj && !ceiling.allow_finding_base_obj)
            || (self.allow_always && !ceiling.allow_always)
            || !self.domain.eq_ignore_ascii_case(ceiling.domain)
            || !self.base_dn.eq_ignore_ascii_case(ceiling.base_dn)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn permits(&self, scope: &LdapSearchScope, aliases: &LdapDerefAliases) -> Result<(), Denial> {
        if scope > &self.max_scope {
            return Err(OutOfScope);
        }
        match aliases {
            LdapDerefAliases::Never => Ok(()),
            LdapDerefAliases::InSearching if self.allow_in_searching => Ok(()),
            LdapDerefAliases::FindingBaseObj if self.allow_finding_base_obj => Ok(()),
            LdapDerefAliases::Always if self.allow_always => Ok(()),
            _ => Err(DerefDenied),
        }
    }

    // The shared validator proves syntax, depth, DC identity and that only
    // the leaf can contain escapes. Compare literal RDNs from the DC end.
    fn leaf<D: DnDigest>(&self, dn: &str) -> Result<D, Denial> {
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
        canonical_digest(dn)
    }
}

/// Current evidence for this exact search, from the server.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: &'a Policy<'a>,
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<i64, Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(binding.tenant_id)
            || self.generation != binding.generation
        {
            return Err(AccessDenied);
        }
        Ok(self.id)
    }
}

fn active(state: State) -> Result<(), Denial> {
    match state {
        State::Active => Ok(()),
        State::Revoked => Err(Revoked),
        State::Aborted => Err(Aborted),
    }
}

/// Zero omits a client limit. A positive limit must fit the tenant budget.
fn limit(request: i32, cap: i32, reason: Denial) -> Result<i32, Denial> {
    match request {
        0 => Ok(cap),
        n if (1..=cap).contains(&n) => Ok(n),
        _ => Err(reason),
    }
}

pub struct LdapDerefAliasCapGuard<'a, D: DnDigest> {
    binding: Binding,
    user_id: i64,
    ceiling: &'a Policy<'a>,
    terminal: Option<Denial>,
    scope: LdapSearchScope,
    aliases: LdapDerefAliases,
    base_leaf: Option<D>,
    started: i64,
    last_now: i64,
    deadline: i64,
    size: i32,
    entries: i32,
}

impl<'a, D: DnDigest> LdapDerefAliasCapGuard<'a, D> {
    /// Admit before dispatch. The first policy is the search ceiling.
    /// Supply monotonic seconds throughout the search.
    pub fn new(
        live: Live<'a>,
        user: &UserPrincipal,
        request: &LdapSearchRequest,
        now: i64,
    ) -> Result<Self, Denial> {
        Self::start(live, user, request, now)
    }

    fn start(
        live: Live<'a>,
        user: impl Into<Actor>,
        request: &LdapSearchRequest,
        now: i64,
    ) -> Result<Self, Denial> {
        let Live {
            binding,
            state,
            policy,
        } = live;
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == 0 {
            return Err(InvalidBinding);
        }
        active(state)?;
        let user_id = user.into().require_direct_user(binding)?;
        if now < 0 || now == i64::MAX {
            return Err(InvalidClock);
        }
        policy.validate(&Policy {
            allow_in_searching: true,
            allow_finding_base_obj: true,
            allow_always: true,
            max_seconds: MAX_TIME_LIMIT_SECONDS,
            ..Policy::new(policy.domain, policy.base_dn)
        })?;
        policy.permits(&request.scope, &request.aliases)?;
        let size = limit(request.sizelimit, policy.max_entries, SizeLimitExceeded)?;
        let seconds = limit(request.timelimit, policy.max_seconds, TimeLimitExceeded)?;
        let deadline = now.checked_add(i64::from(seconds)).ok_or(InvalidClock)?;
        check_read_base(policy.domain, policy.base_dn).map_err(|_| InvalidPolicy)?;
        if !policy
            .base_dn
            .split_once('=')
            .is_some_and(|(key, _)| key.eq_ignore_ascii_case("ou"))
        {
            return Err(InvalidPolicy);
        }
        let base_leaf = if request.base.eq_ignore_ascii_case(policy.base_dn) {
            None
        } else if request.scope == LdapSearchScope::Base {
            Some(policy.leaf(&request.base)?)
        } else {
            return Err(OutOfScope);
        };
        Ok(Self {
            binding,
            user_id,
            ceiling: policy,
            terminal: None,
            scope: request.scope.clone(),
            aliases: request.aliases.clone(),
            base_leaf,
            started: now,
            last_now: now,
            deadline,
            size,
            entries: 0,
        })
    }

    /// Call even without a principal, policy or clock. Foreign evidence
    /// cannot set or discover the first terminal cause.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if let Err(reason) = active(state) {
            self.terminal = Some(reason);
            return Err(reason);
        }
        Ok(())
    }

    /// Exclusive deadline for cancellation of outstanding directory I/O.
    pub fn deadline(&self) -> i64 {
        self.deadline
    }

    fn check(
        &mut self,
        live: Live<'_>,
        user: Option<impl Into<Actor>>,
        now: i64,
        hops: usize,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if user
            .ok_or(AccessDenied)?
            .into()
            .require_direct_user(self.binding)?
            != self.user_id
        {
            return Err(AccessDenied);
        }
        let policy = live.policy;
        policy.validate(self.ceiling)?;
        policy.permits(&self.scope, &self.aliases)?;
        if now < self.last_now || now == i64::MAX {
            return Err(InvalidClock);
        }
        let elapsed = now.checked_sub(self.started).ok_or(InvalidClock)?;
        if now >= self.deadline || elapsed >= i64::from(policy.max_seconds) {
            self.terminal = Some(TimeLimitExceeded);
            return Err(TimeLimitExceeded);
        }
        if self.entries >= self.size
            || self.entries >= policy.max_entries
            || (self.scope == LdapSearchScope::Base && self.entries != 0)
        {
            return Err(SizeLimitExceeded);
        }
        if hops > policy.max_hops {
            return Err(HopLimitExceeded);
        }
        Ok(())
    }

    // A named leaf is the base itself. For an OU search only its children
    // can be aliases, and the OU is never eligible in a one-level result.
    fn source(&self, entry: DirectoryEntry<'_>) -> Result<Option<D>, Denial> {
        let object = entry.object;
        if !entry.visible || object.tenant_id != self.binding.tenant_id || object.object_id <= 0 {
            return Err(OutOfScope);
        }
        if object.dn.eq_ignore_ascii_case(self.ceiling.base_dn) {
            if self.base_leaf.is_some()
                || self.scope == LdapSearchScope::OneLevel
                || entry.target.is_some()
            {
                return Err(OutOfScope);
            }
            return Ok(None);
        }
        let digest = self.ceiling.leaf::<D>(object.dn)?;
        let finding = self.scope == LdapSearchScope::Base;
        if finding && self.base_leaf.as_ref() != Some(&digest) {
            return Err(OutOfScope);
        }
        let follow = match self.aliases {
            LdapDerefAliases::Never => false,
            LdapDerefAliases::FindingBaseObj => finding,
            LdapDerefAliases::InSearching => !finding,
            LdapDerefAliases::Always => true,
        };
        Ok((follow && entry.target.is_some()).then_some(digest))
    }

    /// Charge one visible result on success. Read exactly one row per
    /// lookup without automatic alias chasing. Refresh evidence before the
    /// first step and after every lookup, including failed reads.
    pub fn resolve<'d, 'p>(
        &mut self,
        source: DirectoryEntry<'d>,
        lookup: impl FnMut(ObjectRef<'d>) -> Option<DirectoryEntry<'d>>,
        current: impl FnMut() -> (Live<'p>, Option<&'p UserPrincipal>, i64),
    ) -> Result<Resolution, Denial> {
        self.resolve_as(source, lookup, current)
    }

    fn resolve_as<'d, 'p, U: Into<Actor>>(
        &mut self,
        mut entry: DirectoryEntry<'d>,
        mut lookup: impl FnMut(ObjectRef<'d>) -> Option<DirectoryEntry<'d>>,
        mut current: impl FnMut() -> (Live<'p>, Option<U>, i64),
    ) -> Result<Resolution, Denial> {
        let (mut live, user, mut now) = current();
        self.check(live, user, now, 0)?;
        let total = self.entries.checked_add(1).ok_or(SizeLimitExceeded)?;
        let mut digest = self.source(entry)?;
        let mut seen = Vec::new();
        if digest.is_some() {
            seen.try_reserve_exact(MAX_HOPS).map_err(|_| Unavailable)?;
        }
        while let (Some(target), Some(prior)) = (entry.target, digest) {
            if seen.len() >= live.policy.max_hops {
                return Err(HopLimitExceeded);
            }
            if target.tenant_id != self.binding.tenant_id || target.object_id <= 0 {
                return Err(OutOfScope);
            }
            let next = self.ceiling.leaf::<D>(target.dn)?;
            seen.push((entry.object.object_id, prior));
            if seen.iter().fold(false, |found, (id, dn)| {
                found | (*id == target.object_id) | (*dn == next)
            }) {
                return Err(LoopDetected);
            }
            self.last_now = now;
            let row = lookup(target);
            let user;
            (live, user, now) = current();
            self.check(live, user, now, seen.len())?;
            entry = row.ok_or(OutOfScope)?;
            if !entry.visible
                || entry.object.tenant_id != target.tenant_id
                || entry.object.object_id != target.object_id
                || self.ceiling.leaf::<D>(entry.object.dn)? != next
            {
                return Err(OutOfScope);
            }
            digest = Some(next);
        }
        self.last_now = now;
        self.entries = total;
        Ok(if entry.target.is_some() {
            Resolution::KeepAlias
        } else {
            Resolution::Object {
                object_id: entry.object.object_id,
            }
        })
    }
}

// Only called on validated GAL leaves in the same literal OU. Decode once,
// fold ASCII and hash the full name. Never parse decoded commas as boundaries.
fn canonical_digest<D: DnDigest>(dn: &str) -> Result<D, Denial> {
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
        decoded.push(value.to_ascii_lowercase());
    }
    // check_read_base already rejects controls, bidi and zero-width marks.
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
    let digest = D::digest(&decoded);
    if digest == D::zero() {
        return Err(Unavailable);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::{LdapDerefAliases::*, LdapFilter, LdapSearchScope::*};
    use tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;

    // The host macro uses RustCrypto. Exercise the same SHA-256 digests
    // here through the existing TLS dependency.
    #[derive(PartialEq, Eq)]
    struct TestDigest([u8; 32]);

    impl DnDigest for TestDigest {
        fn digest(input: &[u8]) -> Self {
            let suite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
            let hash = suite.common.hash_provider.hash(input);
            Self(hash.as_ref().try_into().unwrap())
        }

        fn zero() -> Self {
            Self([0; 32])
        }
    }

    type Guard<'a> = LdapDerefAliasCapGuard<'a, TestDigest>;
    const BIND: Binding = Binding {
        tenant_id: 7,
        conn_id: 97341,
        generation: 2,
    };
    const USER: Actor = Actor {
        domain: Some(7),
        id: 41,
        generation: 2,
        direct: true,
    };
    const DOMAIN: &str = "dc=example,dc=test";
    const OU: &str = "ou=People,dc=example,dc=test";
    const A: ObjectRef<'static> = ObjectRef {
        tenant_id: 7,
        object_id: 1,
        dn: "cn=first,ou=People,dc=example,dc=test",
    };
    const B: ObjectRef<'static> = ObjectRef {
        object_id: 2,
        dn: r"cn=next\, leaf,ou=People,dc=example,dc=test",
        ..A
    };
    const ALIAS: DirectoryEntry<'static> = DirectoryEntry {
        object: A,
        visible: true,
        target: Some(B),
    };

    fn policy() -> Policy<'static> {
        Policy {
            allow_always: true,
            max_entries: 5,
            ..Policy::new(DOMAIN, OU)
        }
    }

    fn live<'a>(policy: &'a Policy<'a>) -> Live<'a> {
        Live {
            binding: BIND,
            state: State::Active,
            policy,
        }
    }

    fn request() -> LdapSearchRequest {
        LdapSearchRequest {
            base: OU.into(),
            scope: Subtree,
            aliases: Always,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("cn".into()),
            attrs: vec![],
        }
    }

    fn start<'a>(policy: &'a Policy<'a>) -> Guard<'a> {
        Guard::start(live(policy), USER, &request(), 10).unwrap()
    }

    fn unexpected(_: ObjectRef<'_>) -> Option<DirectoryEntry<'_>> {
        panic!("unexpected lookup")
    }

    fn plain(object: ObjectRef<'_>) -> DirectoryEntry<'_> {
        DirectoryEntry {
            object,
            visible: true,
            target: None,
        }
    }

    #[test]
    fn only_current_direct_user_of_nonzero_binding() {
        let p = policy();
        let mut guard = start(&p);
        for binding in [
            Binding {
                tenant_id: 0,
                ..BIND
            },
            Binding { conn_id: 0, ..BIND },
            Binding {
                generation: 0,
                ..BIND
            },
        ] {
            let invalid = Live {
                binding,
                ..live(&p)
            };
            assert_eq!(
                Guard::start(invalid, USER, &request(), 0).err(),
                Some(InvalidBinding)
            );
        }
        for user in [
            None,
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
                generation: 3,
                ..USER
            }),
            Some(Actor { id: 0, ..USER }),
            Some(Actor { id: 42, ..USER }),
            Some(Actor {
                direct: false,
                ..USER
            }),
        ] {
            assert_eq!(
                guard.resolve_as(ALIAS, unexpected, || (live(&p), user, 20)),
                Err(AccessDenied)
            );
        }
        assert_eq!((guard.entries, guard.last_now), (0, 10));
    }

    #[test]
    fn terminal_observation_precedes_auth_policy_clock_and_failed_lookup() {
        let p = policy();
        let invalid = Policy {
            max_hops: 5,
            ..policy()
        };
        for (state, reason) in [(State::Aborted, Aborted), (State::Revoked, Revoked)] {
            let mut guard = start(&p);
            let foreign = [
                Binding {
                    tenant_id: 8,
                    ..BIND
                },
                Binding { conn_id: 2, ..BIND },
                Binding {
                    generation: 3,
                    ..BIND
                },
            ];
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(BindingMismatch));
            }
            let terminal = Live {
                state,
                ..live(&invalid)
            };
            let mut samples = [(live(&p), Some(USER), 11), (terminal, None, -1)].into_iter();
            assert_eq!(
                guard.resolve_as(ALIAS, |_| None, || samples.next().unwrap()),
                Err(reason)
            );
            for binding in foreign {
                assert_eq!(guard.observe(binding, State::Active), Err(BindingMismatch));
            }
            assert_eq!(guard.observe(BIND, State::Active), Err(reason));
            assert_eq!(
                guard.resolve(ALIAS, unexpected, || (live(&p), None, i64::MAX)),
                Err(reason)
            );
            assert_eq!(guard.entries, 0);
            let mut other = start(&p);
            assert_eq!(other.observe(BIND, state), Err(reason));
            assert_eq!(other.observe(BIND, State::Revoked), Err(reason));
        }
    }

    #[test]
    fn tenant_defaults_to_never_and_grants_are_independent_and_phase_specific() {
        let default = Policy::new(DOMAIN, OU);
        for (aliases, finding, searching) in [
            (Never, false, false),
            (FindingBaseObj, true, false),
            (InSearching, false, true),
            (Always, true, true),
        ] {
            let mut req = LdapSearchRequest {
                aliases: aliases.clone(),
                ..request()
            };
            if aliases != Never {
                assert_eq!(
                    Guard::start(live(&default), USER, &req, 0).err(),
                    Some(DerefDenied)
                );
            }
            let p = Policy {
                allow_finding_base_obj: aliases == FindingBaseObj,
                allow_in_searching: aliases == InSearching,
                allow_always: aliases == Always,
                ..default.clone()
            };
            for (scope, base, follow) in [
                (Base, A.dn, finding),
                (OneLevel, OU, searching),
                (Subtree, OU, searching),
            ] {
                req.scope = scope;
                req.base = base.into();
                let mut guard = Guard::start(live(&p), USER, &req, 0).unwrap();
                let mut calls = 0;
                let result = guard.resolve_as(
                    ALIAS,
                    |object| {
                        calls += 1;
                        Some(plain(object))
                    },
                    || (live(&p), Some(USER), 0),
                );
                assert_eq!(calls, usize::from(follow));
                assert_eq!(
                    result,
                    Ok(if follow {
                        Resolution::Object { object_id: 2 }
                    } else {
                        Resolution::KeepAlias
                    })
                );
                assert_eq!(guard.entries, 1);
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
    fn scopes_and_source_are_bound_to_the_granted_window() {
        let p = Policy {
            max_scope: OneLevel,
            ..policy()
        };
        for (scope, base) in [
            (Children, OU),
            (Subtree, OU),
            (OneLevel, A.dn),
            (Base, DOMAIN),
            (Base, ""),
            (OneLevel, "ou=Groups,dc=example,dc=test"),
        ] {
            let req = LdapSearchRequest {
                scope,
                base: base.into(),
                ..request()
            };
            assert_eq!(
                Guard::start(live(&p), USER, &req, 1).err(),
                Some(OutOfScope)
            );
        }
        let root = ObjectRef { dn: OU, ..A };
        for (scope, base, outside) in [(OneLevel, OU, root), (Base, A.dn, B), (Base, OU, A)] {
            let req = LdapSearchRequest {
                scope,
                base: base.into(),
                ..request()
            };
            let mut guard = Guard::start(live(&p), USER, &req, 1).unwrap();
            assert_eq!(
                guard.resolve_as(plain(outside), unexpected, || (live(&p), Some(USER), 12)),
                Err(OutOfScope)
            );
            assert_eq!(guard.last_now, 1);
        }
        for object in [
            ObjectRef { tenant_id: 8, ..A },
            ObjectRef { object_id: 0, ..A },
        ] {
            let mut guard = Guard::start(
                live(&p),
                USER,
                &LdapSearchRequest {
                    scope: OneLevel,
                    ..request()
                },
                1,
            )
            .unwrap();
            assert_eq!(
                guard.resolve_as(DirectoryEntry { object, ..ALIAS }, unexpected, || (
                    live(&p),
                    Some(USER),
                    1
                )),
                Err(OutOfScope)
            );
        }
    }

    #[test]
    fn invalid_ceiling_and_live_widening_never_advance_clock() {
        let p = policy();
        let mut guard = start(&p);
        for invalid in [
            Policy {
                max_hops: 0,
                ..policy()
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..policy()
            },
            Policy {
                max_entries: 0,
                ..policy()
            },
            Policy {
                max_entries: MAX_SIZE_LIMIT + 1,
                ..policy()
            },
            Policy {
                max_seconds: 0,
                ..policy()
            },
            Policy {
                max_seconds: MAX_TIME_LIMIT_SECONDS + 1,
                ..policy()
            },
            Policy {
                max_scope: Children,
                ..policy()
            },
            Policy {
                domain: "dc=other",
                ..policy()
            },
            Policy {
                base_dn: DOMAIN,
                ..policy()
            },
            Policy {
                base_dn: A.dn,
                ..policy()
            },
        ] {
            assert_eq!(
                Guard::start(live(&invalid), USER, &request(), 10).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                guard.resolve_as(ALIAS, unexpected, || (live(&invalid), Some(USER), 35)),
                Err(InvalidPolicy)
            );
        }
        for wider in [
            Policy {
                max_entries: 6,
                ..policy()
            },
            Policy {
                max_seconds: 31,
                ..policy()
            },
            Policy {
                allow_in_searching: true,
                ..policy()
            },
            Policy {
                base_dn: "ou=Groups,dc=example,dc=test",
                ..policy()
            },
        ] {
            assert_eq!(
                guard.resolve_as(ALIAS, unexpected, || (live(&wider), Some(USER), 35)),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.resolve_as(ALIAS, unexpected, || (live(&p), Some(USER), now)),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 10);
        assert!(guard
            .resolve_as(plain(A), unexpected, || (live(&p), Some(USER), 11))
            .is_ok());
    }

    #[test]
    fn rejects_signed_and_oversized_requests_and_overflow() {
        let p = policy();
        for now in [-1, i64::MAX - 29, i64::MAX] {
            assert_eq!(
                Guard::start(live(&p), USER, &request(), now).err(),
                Some(InvalidClock)
            );
        }
        for (sizelimit, timelimit, reason) in [
            (-1, 0, SizeLimitExceeded),
            (6, 0, SizeLimitExceeded),
            (0, -1, TimeLimitExceeded),
            (0, 31, TimeLimitExceeded),
        ] {
            let req = LdapSearchRequest {
                sizelimit,
                timelimit,
                ..request()
            };
            assert_eq!(Guard::start(live(&p), USER, &req, 0).err(), Some(reason));
        }
    }

    #[test]
    fn result_budget_is_search_wide_and_deadline_is_exclusive() {
        let p = Policy {
            max_entries: 2,
            max_seconds: 3,
            ..policy()
        };
        for limit in [0, 1, 2] {
            let req = LdapSearchRequest {
                sizelimit: limit,
                timelimit: limit,
                ..request()
            };
            let mut guard = Guard::start(live(&p), USER, &req, 10).unwrap();
            let deadline = if limit == 0 {
                13
            } else {
                10 + i64::from(limit)
            };
            assert_eq!(guard.deadline(), deadline);
            for _ in 0..if limit == 1 { 1 } else { 2 } {
                assert!(guard
                    .resolve_as(
                        ALIAS,
                        |target| Some(plain(target)),
                        || (live(&p), Some(USER), deadline - 1)
                    )
                    .is_ok());
            }
            assert_eq!(
                guard.resolve_as(ALIAS, unexpected, || (live(&p), Some(USER), deadline - 1)),
                Err(SizeLimitExceeded)
            );
            let mut guard = Guard::start(live(&p), USER, &req, 10).unwrap();
            let mut times = [10, deadline].into_iter();
            assert_eq!(
                guard.resolve_as(
                    ALIAS,
                    |target| Some(plain(target)),
                    || (live(&p), Some(USER), times.next().unwrap())
                ),
                Err(TimeLimitExceeded)
            );
            assert_eq!(guard.entries, 0);
            assert_eq!(
                guard.resolve_as(ALIAS, unexpected, || (live(&p), Some(USER), 10)),
                Err(TimeLimitExceeded)
            );
        }
    }

    #[test]
    fn self_and_longer_loops_by_id_or_decoded_name_stop_before_lookup() {
        let p = policy();
        let mut guard = start(&p);
        let current = || (live(&p), Some(USER), 11);
        let direct = DirectoryEntry {
            target: Some(A),
            ..ALIAS
        };
        assert_eq!(
            guard.resolve_as(direct, unexpected, current),
            Err(LoopDetected)
        );
        for back in [
            A,
            ObjectRef {
                object_id: A.object_id,
                dn: "cn=other,ou=People,dc=example,dc=test",
                ..A
            },
            ObjectRef {
                object_id: 3,
                dn: r"CN=\46IRST,OU=PEOPLE,DC=EXAMPLE,DC=TEST",
                ..A
            },
            ObjectRef {
                object_id: 4,
                dn: r"cn=next\2c leaf,OU=People,DC=example,dc=test",
                ..A
            },
        ] {
            let mut calls = 0;
            let result = guard.resolve_as(
                ALIAS,
                |object| {
                    calls += 1;
                    Some(DirectoryEntry {
                        object,
                        target: Some(back),
                        visible: true,
                    })
                },
                current,
            );
            assert_eq!(calls, 1);
            assert_eq!(result, Err(LoopDetected));
        }
        assert_eq!(guard.entries, 0);
    }

    #[test]
    fn checks_every_link_before_lookup_and_refuses_substituted_rows() {
        let p = policy();
        let mut guard = start(&p);
        let current = || (live(&p), Some(USER), 11);
        for target in [
            ObjectRef { tenant_id: 8, ..B },
            ObjectRef { object_id: 0, ..B },
            ObjectRef { dn: OU, ..B },
            ObjectRef {
                dn: "cn=x,ou=Groups,dc=example,dc=test",
                ..B
            },
            ObjectRef {
                dn: "cn=x,ou=People,dc=other,dc=test",
                ..B
            },
            ObjectRef {
                dn: r"cn=x\,ou=People,dc=example,dc=test",
                ..B
            },
            ObjectRef {
                dn: r"cn=x\,ou=People,ou=Groups,dc=example,dc=test",
                ..B
            },
            ObjectRef {
                dn: "cn=x+uid=y,ou=People,dc=example,dc=test",
                ..B
            },
        ] {
            let entry = DirectoryEntry {
                target: Some(target),
                ..ALIAS
            };
            assert_eq!(
                guard.resolve_as(entry, unexpected, current),
                Err(OutOfScope)
            );
            let mut calls = 0;
            let result = guard.resolve_as(
                ALIAS,
                |object| {
                    calls += 1;
                    Some(DirectoryEntry { object, ..entry })
                },
                current,
            );
            assert_eq!(result, Err(OutOfScope));
            assert_eq!(calls, 1);
        }
        for returned in [
            None,
            Some(DirectoryEntry {
                visible: false,
                ..plain(B)
            }),
            Some(plain(ObjectRef { tenant_id: 8, ..B })),
            Some(plain(ObjectRef { object_id: 3, ..B })),
            Some(plain(ObjectRef { dn: A.dn, ..B })),
        ] {
            let result = guard.resolve_as(ALIAS, |_| returned, current);
            assert_eq!(format!("{result:?}"), "Err(OutOfScope)");
        }
        assert_eq!(guard.entries, 0);
    }

    #[test]
    fn invalid_text_and_zero_digests_are_not_visited() {
        let p = policy();
        let mut guard = start(&p);
        let oversized = "x".repeat(MAX_DN_BYTES);
        for bad in [
            oversized.as_str(),
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{034f}",
            "\u{202e}",
            "\u{200b}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            r"\0C",
            r"\E1\85\9F",
            r"\EF\B8\8F",
            r"\F3\A0\84\80",
            r"\00",
        ] {
            let dn = format!("cn=x{bad},{OU}");
            let target = ObjectRef { dn: &dn, ..B };
            let entry = DirectoryEntry {
                target: Some(target),
                ..ALIAS
            };
            assert_eq!(
                guard.resolve_as(entry, unexpected, || (live(&p), Some(USER), 11)),
                Err(OutOfScope)
            );
        }
        #[derive(PartialEq, Eq)]
        struct Zero;
        impl DnDigest for Zero {
            fn digest(_: &[u8]) -> Self {
                Self
            }
            fn zero() -> Self {
                Self
            }
        }
        let mut broken =
            LdapDerefAliasCapGuard::<Zero>::start(live(&p), USER, &request(), 10).unwrap();
        assert_eq!(
            broken.resolve_as(ALIAS, unexpected, || (live(&p), Some(USER), 11)),
            Err(Unavailable)
        );
    }

    #[test]
    fn inclusive_hop_budget_is_per_chain() {
        let names: Vec<_> = (0..=MAX_HOPS)
            .map(|index| format!("cn=hop{index},{OU}"))
            .collect();
        let targets: Vec<_> = (2..)
            .zip(&names)
            .map(|(object_id, dn)| ObjectRef { object_id, dn, ..A })
            .collect();
        for max_hops in [1, MAX_HOPS] {
            let p = Policy {
                max_hops,
                ..policy()
            };
            let mut guard = start(&p);
            for extra in [false, false, true] {
                let mut chain = targets.iter().copied().take(max_hops + usize::from(extra));
                let first = DirectoryEntry {
                    target: chain.next(),
                    ..ALIAS
                };
                let mut calls = 0;
                let result = guard.resolve_as(
                    first,
                    |object| {
                        calls += 1;
                        Some(DirectoryEntry {
                            object,
                            target: chain.next(),
                            visible: true,
                        })
                    },
                    || (live(&p), Some(USER), 11),
                );
                assert_eq!(calls, max_hops);
                if extra {
                    assert_eq!(result, Err(HopLimitExceeded));
                } else {
                    assert_eq!(
                        result,
                        Ok(Resolution::Object {
                            object_id: 1 + i64::try_from(max_hops).unwrap()
                        })
                    );
                }
            }
            assert_eq!(guard.entries, 2);
        }
    }

    #[test]
    fn live_tightening_between_steps_is_enforced_before_delivery() {
        let p = policy();
        for (tight, reason) in [
            (
                Policy {
                    max_seconds: 1,
                    ..policy()
                },
                TimeLimitExceeded,
            ),
            (
                Policy {
                    max_entries: 1,
                    ..policy()
                },
                SizeLimitExceeded,
            ),
            (
                Policy {
                    allow_always: false,
                    ..policy()
                },
                DerefDenied,
            ),
            (
                Policy {
                    max_scope: OneLevel,
                    ..policy()
                },
                OutOfScope,
            ),
            (
                Policy {
                    max_entries: 6,
                    ..policy()
                },
                InvalidPolicy,
            ),
        ] {
            let mut guard = start(&p);
            assert!(guard
                .resolve_as(plain(A), unexpected, || (live(&p), Some(USER), 10))
                .is_ok());
            let mut samples =
                [(live(&p), Some(USER), 10), (live(&tight), Some(USER), 11)].into_iter();
            let result = guard.resolve_as(
                ALIAS,
                |object| Some(plain(object)),
                || samples.next().unwrap(),
            );
            assert_eq!(result, Err(reason));
            assert_eq!((guard.entries, guard.last_now), (1, 10));
        }
    }
}
