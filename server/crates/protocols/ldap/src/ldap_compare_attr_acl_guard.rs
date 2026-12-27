//! RFC 4511 Compare admission before directory lookup. Serialize one guard
//! per successful bind, discard on rebind and dispatch only the screened
//! request. The host still owns transport, visibility and cross-bind limits.
//! Map every denial to one refusal with empty matched DN and diagnostics.
#![forbid(unsafe_code)]

pub use crate::bind_throttle_guard::{MAX_CHARGES, MAX_WINDOW_SECONDS};
pub use crate::dn_depth_guard::MAX_DN_BYTES;
pub use crate::gal_filter::MAX_ASSERTION_BYTES;
pub use crate::ldap_filter_ast_depth_guard::{Authority, DnDigest};
pub use crate::ldap_modify_dn_move_guard::{Generation, State};
use crate::modify_dn_scope_guard::check_read_base;
use std::collections::BTreeSet;
use Denial::*;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Server-issued session identifier unique across concurrent binds and rebinds.
    pub bind_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub quarantined: bool,
    pub policy: Policy,
}

/// Capture the binding at enqueue. Pass the original descriptor and assertion
/// octets unchanged. Never derive the replay key from a DN or assertion.
pub struct Request<'a, D: DnDigest> {
    pub binding: Binding,
    pub dn: &'a str,
    pub attribute: &'a str,
    pub assertion: &'a [u8],
    /// Host ldap_dn_digest! adapter (SHA-256 CtOutput) over a unique server
    /// request ID stable across retries. LDAP message IDs can be reused.
    pub replay_key: D,
}

/// Internal categories only. No supplied names, values or keys in diagnostics.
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
    AccessDenied,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ForbiddenAttribute,
    InvalidDn,
    InvalidAssertion,
    InvalidReplayKey,
    Replay,
    RateLimited,
    Unavailable,
}

pub const CN: u8 = 1;
pub const DISPLAY_NAME: u8 = 2;
pub const GIVEN_NAME: u8 = 4;
pub const SN: u8 = 8;
pub const MAIL: u8 = 16;
pub const TITLE: u8 = 32;
const PUBLIC: u8 = CN | DISPLAY_NAME | GIVEN_NAME | SN | MAIL | TITLE;

// Same closed set as ldap_compare_rate_cap_guard. There is no bit for
// userPassword, unicodePwd or any other secret. Never resolve aliases,
// strip options, normalize Unicode or fall back to a default descriptor.
const ATTRIBUTES: &[(&str, u8)] = &[
    ("cn", CN),
    ("displayName", DISPLAY_NAME),
    ("givenName", GIVEN_NAME),
    ("sn", SN),
    ("mail", MAIL),
    ("title", TITLE),
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty union of the public attribute bits above.
    pub allowed_attributes: u8,
    pub max_dn_bytes: usize,
    pub allow_escaped_dn: bool,
    pub max_assertion_bytes: usize,
    pub max_compares_per_window: usize,
    /// Rolling window shared across all targets, attributes and assertions.
    pub window_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if self.allowed_attributes == 0
            || self.allowed_attributes & !PUBLIC != 0
            || !(1..=MAX_DN_BYTES).contains(&self.max_dn_bytes)
            || !(1..=MAX_ASSERTION_BYTES).contains(&self.max_assertion_bytes)
            || !(1..=MAX_CHARGES).contains(&self.max_compares_per_window)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
        {
            return Err(InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_attributes = self.allowed_attributes & live.allowed_attributes;
        if allowed_attributes == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            allowed_attributes,
            max_dn_bytes: self.max_dn_bytes.min(live.max_dn_bytes),
            allow_escaped_dn: self.allow_escaped_dn && live.allow_escaped_dn,
            max_assertion_bytes: self.max_assertion_bytes.min(live.max_assertion_bytes),
            max_compares_per_window: self
                .max_compares_per_window
                .min(live.max_compares_per_window),
            window_seconds: self.window_seconds.max(live.window_seconds),
        })
    }
}

impl<D: DnDigest> Request<'_, D> {
    fn screen(&self, floor: Policy, tenant_base: &str) -> Result<(), Denial> {
        if !ATTRIBUTES.iter().any(|&(name, bit)| {
            floor.allowed_attributes & bit != 0 && self.attribute.eq_ignore_ascii_case(name)
        }) {
            return Err(ForbiddenAttribute);
        }
        if !(1..=floor.max_assertion_bytes).contains(&self.assertion.len()) {
            return Err(InvalidAssertion);
        }
        let value = std::str::from_utf8(self.assertion).map_err(|_| InvalidAssertion)?;
        if value.trim().is_empty() || value.chars().any(forbidden) {
            return Err(InvalidAssertion);
        }
        if self.dn.len() > floor.max_dn_bytes || (!floor.allow_escaped_dn && self.dn.contains('\\'))
        {
            return Err(InvalidDn);
        }
        check_read_base(tenant_base, self.dn).map_err(|_| InvalidDn)?;
        check_dn_text(self.dn)
    }
}

// check_read_base owns RFC 4514 syntax and scope. Screen decoded octets as
// well so hex escapes cannot smuggle invisible characters into the leaf.
fn check_dn_text(dn: &str) -> Result<(), Denial> {
    if dn.chars().any(forbidden) {
        return Err(InvalidDn);
    }
    if !dn.contains('\\') {
        return Ok(());
    }
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(dn.len())
        .map_err(|_| Unavailable)?;
    let mut bytes = dn.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            decoded.push(b);
            continue;
        }
        let first = bytes.next().ok_or(InvalidDn)?;
        if let Some(high) = char::from(first).to_digit(16) {
            let low = char::from(bytes.next().ok_or(InvalidDn)?)
                .to_digit(16)
                .ok_or(InvalidDn)?;
            decoded.push(u8::try_from((high << 4) | low).map_err(|_| InvalidDn)?);
        } else {
            decoded.push(first);
        }
    }
    if std::str::from_utf8(&decoded)
        .map_err(|_| InvalidDn)?
        .chars()
        .any(forbidden)
    {
        return Err(InvalidDn);
    }
    Ok(())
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

// Private in admin-identity. Keep exact parity with the catalog test below.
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
    generation: Generation,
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
    generation: Generation,
    domain: Option<i64>,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> From<Authority<'a>> for Actor<'a> {
    fn from(authority: Authority<'a>) -> Self {
        let user = authority.user;
        Self {
            id: user.user().get(),
            generation: Generation(user.generation().0),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: authority.admin.map(|admin| Admin {
                id: admin.actor().get(),
                generation: Generation(admin.generation().0),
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
    fn require_direct_user(self, tenant: i64, generation: Generation) -> Result<(), Denial> {
        if !self.direct
            || self.id <= 0
            || self.domain != Some(tenant)
            || self.generation == Generation(0)
            || self.generation != generation
        {
            return Err(AccessDenied);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64, generation: Generation) -> Result<(), Denial> {
        self.require_direct_user(tenant, generation)?;
        let Some(admin) = self.admin else {
            return Ok(());
        };
        let classes = admin.classes.ok_or(AccessDenied)?;
        let class = classes.first().ok_or(AccessDenied)?;
        // A tenant-wide grant and users.read must originate in one role.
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
            || !admin.permissions.iter().all(|permission| {
                PERM_CLASSES
                    .iter()
                    .any(|&(name, allowed)| name == permission && allowed.contains(&class.as_str()))
            })
        {
            return Err(AccessDenied);
        }
        Ok(())
    }
}

pub struct LdapCompareAttrAclGuard<'a, D: DnDigest> {
    binding: Binding,
    tenant_base: &'a str,
    user_id: i64,
    administrative: bool,
    state: State,
    held_floor: Policy,
    last_now: i64,
    last_expired: Option<i64>,
    charges: Vec<(i64, D)>,
}

impl<'a, D: DnDigest> LdapCompareAttrAclGuard<'a, D> {
    /// Supply the configured DC base independently of the request.
    pub fn new(
        binding: Binding,
        authority: Authority<'_>,
        tenant_base: &'a str,
        initial: Policy,
    ) -> Result<Self, Denial> {
        Self::bind(binding, authority.into(), tenant_base, initial)
    }

    fn bind(
        binding: Binding,
        actor: Actor<'_>,
        tenant_base: &'a str,
        initial: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.bind_id == 0 || binding.generation == Generation(0) {
            return Err(InvalidBinding);
        }
        actor.authorize(binding.tenant_id, binding.generation)?;
        initial.validate()?;
        check_read_base(tenant_base, tenant_base).map_err(|_| InvalidPolicy)?;
        Ok(Self {
            binding,
            tenant_base,
            user_id: actor.id,
            administrative: actor.admin.is_some(),
            state: State::Active,
            held_floor: initial,
            last_now: 0,
            last_expired: None,
            charges: Vec::new(),
        })
    }

    /// Deliver trusted bind-wide evidence even without authority or a clock.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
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

    /// Sample monotonic seconds under the bind lock. Never refund a charge
    /// on a miss, cancellation, failed lookup or abandoned response.
    pub fn admit(
        &mut self,
        request: Request<'_, D>,
        live: Live,
        authority: Option<Authority<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit_as(request, live, || authority.map(Actor::from), now)
    }

    fn admit_as<'u>(
        &mut self,
        request: Request<'_, D>,
        live: Live,
        actor: impl FnOnce() -> Option<Actor<'u>>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(BindingMismatch);
        }
        self.observe(live.binding, live.state)?;
        let actor = actor().ok_or(AccessDenied)?;
        actor.authorize(self.binding.tenant_id, self.binding.generation)?;
        if actor.id != self.user_id || actor.admin.is_some() != self.administrative {
            return Err(AccessDenied);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(floor.window_seconds)
                .is_none_or(|end| end == i64::MAX)
        {
            return Err(InvalidClock);
        }
        let cutoff = now.checked_sub(floor.window_seconds).ok_or(InvalidClock)?;

        // Commit trusted observations even on quarantine or malformed input.
        self.held_floor = floor;
        self.last_now = now;
        self.charges.retain(|(at, _)| {
            if *at <= cutoff {
                self.last_expired = Some(*at);
                return false;
            }
            true
        });
        if live.quarantined {
            return Err(Quarantined);
        }
        request.screen(floor, self.tenant_base)?;
        if request.replay_key == D::zero() || request.replay_key == D::digest(b"") {
            return Err(InvalidReplayKey);
        }
        // Check every live key, independent of match position.
        if self.charges.iter().fold(false, |found, (_, key)| {
            found | (*key == request.replay_key)
        }) {
            return Err(Replay);
        }
        // If a longer window reaches back into discarded history, neither
        // the count nor replay freshness is provable until it ages out.
        if self.last_expired.is_some_and(|at| at > cutoff)
            || self.charges.len() >= floor.max_compares_per_window
        {
            return Err(RateLimited);
        }
        self.charges.try_reserve(1).map_err(|_| Unavailable)?;
        self.charges.push((now, request.replay_key));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The host provides opaque CtOutput pins. Only the empty input is hashed here.
    #[derive(Eq, PartialEq)]
    struct Pin(u8);

    impl DnDigest for Pin {
        fn digest(input: &[u8]) -> Self {
            assert!(input.is_empty());
            Self(255)
        }

        fn zero() -> Self {
            Self(0)
        }
    }

    type Guard = LdapCompareAttrAclGuard<'static, Pin>;
    const BASE: &str = "dc=example,dc=test";
    const BIND: Binding = Binding {
        tenant_id: 7,
        bind_id: 19,
        generation: Generation(3),
    };
    const USER: Actor<'static> = Actor {
        id: 11,
        generation: BIND.generation,
        domain: Some(BIND.tenant_id),
        direct: true,
        admin: None,
    };
    const POLICY: Policy = Policy {
        allowed_attributes: PUBLIC,
        max_dn_bytes: MAX_DN_BYTES,
        allow_escaped_dn: true,
        max_assertion_bytes: MAX_ASSERTION_BYTES,
        max_compares_per_window: 3,
        window_seconds: 10,
    };
    const LIVE: Live = Live {
        binding: BIND,
        state: State::Active,
        quarantined: false,
        policy: POLICY,
    };
    const REQUEST: Request<'static, Pin> = Request {
        binding: BIND,
        dn: "cn=Test,ou=People,dc=example,dc=test",
        attribute: "cn",
        assertion: b"Test",
        replay_key: Pin(1),
    };

    fn guard() -> Guard {
        Guard::bind(BIND, USER, BASE, POLICY).unwrap()
    }

    fn submit(g: &mut Guard, key: u8, policy: Policy, now: i64) -> Result<(), Denial> {
        g.admit_as(
            Request {
                replay_key: Pin(key),
                ..REQUEST
            },
            Live { policy, ..LIVE },
            || Some(USER),
            now,
        )
    }

    #[test]
    fn invalid_or_foreign_bindings_never_read_or_change_latches() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BIND
            },
            Binding { bind_id: 0, ..BIND },
            Binding {
                generation: Generation(0),
                ..BIND
            },
        ] {
            assert!(matches!(
                Guard::bind(binding, USER, BASE, POLICY),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BIND
            },
            Binding {
                bind_id: 20,
                ..BIND
            },
            Binding {
                generation: Generation(4),
                ..BIND
            },
        ] {
            let mut g = guard();
            let live = Live {
                state: State::LegalHold,
                quarantined: true,
                ..LIVE
            };
            let foreign = || Request { binding, ..REQUEST };
            assert_eq!(g.admit(foreign(), live, None, -1), Err(BindingMismatch));
            assert_eq!(
                g.admit(REQUEST, Live { binding, ..live }, None, -1),
                Err(BindingMismatch)
            );
            assert_eq!(submit(&mut g, 1, POLICY, 0), Ok(()));
            assert_eq!(g.observe(BIND, State::Revoked), Err(Revoked));
            assert_eq!(g.observe(binding, State::LegalHold), Err(BindingMismatch));
            assert_eq!(g.admit(foreign(), live, None, 0), Err(BindingMismatch));
            assert_eq!(g.observe(BIND, State::Active), Err(Revoked));
        }
    }

    #[test]
    fn matching_evidence_upgrades_without_clock_or_authority() {
        let mut g = guard();
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Revoked, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(
                g.admit(REQUEST, Live { state, ..LIVE }, None, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(BIND, State::Active), Err(reason));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn only_the_pinned_direct_user_can_observe_nonterminal_state() {
        let mut g = guard();
        let invalid = Live {
            policy: Policy {
                allowed_attributes: 0,
                ..POLICY
            },
            quarantined: true,
            ..LIVE
        };
        for actor in [
            None,
            Some(Actor { id: 12, ..USER }),
            Some(Actor { id: 0, ..USER }),
            Some(Actor {
                generation: Generation(0),
                ..USER
            }),
            Some(Actor {
                generation: Generation(4),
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
                direct: false,
                ..USER
            }),
        ] {
            for (live, now) in [
                (invalid, -1),
                (
                    Live {
                        quarantined: true,
                        ..LIVE
                    },
                    4,
                ),
            ] {
                let req = Request {
                    attribute: "userPassword",
                    ..REQUEST
                };
                assert_eq!(g.admit_as(req, live, || actor, now), Err(AccessDenied));
            }
        }
        assert!(g.held_floor == POLICY && g.charges.is_empty());
        assert_eq!(g.last_now, 0);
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
    fn administrative_mode_requires_one_tenant_role_and_exact_sod_class() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["users.read".into(), "compliance.read".into()]);
        let grant = Admin {
            id: USER.id,
            generation: USER.generation,
            admin_scope: USER.domain,
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        fn actor(admin: Admin<'_>) -> Actor<'_> {
            Actor {
                admin: Some(admin),
                ..USER
            }
        }
        let mut g = Guard::bind(BIND, actor(grant), BASE, POLICY).unwrap();
        let live = Live {
            quarantined: true,
            ..LIVE
        };
        for admin in [
            Admin { id: 12, ..grant },
            Admin {
                generation: Generation(4),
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
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["security.write".into()]),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["users.read".into(), "users.impersonate".into()]),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["users.read".into(), "audit.read".into()]),
                ..grant
            },
            Admin {
                permissions: &BTreeSet::from(["users.read".into(), "users.unknown".into()]),
                ..grant
            },
        ] {
            assert_eq!(
                g.admit_as(REQUEST, live, || Some(actor(admin)), 2),
                Err(AccessDenied)
            );
        }
        assert_eq!(submit(&mut g, 1, POLICY, 0), Err(AccessDenied));
        assert_eq!(
            guard().admit_as(REQUEST, live, || Some(actor(grant)), 0),
            Err(AccessDenied)
        );
        assert_eq!(g.admit_as(REQUEST, LIVE, || Some(actor(grant)), 0), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_restore_any_grant_or_shorten_the_window() {
        let strict = Policy {
            allowed_attributes: CN,
            max_dn_bytes: REQUEST.dn.len(),
            allow_escaped_dn: false,
            max_assertion_bytes: REQUEST.assertion.len(),
            max_compares_per_window: 1,
            window_seconds: 20,
        };
        let mut g = guard();
        assert_eq!(submit(&mut g, 1, POLICY, 1), Ok(()));
        let live = Live {
            quarantined: true,
            policy: strict,
            ..LIVE
        };
        assert_eq!(
            g.admit_as(REQUEST, live, || Some(USER), 2),
            Err(Quarantined)
        );
        assert_eq!(submit(&mut g, 2, POLICY, 11), Err(RateLimited));
        assert_eq!(submit(&mut g, 2, POLICY, 21), Ok(()));
        assert!(g.held_floor == strict);
        for (req, denial) in [
            (
                Request {
                    attribute: "mail",
                    ..REQUEST
                },
                ForbiddenAttribute,
            ),
            (
                Request {
                    assertion: b"Tests",
                    ..REQUEST
                },
                InvalidAssertion,
            ),
            (
                Request {
                    dn: "cn=Tests,ou=People,dc=example,dc=test",
                    ..REQUEST
                },
                InvalidDn,
            ),
            (
                Request {
                    dn: r"cn=A\,B,ou=People,dc=example,dc=test",
                    ..REQUEST
                },
                InvalidDn,
            ),
        ] {
            assert_eq!(g.admit_as(req, LIVE, || Some(USER), 41), Err(denial));
        }
        assert_eq!(submit(&mut g, 1, POLICY, 41), Ok(()));
    }

    #[test]
    fn disjoint_intersection_invalid_policy_and_bad_clock_are_atomic() {
        let mut g = guard();
        let pinned = Policy {
            allowed_attributes: CN | MAIL,
            ..POLICY
        };
        assert_eq!(submit(&mut g, 1, pinned, 5), Ok(()));
        for policy in [
            Policy {
                allowed_attributes: TITLE | SN,
                max_compares_per_window: 1,
                ..POLICY
            },
            Policy {
                allowed_attributes: 0,
                ..POLICY
            },
            Policy {
                allowed_attributes: CN | 128,
                ..POLICY
            },
            Policy {
                max_dn_bytes: 0,
                ..POLICY
            },
            Policy {
                max_dn_bytes: MAX_DN_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_assertion_bytes: MAX_ASSERTION_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_assertion_bytes: 0,
                ..POLICY
            },
            Policy {
                max_compares_per_window: 0,
                ..POLICY
            },
            Policy {
                max_compares_per_window: MAX_CHARGES + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(submit(&mut g, 2, policy, 50), Err(InvalidPolicy));
        }
        let tighter = Policy {
            allowed_attributes: MAIL,
            ..POLICY
        };
        for now in [-1, 4, i64::MAX - 10, i64::MAX - 1, i64::MAX] {
            assert_eq!(submit(&mut g, 2, tighter, now), Err(InvalidClock));
        }
        assert!(g.held_floor == pinned);
        assert_eq!((g.last_now, g.charges.len(), g.last_expired), (5, 1, None));
        assert_eq!(submit(&mut g, 1, POLICY, 6), Err(Replay));
        assert_eq!(submit(&mut g, 2, POLICY, 6), Ok(()));
    }

    #[test]
    fn rolling_budget_spans_targets_and_keys_expire_independently() {
        let mut g = guard();
        for bad in [0, 255] {
            assert_eq!(submit(&mut g, bad, POLICY, 0), Err(InvalidReplayKey));
        }
        for key in 1..=3 {
            assert_eq!(submit(&mut g, key, POLICY, i64::from(key)), Ok(()));
        }
        let other = Request {
            dn: "cn=Other,ou=People,dc=example,dc=test",
            attribute: "mail",
            assertion: b"Other",
            replay_key: Pin(4),
            ..REQUEST
        };
        assert_eq!(g.admit_as(other, LIVE, || Some(USER), 10), Err(RateLimited));
        assert_eq!(submit(&mut g, 1, POLICY, 11), Ok(()));
        assert_eq!(submit(&mut g, 2, POLICY, 11), Err(Replay));
        assert_eq!(submit(&mut g, 2, POLICY, 12), Ok(()));
        assert_eq!(g.charges.len(), 3);
        assert_eq!(submit(&mut g, 3, POLICY, 22), Ok(()));
        assert_eq!(g.charges.len(), 1);
        let longer = Policy {
            window_seconds: 20,
            ..POLICY
        };
        assert_eq!(submit(&mut g, 2, longer, 23), Err(RateLimited));
        assert_eq!(submit(&mut g, 2, POLICY, 32), Ok(()));
    }

    #[test]
    fn only_exact_public_descriptors_are_grantable() {
        for (name, bit) in ATTRIBUTES {
            let req = Request {
                attribute: &name.to_ascii_uppercase(),
                ..REQUEST
            };
            let policy = Policy {
                allowed_attributes: *bit,
                ..POLICY
            };
            assert_eq!(req.screen(policy, BASE), Ok(()));
        }
        let mut g = guard();
        for attribute in [
            "",
            "*",
            "+",
            " cn",
            "cn ",
            "cn;binary",
            "mail;lang-en",
            "2.5.4.3",
            "userPassword",
            "UsErPaSsWoRd;binary",
            "UNICODEpwd",
            "2.5.4.35",
            "1.2.840.113556.1.4.90",
            "authPassword",
            "clearTextPassword",
            "secret",
            "sambaNTPassword",
            "ntPwdHistory",
            "supplementalCredentials",
            "krbPrincipalKey",
            "privateKey",
            "token",
            "memberOf",
            "telephoneNumber",
        ] {
            let req = Request {
                attribute,
                assertion: b"\xff",
                ..REQUEST
            };
            let result = g.admit_as(req, LIVE, || Some(USER), 1);
            assert_eq!(result, Err(ForbiddenAttribute));
            assert_eq!(format!("{result:?}"), "Err(ForbiddenAttribute)");
        }
        assert!(g.charges.is_empty());
    }

    #[test]
    fn bounded_utf8_and_pinned_directory_scope() {
        for assertion in [
            b"".as_slice(),
            b"   ",
            b"\xff",
            &[b'x'; MAX_ASSERTION_BYTES + 1],
        ] {
            assert_eq!(
                Request {
                    assertion,
                    ..REQUEST
                }
                .screen(POLICY, BASE),
                Err(InvalidAssertion)
            );
        }
        let exact = "é".repeat(MAX_ASSERTION_BYTES / 2);
        let req = Request {
            dn: r"cn=A\,B,ou=People,dc=example,dc=test",
            assertion: exact.as_bytes(),
            ..REQUEST
        };
        assert_eq!(req.screen(POLICY, BASE), Ok(()));
        for dn in [
            "",
            "cn=Test,ou=People,dc=other,dc=test",
            "cn=A,ou=Private,dc=example,dc=test",
            r"cn=\FF,ou=People,dc=example,dc=test",
            &"a".repeat(MAX_DN_BYTES + 1),
        ] {
            assert_eq!(
                Request { dn, ..REQUEST }.screen(POLICY, BASE),
                Err(InvalidDn)
            );
        }
    }

    #[test]
    fn rejects_invisible_characters_even_in_escaped_dn_octets() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{180b}',
                '\u{200b}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}', '\u{2069}',
                '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let text = format!("c{c}n");
            let attr = Request {
                attribute: &text,
                ..REQUEST
            };
            assert_eq!(attr.screen(POLICY, BASE), Err(ForbiddenAttribute));
            let value = Request {
                assertion: text.as_bytes(),
                ..REQUEST
            };
            assert_eq!(value.screen(POLICY, BASE), Err(InvalidAssertion));
            let escaped: String = c
                .to_string()
                .bytes()
                .map(|b| format!("\\{b:02x}"))
                .collect();
            for dn in [
                format!("cn={text},ou=People,{BASE}"),
                format!("cn=c{escaped}n,ou=People,{BASE}"),
            ] {
                assert_eq!(
                    Request { dn: &dn, ..REQUEST }.screen(POLICY, BASE),
                    Err(InvalidDn)
                );
            }
        }
    }
}
